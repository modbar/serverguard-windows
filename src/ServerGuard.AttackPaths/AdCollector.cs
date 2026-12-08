using System.DirectoryServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace ServerGuard.AttackPaths;

/// <summary>Reads the AD objects, their permissions and group memberships in one paged LDAP query (read-only).</summary>
public interface IAdCollector
{
    AdSnapshot Collect(IReadOnlyList<(string Computer, string User)> sessions, CancellationToken ct);
}

[SupportedOSPlatform("windows")]
public sealed class LdapAdCollector : IAdCollector
{
    // schemaIDGUIDs of the classes an inherited ACE can be limited to
    private static readonly Dictionary<string, Guid> ClassGuids = new()
    {
        ["user"] = new("bf967aba-0de6-11d0-a285-00aa003049e2"), ["group"] = new("bf967a9c-0de6-11d0-a285-00aa003049e2"),
        ["computer"] = new("bf967a86-0de6-11d0-a285-00aa003049e2"), ["ou"] = new("bf967aa5-0de6-11d0-a285-00aa003049e2"),
        ["gpo"] = new("f30e3bc2-9ff0-11d1-b603-0000f80367c1"), ["gmsa"] = new("7b8b558a-93a5-4af7-adca-c017e67f1057"),
    };

    private static readonly string[] Props =
    [
        "distinguishedName", "objectSid", "sAMAccountName", "name", "displayName", "objectClass", "member", "primaryGroupID", "userAccountControl",
        "servicePrincipalName", "msDS-AllowedToDelegateTo", "gPLink", "nTSecurityDescriptor",
    ];

    public AdSnapshot Collect(IReadOnlyList<(string Computer, string User)> sessions, CancellationToken ct)
    {
        using var rootDse = new DirectoryEntry("LDAP://RootDSE");
        var nc = (string)rootDse.Properties["defaultNamingContext"].Value!;
        using var root = new DirectoryEntry("LDAP://" + nc);
        using var searcher = new DirectorySearcher(root,
            "(|(objectClass=user)(objectClass=group)(objectClass=organizationalUnit)(objectClass=container)(objectClass=groupPolicyContainer)" +
            "(objectClass=domainDNS)(objectClass=foreignSecurityPrincipal))")
        {
            PageSize = 1000, SearchScope = SearchScope.Subtree, SecurityMasks = SecurityMasks.Dacl | SecurityMasks.Owner, ServerTimeLimit = TimeSpan.FromMinutes(5),
        };
        searcher.PropertiesToLoad.AddRange(Props);

        var list = new List<AdObject>();
        string? domainSid = null;
        using (var results = searcher.FindAll())
            foreach (SearchResult r in results)
            {
                ct.ThrowIfCancellationRequested();
                if (Read(r) is { } o)
                {
                    list.Add(o);
                    if (o.Class == "domain") domainSid = o.Sid;
                }
            }
        var dnsName = string.Join('.', nc.Split(',').Where(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).Select(p => p[3..]));
        return new AdSnapshot(nc, domainSid ?? "", dnsName, list, sessions);
    }

    private static T? One<T>(SearchResult r, string name) => r.Properties[name] is { Count: > 0 } c && c[0] is T v ? v : default;
    private static List<string> Many(SearchResult r, string name) => r.Properties[name] is { Count: > 0 } c ? c.Cast<object>().Select(x => x.ToString()!).ToList() : [];

    private static AdObject? Read(SearchResult r)
    {
        var dn = One<string>(r, "distinguishedName");
        if (dn is null) return null;
        var classes = Many(r, "objectClass");
        var cls = classes.Contains("computer") ? "computer"
            : classes.Contains("msDS-GroupManagedServiceAccount") ? "gmsa"
            : classes.Contains("user") ? "user"
            : classes.Contains("group") ? "group"
            : classes.Contains("organizationalUnit") ? "ou"
            : classes.Contains("groupPolicyContainer") ? "gpo"
            : classes.Contains("domainDNS") ? "domain"
            : classes.Contains("foreignSecurityPrincipal") ? "fsp"
            : "container";
        var sid = One<byte[]>(r, "objectSid") is { } b ? new SecurityIdentifier(b, 0).Value : null;
        if (cls == "fsp" && sid is null && dn.StartsWith("CN=S-1-", StringComparison.OrdinalIgnoreCase)) sid = dn[3..].Split(',')[0];
        var name = One<string>(r, "sAMAccountName") ?? (cls == "gpo" ? One<string>(r, "displayName") : null) ?? One<string>(r, "name") ?? dn;
        var key = cls is "user" or "group" or "computer" or "gmsa" or "fsp" or "domain" && sid is not null ? sid : dn;

        string? owner = null;
        List<AdAce> aces = [];
        if (One<byte[]>(r, "nTSecurityDescriptor") is { } sd)
        {
            var sec = new ActiveDirectorySecurity();
            sec.SetSecurityDescriptorBinaryForm(sd, AccessControlSections.Access | AccessControlSections.Owner);
            owner = sec.GetOwner(typeof(SecurityIdentifier))?.Value;
            ClassGuids.TryGetValue(cls, out var classGuid);
            foreach (ActiveDirectoryAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue; // does not apply to the object itself
                if (rule.IsInherited && (rule.ObjectFlags & ObjectAceFlags.InheritedObjectAceTypePresent) != 0 && rule.InheritedObjectType != classGuid) continue;
                Guid? objectType = (rule.ObjectFlags & ObjectAceFlags.ObjectAceTypePresent) != 0 ? rule.ObjectType : null;
                aces.Add(new AdAce(rule.IdentityReference.Value, (int)rule.ActiveDirectoryRights, objectType));
            }
        }

        return new AdObject(key, dn, cls == "domain" ? dn : name, cls, sid, One<int>(r, "userAccountControl"), One<int>(r, "primaryGroupID"),
            cls == "group" ? Many(r, "member") : null, Many(r, "servicePrincipalName"), Many(r, "msDS-AllowedToDelegateTo"),
            ParseGpLinks(One<string>(r, "gPLink")), owner, aces);
    }

    /// <summary>"[LDAP://cn={GUID},cn=policies,cn=system,DC=x;0][...]" → enabled GPO DNs (option 1 = link disabled).</summary>
    public static IReadOnlyList<string> ParseGpLinks(string? gpLink)
    {
        if (string.IsNullOrWhiteSpace(gpLink)) return [];
        var list = new List<string>();
        foreach (var part in gpLink.Split('[', StringSplitOptions.RemoveEmptyEntries))
        {
            var p = part.TrimEnd(']');
            var semi = p.LastIndexOf(';');
            if (semi < 0) continue;
            var dn = p[..semi];
            if (dn.StartsWith("LDAP://", StringComparison.OrdinalIgnoreCase)) dn = dn[7..];
            if (int.TryParse(p[(semi + 1)..], out var opt) && (opt & 1) != 0) continue;
            list.Add(dn);
        }
        return list;
    }
}
