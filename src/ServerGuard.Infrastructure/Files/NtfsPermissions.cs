using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using ServerGuard.Core.Directory;

namespace ServerGuard.Infrastructure.Files;

/// <summary>NTFS permissions with SIDs (works on any OS language: "Administrators" is not translated by name).</summary>
[SupportedOSPlatform("windows")]
public static class NtfsPermissions
{
    private const InheritanceFlags All = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

    public static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null);
    public static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    public static readonly SecurityIdentifier CreatorOwner = new(WellKnownSidType.CreatorOwnerSid, null);
    public static readonly SecurityIdentifier AuthenticatedUsers = new(WellKnownSidType.AuthenticatedUserSid, null);

    public static FileSystemRights Rights(AccessLevel level) => level switch
    {
        AccessLevel.Read => FileSystemRights.ReadAndExecute,
        AccessLevel.Modify => FileSystemRights.Modify,
        _ => FileSystemRights.FullControl,
    };

    /// <summary>"CONTOSO\Sales-Staff", "Sales-Staff" or "S-1-5-..." → SID; unknown names are a validation error.</summary>
    public static SecurityIdentifier Resolve(string identity)
    {
        var id = (identity ?? "").Trim();
        if (id.Length is 0 or > 256) throw new DirectoryValidationException("Account or group name is required.");
        try
        {
            return id.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)
                ? new SecurityIdentifier(id)
                : (SecurityIdentifier)new NTAccount(id).Translate(typeof(SecurityIdentifier));
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or ArgumentException or SystemException)
        {
            throw new DirectoryValidationException($"Account or group '{id}' was not found.");
        }
    }

    public static string Name(SecurityIdentifier sid)
    {
        try { return sid.Translate(typeof(NTAccount)).Value; }
        catch (IdentityNotMappedException) { return sid.Value; }
    }

    public static FolderAcl Read(string path)
    {
        var sec = new DirectoryInfo(path).GetAccessControl();
        var owner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var entries = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Select(r =>
            {
                var sid = (SecurityIdentifier)r.IdentityReference;
                return new AclEntry(Name(sid), sid.Value, Simplify(r.FileSystemRights), r.AccessControlType.ToString(), r.IsInherited,
                    r.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) ? "children"
                    : r.InheritanceFlags == All ? "all" : "folder");
            }).ToList();
        return new FolderAcl(path, owner is null ? null : Name(owner), !sec.AreAccessRulesProtected, entries);
    }

    private static string Simplify(FileSystemRights r) =>
        r.HasFlag(FileSystemRights.FullControl) ? "FullControl"
        : r.HasFlag(FileSystemRights.Modify) ? "Modify"
        : r.HasFlag(FileSystemRights.ReadAndExecute) ? "Read"
        : r.ToString();

    /// <summary>
    /// Secure baseline for a new share folder: inheritance off, SYSTEM + Administrators full control,
    /// CREATOR OWNER full on what users create, then the requested groups.
    /// </summary>
    public static void ApplyShareBaseline(string path, IEnumerable<SharePermission> grants)
    {
        var resolved = grants.Select(g => (Sid: Resolve(g.Identity), g.Level)).ToList();
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        sec.AddAccessRule(new FileSystemAccessRule(System, FileSystemRights.FullControl, All, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(Administrators, FileSystemRights.FullControl, All, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(CreatorOwner, FileSystemRights.FullControl, All, PropagationFlags.InheritOnly, AccessControlType.Allow));
        foreach (var (sid, level) in resolved)
            sec.AddAccessRule(new FileSystemAccessRule(sid, Rights(level), All, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(sec);
    }

    /// <summary>Replaces the explicit permissions of one account/group with a single allow rule.</summary>
    public static void Grant(string path, SharePermission grant)
    {
        var sid = Resolve(grant.Identity);
        var dir = new DirectoryInfo(path);
        var sec = dir.GetAccessControl();
        sec.PurgeAccessRules(sid);
        sec.AddAccessRule(new FileSystemAccessRule(sid, Rights(grant.Level), All, PropagationFlags.None, AccessControlType.Allow));
        dir.SetAccessControl(sec);
    }

    public static void Revoke(string path, string identity)
    {
        var sid = Resolve(identity);
        if (sid == System || sid == Administrators)
            throw new DirectoryValidationException("SYSTEM and Administrators keep access so backups and management keep working.");
        var dir = new DirectoryInfo(path);
        var sec = dir.GetAccessControl();
        sec.PurgeAccessRules(sid);
        dir.SetAccessControl(sec);
    }
}
