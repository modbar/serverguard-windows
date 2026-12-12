using System.Runtime.Versioning;
using System.Text;
using System.Xml.Linq;
using Microsoft.Win32;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Software;

namespace ServerGuard.RemoteSupport;

public sealed record RemoteSupportRequest(string GroupDn, bool AllowRdp, bool AllowAssistance);

public sealed record RemoteSupportOverview(bool Deployed, string? GroupDn, string? GroupName, bool AllowRdp, bool AllowAssistance,
    Guid? GpoId, DateTimeOffset? DeployedUtc);

/// <summary>
/// Lets the IT group reach employees' computers with what Windows already has:
/// - Remote Assistance offered by IT (msra /offerra): the employee sees a prompt and accepts before IT sees the screen.
/// - Remote Desktop: the group joins the local "Remote Desktop Users" group on workstations (Group Policy Preferences,
///   WMI-targeted to workstations, so a DC's domain-wide BUILTIN group is never touched).
/// One GPO "ServerGuard Remote Support" linked to the domain holds the policy settings and domain-profile firewall rules.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class RemoteSupportService(IPowerShellExecutor ps, DomainService domain, GpoService gpo)
{
    public const string GpoName = "ServerGuard Remote Support";
    public const string TerminalServices = @"HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services";
    public const string FirewallRules = @"HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules";
    /// <summary>Group Policy Preferences "Local Users and Groups" computer extension (client-side extension + tool).</summary>
    public const string GroupsCse = "[{00000000-0000-0000-0000-000000000000}{79F92669-4224-476C-9C5C-6EFB4D87DF4A}]" +
                                    "[{17D89FEC-5C44-4972-B12D-241CAEF74509}{79F92669-4224-476C-9C5C-6EFB4D87DF4A}]";
    public const string WorkstationsOnly = "SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1";
    private const string Ad = "ActiveDirectory";

    private sealed class State
    {
        public bool Deployed { get; set; }
        public string? GroupDn { get; set; }
        public string? GroupName { get; set; }
        public string? Account { get; set; }
        public string? Sid { get; set; }
        public bool AllowRdp { get; set; }
        public bool AllowAssistance { get; set; }
        public Guid? GpoId { get; set; }
        public DateTimeOffset? DeployedUtc { get; set; }
    }

    private readonly string _file = JsonFile.PathOf("remote-support", "state.json");
    private State Load() => JsonFile.Load<State>(_file) ?? new State();
    private void Save(State s) => JsonFile.Save(_file, s);

    public RemoteSupportOverview Overview()
    {
        var s = Load();
        return new RemoteSupportOverview(s.Deployed, s.GroupDn, s.GroupName, s.AllowRdp, s.AllowAssistance, s.GpoId, s.DeployedUtc);
    }

    // ---------------- pure helpers (unit-tested) ----------------

    private static string Rule(string name, string match) =>
        $"v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|{match}|Name=ServerGuard {name}|";

    /// <summary>The registry-based policy settings of the GPO.</summary>
    public static IReadOnlyList<RegistrySetting> PolicySettings(string account, bool rdp, bool assistance)
    {
        if (!rdp && !assistance) throw new ArgumentException("Choose Remote Desktop, Remote Assistance or both.");
        var list = new List<RegistrySetting>();
        if (rdp)
        {
            list.Add(new(TerminalServices, "fDenyTSConnections", RegType.DWord, 0));
            list.Add(new(TerminalServices, "UserAuthentication", RegType.DWord, 1));   // Network Level Authentication
            list.Add(new(FirewallRules, "ServerGuard-RDP-TCP", RegType.String, Rule("Remote Desktop", "LPort=3389")));
        }
        if (assistance)
        {
            list.Add(new(TerminalServices, "fAllowUnsolicited", RegType.DWord, 1));
            list.Add(new(TerminalServices, "fAllowUnsolicitedFullControl", RegType.DWord, 1));
            list.Add(new($@"{TerminalServices}\RAUnsolicit", account, RegType.String, account));
            list.Add(new(FirewallRules, "ServerGuard-RA-Msra", RegType.String, Rule("Remote Assistance", @"App=%SystemRoot%\system32\msra.exe")));
            list.Add(new(FirewallRules, "ServerGuard-RA-Server", RegType.String, Rule("Remote Assistance server", @"App=%SystemRoot%\system32\raserver.exe")));
            list.Add(new(FirewallRules, "ServerGuard-RA-DCOM", RegType.String, Rule("Remote Assistance DCOM", @"LPort=135|App=%SystemRoot%\system32\svchost.exe|Svc=RpcSs")));
        }
        return list;
    }

    /// <summary>Group Policy Preferences Groups.xml: the IT group in (or out of) the local "Remote Desktop Users", workstations only.</summary>
    public static string GroupsXml(string account, string sid, bool remove, DateTime changed)
    {
        var stamp = changed.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        const string name = "Remote Desktop Users (built-in)";
        var root = new XElement("Groups", new XAttribute("clsid", "{3125E937-EB16-4b4c-9934-544FC6D24D26}"),
            new XElement("Group",
                new XAttribute("clsid", "{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}"), new XAttribute("name", name), new XAttribute("image", "2"),
                new XAttribute("changed", stamp), new XAttribute("uid", "{2B4D6A0E-6E3B-4F7C-9C11-5E6A1D0B7A55}"),
                new XAttribute("userContext", "0"), new XAttribute("removePolicy", "0"), new XAttribute("bypassErrors", "1"),
                new XElement("Properties", new XAttribute("action", "U"), new XAttribute("newName", ""), new XAttribute("description", ""),
                    new XAttribute("deleteAllUsers", "0"), new XAttribute("deleteAllGroups", "0"), new XAttribute("removeAccounts", "0"),
                    new XAttribute("groupSid", "S-1-5-32-555"), new XAttribute("groupName", name),
                    new XElement("Members", new XElement("Member", new XAttribute("name", account), new XAttribute("action", remove ? "REMOVE" : "ADD"),
                        new XAttribute("sid", sid)))),
                new XElement("Filters", new XElement("FilterWmi", new XAttribute("bool", "AND"), new XAttribute("not", "0"),
                    new XAttribute("query", WorkstationsOnly), new XAttribute("nameSpace", @"Root\cimv2"), new XAttribute("property", ""),
                    new XAttribute("variableName", "")))));
        return new XDeclaration("1.0", "utf-8", null) + Environment.NewLine + root.ToString();
    }

    // ---------------- operations ----------------

    public async Task<RemoteSupportOverview> DeployAsync(RemoteSupportRequest r, CancellationToken ct)
    {
        var dn = DirectoryValidation.DistinguishedName(r.GroupDn);
        var g = await ps.InvokeAsync(PsCommand.Of("Get-ADGroup").FromModule(Ad).With("Identity", dn), ct);
        g.EnsureSuccess();
        var o = g.Objects.FirstOrDefault() ?? throw new KeyNotFoundException("Group not found.");
        var sid = o.Str("SID") ?? throw new InvalidOperationException("Cannot read the group's SID.");
        var sam = o.Str("SamAccountName") ?? o.Str("Name") ?? throw new InvalidOperationException("Cannot read the group's name.");
        var info = await domain.GetDomainInfoAsync(ct);
        var account = $"{info.NetBiosName}\\{sam}";
        var settings = PolicySettings(account, r.AllowRdp, r.AllowAssistance);

        var st = Load();
        var id = await WriteAsync(info, st, settings, account, sid, r.AllowRdp, ct);
        // The old group loses its access when the group changes or Remote Desktop is turned off.
        (st.Deployed, st.GroupDn, st.GroupName, st.Account, st.Sid, st.AllowRdp, st.AllowAssistance, st.GpoId, st.DeployedUtc) =
            (true, dn, sam, account, sid, r.AllowRdp, r.AllowAssistance, id, DateTimeOffset.UtcNow);
        Save(st);
        return Overview();
    }

    /// <summary>Takes the permissions back (the GPO stays, with nothing allowed and the group removed from workstations).</summary>
    public async Task<RemoteSupportOverview> RemoveAsync(CancellationToken ct)
    {
        var st = Load();
        if (!st.Deployed || st.Account is null || st.Sid is null) throw new ArgumentException("Remote support is not set up.");
        var info = await domain.GetDomainInfoAsync(ct);
        await WriteAsync(info, st, [], st.Account, st.Sid, rdp: false, ct);
        st.Deployed = false;
        st.DeployedUtc = DateTimeOffset.UtcNow;
        Save(st);
        return Overview();
    }

    private async Task<Guid> WriteAsync(DomainInfo info, State previous, IReadOnlyList<RegistrySetting> settings, string account, string sid, bool rdp,
        CancellationToken ct)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters");
        var sysvolRoot = key?.GetValue("SysVol") as string ?? throw new InvalidOperationException("This server is not a domain controller (no SYSVOL).");
        var existing = (await gpo.ListAsync(ct)).FirstOrDefault(x => x.Name.Equals(GpoName, StringComparison.OrdinalIgnoreCase));
        var id = existing?.Id ?? await gpo.CreateAsync(new NewGpoRequest(GpoName, "Remote Assistance and Remote Desktop for IT. Managed by ServerGuard.", null), ct);

        // Start from a clean slate so switching a feature off really removes it.
        foreach (var k in new[] { $@"{TerminalServices}\RAUnsolicit", TerminalServices, FirewallRules })
            await ps.InvokeAsync(PsCommand.Of("Remove-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", k), ct); // "not found" is fine
        foreach (var s in settings)
        {
            (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", s.Key)
                .With("ValueName", s.ValueName).With("Type", s.Type.ToString()).With("Value", s.Value), ct)).EnsureSuccess();
        }

        // Local group: written whenever Remote Desktop is on, or was on before (then the member is removed).
        var groupsChange = rdp || previous.AllowRdp || (previous.Sid is not null && previous.Sid != sid);
        if (groupsChange)
        {
            var gpoFolder = Path.Combine(sysvolRoot, info.DnsRoot, "Policies", $"{{{id.ToString().ToUpperInvariant()}}}");
            var prefs = Path.Combine(gpoFolder, "Machine", "Preferences", "Groups");
            Directory.CreateDirectory(prefs);
            // A different group than before: remove the old one first (one Groups.xml holds one item; GPP applies it in order).
            var xml = previous.Sid is { } oldSid && oldSid != sid && previous.Account is { } oldAccount && previous.AllowRdp
                ? Combine(GroupsXml(oldAccount, oldSid, true, DateTime.UtcNow), GroupsXml(account, sid, !rdp, DateTime.UtcNow))
                : GroupsXml(account, sid, !rdp, DateTime.UtcNow);
            await File.WriteAllTextAsync(Path.Combine(prefs, "Groups.xml"), xml, new UTF8Encoding(false), ct);

            var gpoDn = $"CN={{{id.ToString().ToUpperInvariant()}}},CN=Policies,CN=System,{info.DistinguishedName}";
            var read = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("Identity", gpoDn)
                .With("Properties", new[] { "versionNumber", "gPCMachineExtensionNames" }), ct);
            read.EnsureSuccess();
            var obj = read.Objects.FirstOrDefault() ?? throw new InvalidOperationException($"GPO object not found in AD: {gpoDn}");
            var version = AgentRollout.NextMachineVersion(int.TryParse(obj.GetValueOrDefault("versionNumber")?.ToString(), out var v) ? v : 0);
            var extensions = AgentRollout.MergeExtensionNames(obj.GetValueOrDefault("gPCMachineExtensionNames")?.ToString(), GroupsCse);
            (await ps.InvokeAsync(PsCommand.Of("Set-ADObject").FromModule(Ad).With("Identity", gpoDn)
                .With("Replace", new System.Collections.Hashtable { ["versionNumber"] = version, ["gPCMachineExtensionNames"] = extensions }), ct)).EnsureSuccess();
            await File.WriteAllTextAsync(Path.Combine(gpoFolder, "GPT.INI"), $"[General]\r\nVersion={version}\r\ndisplayName={GpoName}\r\n", Encoding.ASCII, ct);
        }

        var links = (await gpo.GetLinksAsync(ct)).GetValueOrDefault(id) ?? [];
        if (!links.Any(l => l.TargetDn.Equals(info.DistinguishedName, StringComparison.OrdinalIgnoreCase)))
            await gpo.LinkAsync(id, new LinkRequest(info.DistinguishedName, true, false), ct);
        return id;
    }

    /// <summary>Joins the Group items of two Groups.xml documents into one (order kept).</summary>
    public static string Combine(string first, string second)
    {
        var a = XDocument.Parse(first);
        var b = XDocument.Parse(second);
        var groups = b.Root!.Elements("Group").ToList();
        // GPP tracks items by uid: the second item needs its own.
        foreach (var g in groups) g.SetAttributeValue("uid", "{7E1C3B92-0D4A-4B8E-A6F5-3C2D9E8B1A44}");
        a.Root!.Add(groups);
        return new XDeclaration("1.0", "utf-8", null) + Environment.NewLine + a.Root.ToString();
    }
}
