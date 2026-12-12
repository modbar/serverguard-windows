using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;
using Microsoft.Win32;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Software;

namespace ServerGuard.Shortcuts;

public static class ShortcutTargets
{
    public const string Everyone = "everyone", Group = "group", Ou = "ou";
}

public sealed record PortalShortcutRequest(string Name, string ServerUrl, string Target, string? TargetDn);

public sealed record PortalShortcutOverview(
    bool Deployed, string? Name, string? ServerUrl, string PortalUrl, string Target, string? TargetDn, string? TargetName,
    Guid? GpoId, DateTimeOffset? DeployedUtc, string SuggestedUrl, bool CertificateSelfSigned);

/// <summary>
/// Puts an icon for the employee portal on users' desktops with Group Policy Preferences: one GPO "ServerGuard Portal
/// Shortcut" (linked to the domain) holds a shortcut that opens the portal in its own Microsoft Edge window (app mode,
/// no address bar or tabs), with item-level targeting for an AD group or OU. The same GPO lets Edge sign users in with
/// their Windows account (AuthServerAllowlist), so the portal opens without a password prompt.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PortalShortcutService(IPowerShellExecutor ps, DomainService domain, GpoService gpo, Microsoft.Extensions.Configuration.IConfiguration config)
{
    public const string GpoName = "ServerGuard Portal Shortcut";
    /// <summary>Group Policy Preferences "Shortcuts" user extension (client-side extension + tool).</summary>
    public const string ShortcutsCse = "[{C418DD9D-0D14-4EFB-8FBF-CFE535C8FAC7}{CEFFA6E2-E3BD-421B-852C-6F6A79A59BC1}]";
    public const string EdgePath = @"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe";
    private const string EdgePolicy = @"HKCU\Software\Policies\Microsoft\Edge";
    private const string Ad = "ActiveDirectory";

    private sealed class State
    {
        public string? Name { get; set; }
        public string? ServerUrl { get; set; }
        public string Target { get; set; } = ShortcutTargets.Everyone;
        public string? TargetDn { get; set; }
        public string? TargetName { get; set; }
        public string? TargetSid { get; set; }
        public Guid? GpoId { get; set; }
        public DateTimeOffset? DeployedUtc { get; set; }
        public bool Deployed { get; set; }
        /// <summary>Names deployed before (renamed): deleted from desktops on the next deploy.</summary>
        public List<string> Retired { get; set; } = [];
    }

    private readonly string _file = JsonFile.PathOf("shortcuts", "portal.json");
    private State Load() => JsonFile.Load<State>(_file) ?? new State();
    private void Save(State s) => JsonFile.Save(_file, s);

    public PortalShortcutOverview Overview(int? port)
    {
        var st = Load();
        string host;
        try { host = System.Net.Dns.GetHostEntry("").HostName; } catch (System.Net.Sockets.SocketException) { host = Environment.MachineName; }
        var suggested = port is null or 443 ? $"https://{host}" : $"https://{host}:{port}";
        return new PortalShortcutOverview(st.Deployed, st.Name, st.ServerUrl, PortalUrl(st.ServerUrl ?? suggested), st.Target, st.TargetDn, st.TargetName,
            st.GpoId, st.DeployedUtc, suggested, SelfSigned());
    }

    /// <summary>True when the HTTPS certificate ServerGuard serves is self-signed (employees would see a warning).</summary>
    private bool SelfSigned()
    {
        var thumb = config["ServerGuard:Https:Thumbprint"];
        if (string.IsNullOrWhiteSpace(thumb)) return false;
        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumb.Trim(), validOnly: false);
            var self = found.Count > 0 && found[0].Subject == found[0].Issuer;
            foreach (var c in store.Certificates) c.Dispose();
            return self;
        }
        catch (System.Security.Cryptography.CryptographicException) { return false; }
    }

    /// <summary>"https://host[:port]" only: the portal path is added here. Pure, unit-tested.</summary>
    public static string NormalizeServerUrl(string? value)
    {
        if (!Uri.TryCreate((value ?? "").Trim(), UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("Server address must start with https://, e.g. https://dc1.corp.contoso.com:8443");
        if (u.IsLoopback || u.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Use the server's network name, not localhost: employees' computers cannot reach localhost.");
        if (!string.IsNullOrEmpty(u.UserInfo) || u.AbsolutePath is not ("/" or "/portal" or "/portal/") || u.Query.Length > 0 || u.Fragment.Length > 0)
            throw new ArgumentException("Enter only the server address, e.g. https://dc1.corp.contoso.com:8443");
        return u.IsDefaultPort ? $"https://{u.IdnHost}" : $"https://{u.IdnHost}:{u.Port}";
    }

    public static string PortalUrl(string serverUrl) => serverUrl.TrimEnd('/') + "/portal";

    /// <summary>Desktop shortcut name: becomes a file name on every desktop.</summary>
    public static string NormalizeName(string? value)
    {
        var n = (value ?? "").Trim();
        if (n.Length is 0 or > 60 || n.IndexOfAny([.. Path.GetInvalidFileNameChars(), '%']) >= 0 || n.EndsWith('.'))
            throw new ArgumentException("Shortcut name: up to 60 characters, without \\ / : * ? \" < > | %.");
        return n;
    }

    /// <summary>The Group Policy Preferences Shortcuts.xml (pure, unit-tested).</summary>
    public static string ShortcutsXml(string name, string portalUrl, string iconPath, string target, string? targetDn, string? targetName,
        string? targetSid, string netbios, bool remove, IEnumerable<string> retired, DateTime changed)
    {
        var stamp = changed.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        var root = new XElement("Shortcuts", new XAttribute("clsid", "{872ECB34-B2EC-401b-A585-D32574AA90EE}"));

        XElement Item(string n, bool delete, XElement? filters) => new("Shortcut",
            new XAttribute("clsid", "{4F2F7C55-2790-433e-8127-0739D1CFA327}"), new XAttribute("name", n), new XAttribute("status", n),
            new XAttribute("image", delete ? "3" : "2"), new XAttribute("changed", stamp), new XAttribute("uid", "{" + Uid(n) + "}"),
            new XAttribute("userContext", "1"), new XAttribute("removePolicy", "0"), new XAttribute("bypassErrors", "1"),
            new XElement("Properties", new XAttribute("pidl", ""), new XAttribute("targetType", "FILESYSTEM"), new XAttribute("action", delete ? "D" : "U"),
                new XAttribute("comment", "ServerGuard"), new XAttribute("shortcutKey", "0"), new XAttribute("startIn", ""),
                new XAttribute("arguments", delete ? "" : $"--app={portalUrl}"), new XAttribute("iconIndex", "0"),
                new XAttribute("targetPath", delete ? "" : EdgePath), new XAttribute("iconPath", delete ? "" : iconPath), new XAttribute("window", ""),
                new XAttribute("shortcutPath", $@"%DesktopDir%\{n}")),
            filters is { HasElements: true } ? filters : null);

        foreach (var old in retired.Where(r => !r.Equals(name, StringComparison.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase))
            root.Add(Item(old, true, null));

        var f = new XElement("Filters");
        if (target == ShortcutTargets.Group)
            f.Add(new XElement("FilterGroup", new XAttribute("bool", "AND"), new XAttribute("not", "0"), new XAttribute("name", $"{netbios}\\{targetName}"),
                new XAttribute("sid", targetSid ?? ""), new XAttribute("userContext", "1"), new XAttribute("primaryGroup", "0"), new XAttribute("localGroup", "0")));
        if (target == ShortcutTargets.Ou)
            f.Add(new XElement("FilterOrgUnit", new XAttribute("bool", "AND"), new XAttribute("not", "0"), new XAttribute("name", targetDn ?? ""),
                new XAttribute("userContext", "1"), new XAttribute("directMember", "0")));
        // Removing: no filter, so the icon also leaves desktops of users who were in the old group / OU.
        root.Add(Item(name, remove, remove ? null : f));
        return new XDeclaration("1.0", "utf-8", null) + Environment.NewLine + root.ToString();
    }

    /// <summary>Stable item id per shortcut name (GPP tracks items by uid).</summary>
    private static string Uid(string name) =>
        new Guid(System.Security.Cryptography.MD5.HashData(Encoding.UTF8.GetBytes("serverguard-shortcut:" + name.ToUpperInvariant()))).ToString().ToUpperInvariant();

    public async Task<PortalShortcutOverview> DeployAsync(PortalShortcutRequest r, int? port, CancellationToken ct)
    {
        var name = NormalizeName(r.Name);
        var server = NormalizeServerUrl(r.ServerUrl);
        string? dn = null, targetName = null, sid = null;
        switch (r.Target)
        {
            case ShortcutTargets.Everyone: break;
            case ShortcutTargets.Group:
                dn = DirectoryValidation.DistinguishedName(r.TargetDn);
                var g = await ps.InvokeAsync(PsCommand.Of("Get-ADGroup").FromModule(Ad).With("Identity", dn), ct);
                g.EnsureSuccess();
                var o = g.Objects.FirstOrDefault() ?? throw new KeyNotFoundException("Group not found.");
                sid = o.Str("SID") ?? throw new InvalidOperationException("Cannot read the group's SID.");
                targetName = o.Str("SamAccountName") ?? o.Str("Name");
                break;
            case ShortcutTargets.Ou:
                dn = DirectoryValidation.DistinguishedName(r.TargetDn);
                targetName = dn;
                break;
            default: throw new ArgumentException("Target must be everyone, group or ou.");
        }

        var st = Load();
        if (st.Deployed && st.Name is { } prev && !prev.Equals(name, StringComparison.OrdinalIgnoreCase) && !st.Retired.Contains(prev, StringComparer.OrdinalIgnoreCase))
            st.Retired.Add(prev);
        st.Retired.RemoveAll(x => x.Equals(name, StringComparison.OrdinalIgnoreCase));
        (st.Name, st.ServerUrl, st.Target, st.TargetDn, st.TargetName, st.TargetSid) = (name, server, r.Target, dn, targetName, sid);
        await WriteAsync(st, remove: false, ct);
        st.Deployed = true;
        Save(st);
        return Overview(port);
    }

    /// <summary>Takes the icon off every desktop (the GPO stays, with a "delete" item, so computers remove it).</summary>
    public async Task<PortalShortcutOverview> RemoveAsync(int? port, CancellationToken ct)
    {
        var st = Load();
        if (!st.Deployed || st.Name is null || st.ServerUrl is null) throw new ArgumentException("The shortcut is not on desktops.");
        await WriteAsync(st, remove: true, ct);
        st.Deployed = false;
        Save(st);
        return Overview(port);
    }

    private async Task WriteAsync(State st, bool remove, CancellationToken ct)
    {
        var info = await domain.GetDomainInfoAsync(ct);
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters");
        var sysvolRoot = key?.GetValue("SysVol") as string ?? throw new InvalidOperationException("This server is not a domain controller (no SYSVOL).");
        var sysvol = Path.Combine(sysvolRoot, info.DnsRoot);

        var existing = (await gpo.ListAsync(ct)).FirstOrDefault(g => g.Name.Equals(GpoName, StringComparison.OrdinalIgnoreCase));
        var id = existing?.Id ?? await gpo.CreateAsync(new NewGpoRequest(GpoName, "Desktop icon for the employee portal. Managed by ServerGuard.", null), ct);

        // Edge signs users in with their Windows account on this server (no password prompt in the portal window).
        var host = new Uri(st.ServerUrl!).Host;
        var shortHost = host.Split('.')[0];
        (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", EdgePolicy)
            .With("ValueName", "AuthServerAllowlist").With("Type", "String").With("Value", host == shortHost ? host : $"{host},{shortHost}"), ct)).EnsureSuccess();

        var gpoFolder = Path.Combine(sysvol, "Policies", $"{{{id.ToString().ToUpperInvariant()}}}");
        var prefs = Path.Combine(gpoFolder, "User", "Preferences", "Shortcuts");
        Directory.CreateDirectory(prefs);
        await using (var icon = typeof(PortalShortcutService).Assembly.GetManifestResourceStream("ServerGuard.Shortcuts.portal.ico")
                                ?? throw new InvalidOperationException("Portal icon missing from the build."))
        await using (var file = File.Create(Path.Combine(prefs, "portal.ico")))
            await icon.CopyToAsync(file, ct);
        var iconPath = $@"\\{info.DnsRoot}\SYSVOL\{info.DnsRoot}\Policies\{{{id.ToString().ToUpperInvariant()}}}\User\Preferences\Shortcuts\portal.ico";
        var xml = ShortcutsXml(st.Name!, PortalUrl(st.ServerUrl!), iconPath, st.Target, st.TargetDn, st.TargetName, st.TargetSid, info.NetBiosName,
            remove, st.Retired, DateTime.UtcNow);
        await File.WriteAllTextAsync(Path.Combine(prefs, "Shortcuts.xml"), xml, new UTF8Encoding(false), ct);

        var gpoDn = $"CN={{{id.ToString().ToUpperInvariant()}}},CN=Policies,CN=System,{info.DistinguishedName}";
        var read = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("Identity", gpoDn).With("Properties", new[] { "versionNumber", "gPCUserExtensionNames" }), ct);
        read.EnsureSuccess();
        var obj = read.Objects.FirstOrDefault() ?? throw new InvalidOperationException($"GPO object not found in AD: {gpoDn}");
        var version = NextUserVersion(int.TryParse(obj.GetValueOrDefault("versionNumber")?.ToString(), out var v) ? v : 0);
        var extensions = AgentRollout.MergeExtensionNames(obj.GetValueOrDefault("gPCUserExtensionNames")?.ToString(), ShortcutsCse);
        (await ps.InvokeAsync(PsCommand.Of("Set-ADObject").FromModule(Ad).With("Identity", gpoDn)
            .With("Replace", new System.Collections.Hashtable { ["versionNumber"] = version, ["gPCUserExtensionNames"] = extensions }), ct)).EnsureSuccess();
        await File.WriteAllTextAsync(Path.Combine(gpoFolder, "GPT.INI"), $"[General]\r\nVersion={version}\r\ndisplayName={GpoName}\r\n", Encoding.ASCII, ct);

        var links = (await gpo.GetLinksAsync(ct)).GetValueOrDefault(id) ?? [];
        if (!links.Any(l => l.TargetDn.Equals(info.DistinguishedName, StringComparison.OrdinalIgnoreCase)))
            await gpo.LinkAsync(id, new LinkRequest(info.DistinguishedName, true, false), ct);

        st.GpoId = id;
        st.DeployedUtc = DateTimeOffset.UtcNow;
    }

    /// <summary>Raises the user part of a GPO version (high 16 bits). Pure, unit-tested.</summary>
    public static int NextUserVersion(int current)
    {
        var user = ((current >> 16) & 0xFFFF) + 1;
        return ((user & 0xFFFF) << 16) | (current & 0xFFFF);
    }
}
