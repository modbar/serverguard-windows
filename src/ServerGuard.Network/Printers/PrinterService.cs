using System.Runtime.Versioning;
using System.Text;
using System.Xml.Linq;
using Microsoft.Win32;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Software;

namespace ServerGuard.Network.Printers;

public sealed record SharedPrinter(string Name, string Unc, string? Driver, string? Location, string? Comment, string? Status, string? Port);

/// <summary>Who gets a printer: everyone, members of an AD group, or users in an OU.</summary>
public sealed record PrinterAssignment(Guid Id, string Unc, string Target, string? TargetDn, string? TargetName, string? TargetSid, bool Default);

public sealed record PrinterAssignmentRequest(string Unc, string Target, string? TargetDn, bool Default);

public sealed record PrinterOverview(
    string PrintServer, IReadOnlyList<SharedPrinter> Printers, IReadOnlyList<PrinterAssignment> Assignments, bool Deployed, Guid? GpoId,
    DateTimeOffset? DeployedUtc, bool AllowServerDrivers, string? Error);

public static class PrinterTargets
{
    public const string Everyone = "everyone", Group = "group", Ou = "ou";
}

/// <summary>
/// Printer deployment with Group Policy Preferences: one GPO "ServerGuard Printers" (linked to the domain) holds every
/// shared printer with item-level targeting (AD group or OU), so users get the right printers at sign-in, optionally as
/// their default. Optional "Package Point and Print" setting lets users install package-aware drivers from the
/// approved print server only (the safe setting after PrintNightmare).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PrinterService(IPowerShellExecutor ps, DomainService domain, GpoService gpo)
{
    public const string GpoName = "ServerGuard Printers";
    /// <summary>Group Policy Preferences "Printers" user extension (client-side extension + tool).</summary>
    public const string PrintersCse = "[{00000000-0000-0000-0000-000000000000}{A8C42CEA-CDB8-4388-97F4-5831F933DA84}][{BC75B1ED-5833-4858-9BB8-CBF0B166DF9D}{A8C42CEA-CDB8-4388-97F4-5831F933DA84}]";
    private const string Ad = "ActiveDirectory";

    private sealed class State
    {
        public string? PrintServer { get; set; }
        public List<PrinterAssignment> Assignments { get; set; } = [];
        public Guid? GpoId { get; set; }
        public DateTimeOffset? DeployedUtc { get; set; }
        public bool AllowServerDrivers { get; set; }
    }

    private readonly string _file = JsonFile.PathOf("network", "printers.json");
    private State Load() => JsonFile.Load<State>(_file) ?? new State();
    private void Save(State s) => JsonFile.Save(_file, s);

    public async Task<PrinterOverview> OverviewAsync(string? server, CancellationToken ct)
    {
        var st = Load();
        var ps0 = DirectoryValidation.ComputerName(string.IsNullOrWhiteSpace(server) ? st.PrintServer ?? Environment.MachineName : server);
        IReadOnlyList<SharedPrinter> printers = [];
        string? error = null;
        try { printers = await PrintersAsync(ps0, ct); }
        catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException) { error = ex.Message; }
        if (!string.IsNullOrWhiteSpace(server) && error is null && st.PrintServer != ps0) { st.PrintServer = ps0; Save(st); }
        return new PrinterOverview(ps0, printers, st.Assignments, st.GpoId is not null, st.GpoId, st.DeployedUtc, st.AllowServerDrivers, error);
    }

    private async Task<IReadOnlyList<SharedPrinter>> PrintersAsync(string server, CancellationToken ct)
    {
        var cmd = PsCommand.Of("Get-Printer").FromModule("PrintManagement");
        if (!server.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase)) cmd = cmd.With("ComputerName", server);
        var r = await ps.InvokeAsync(cmd, ct);
        if (!r.Success) throw new InvalidOperationException($"Cannot list the printers on {server}: {string.Join(" ", r.Errors)} (is the Print Server role installed and the Print Spooler running?)");
        return [.. r.Objects.Where(o => o.Bool("Shared"))
            .Select(o => new SharedPrinter(o.Req("Name"), $"\\\\{server}\\{o.Str("ShareName") ?? o.Req("Name")}", o.Str("DriverName"), o.Str("Location"), o.Str("Comment"),
                o.Str("PrinterStatus"), o.Str("PortName")))
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)];
    }

    public async Task<PrinterAssignment> AddAsync(PrinterAssignmentRequest r, CancellationToken ct)
    {
        var unc = r.Unc?.Trim() ?? "";
        if (!System.Text.RegularExpressions.Regex.IsMatch(unc, @"^\\\\[A-Za-z0-9\-\.]{1,253}\\[^\\/:*?""<>|]{1,80}$")) throw new ArgumentException(@"Printer path must look like \\server\printer.");
        string? dn = null, name = null, sid = null;
        switch (r.Target)
        {
            case PrinterTargets.Everyone: break;
            case PrinterTargets.Group:
                dn = DirectoryValidation.DistinguishedName(r.TargetDn);
                var g = await ps.InvokeAsync(PsCommand.Of("Get-ADGroup").FromModule(Ad).With("Identity", dn), ct);
                g.EnsureSuccess();
                var o = g.Objects.FirstOrDefault() ?? throw new KeyNotFoundException("Group not found.");
                sid = o.Str("SID") ?? throw new InvalidOperationException("Cannot read the group's SID.");
                name = o.Str("SamAccountName") ?? o.Str("Name");
                break;
            case PrinterTargets.Ou:
                dn = DirectoryValidation.DistinguishedName(r.TargetDn);
                name = dn;
                break;
            default: throw new ArgumentException("Target must be everyone, group or ou.");
        }
        var st = Load();
        if (st.Assignments.Any(a => a.Unc.Equals(unc, StringComparison.OrdinalIgnoreCase) && a.Target == r.Target && string.Equals(a.TargetDn, dn, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("This printer is already assigned to that target.");
        var a = new PrinterAssignment(Guid.NewGuid(), unc, r.Target, dn, name, sid, r.Default);
        st.Assignments.Add(a);
        Save(st);
        return a;
    }

    public bool Remove(Guid id)
    {
        var st = Load();
        if (st.Assignments.RemoveAll(a => a.Id == id) == 0) return false;
        Save(st);
        return true;
    }

    /// <summary>The Group Policy Preferences Printers.xml (pure, unit-tested).</summary>
    public static string PrintersXml(IEnumerable<PrinterAssignment> assignments, string netbios, DateTime changed)
    {
        var stamp = changed.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        var root = new XElement("Printers", new XAttribute("clsid", "{1F577D12-3D1B-471e-A1B7-060317597B9C}"));
        foreach (var a in assignments)
        {
            var share = a.Unc[(a.Unc.LastIndexOf('\\') + 1)..];
            var filters = new XElement("Filters");
            if (a.Target == PrinterTargets.Group)
                filters.Add(new XElement("FilterGroup", new XAttribute("bool", "AND"), new XAttribute("not", "0"), new XAttribute("name", $"{netbios}\\{a.TargetName}"),
                    new XAttribute("sid", a.TargetSid ?? ""), new XAttribute("userContext", "1"), new XAttribute("primaryGroup", "0"), new XAttribute("localGroup", "0")));
            if (a.Target == PrinterTargets.Ou)
                filters.Add(new XElement("FilterOrgUnit", new XAttribute("bool", "AND"), new XAttribute("not", "0"), new XAttribute("name", a.TargetDn ?? ""),
                    new XAttribute("userContext", "1"), new XAttribute("directMember", "0")));
            root.Add(new XElement("SharedPrinter",
                new XAttribute("clsid", "{9A5E9697-9095-436d-A0EE-4D128FDFBCE5}"), new XAttribute("name", share), new XAttribute("status", share), new XAttribute("image", "2"),
                new XAttribute("changed", stamp), new XAttribute("uid", "{" + a.Id.ToString().ToUpperInvariant() + "}"), new XAttribute("bypassErrors", "1"), new XAttribute("userContext", "1"),
                new XElement("Properties", new XAttribute("action", "R"), new XAttribute("comment", ""), new XAttribute("path", a.Unc), new XAttribute("location", ""),
                    new XAttribute("default", a.Default ? "1" : "0"), new XAttribute("skipLocal", "0"), new XAttribute("deleteAll", "0"), new XAttribute("persistent", "0"),
                    new XAttribute("deleteMaps", "0"), new XAttribute("port", "")),
                filters.HasElements ? filters : null));
        }
        return new XDeclaration("1.0", "utf-8", null) + Environment.NewLine + root.ToString();
    }

    /// <summary>Raises the user part of a GPO version (high 16 bits). Pure, unit-tested.</summary>
    public static int NextUserVersion(int current)
    {
        var user = ((current >> 16) & 0xFFFF) + 1;
        return ((user & 0xFFFF) << 16) | (current & 0xFFFF);
    }

    public async Task<PrinterOverview> DeployAsync(bool allowServerDrivers, CancellationToken ct)
    {
        var st = Load();
        if (st.Assignments.Count == 0) throw new ArgumentException("Assign at least one printer first.");
        var info = await domain.GetDomainInfoAsync(ct);
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters");
        var sysvolRoot = key?.GetValue("SysVol") as string ?? throw new InvalidOperationException("This server is not a domain controller (no SYSVOL).");
        var sysvol = Path.Combine(sysvolRoot, info.DnsRoot);

        var existing = (await gpo.ListAsync(ct)).FirstOrDefault(g => g.Name.Equals(GpoName, StringComparison.OrdinalIgnoreCase));
        var id = existing?.Id ?? await gpo.CreateAsync(new NewGpoRequest(GpoName, "Printers for users (by group or OU). Managed by ServerGuard.", null), ct);

        // Optional: package-aware drivers may be installed by users, from the approved print servers only.
        var servers = st.Assignments.Select(a => a.Unc.TrimStart('\\').Split('\\')[0]).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        const string pkg = @"HKLM\Software\Policies\Microsoft\Windows NT\Printers\PackagePointAndPrint";
        if (allowServerDrivers)
        {
            await SetReg(id, pkg, "PackagePointAndPrintOnly", 1, ct);
            await SetReg(id, pkg, "PackagePointAndPrintServerList", 1, ct);
            foreach (var s in servers)
                (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", pkg + @"\ListofServers")
                    .With("ValueName", s).With("Type", "String").With("Value", s), ct)).EnsureSuccess();
        }

        var gpoFolder = Path.Combine(sysvol, "Policies", $"{{{id.ToString().ToUpperInvariant()}}}");
        var prefs = Path.Combine(gpoFolder, "User", "Preferences", "Printers");
        Directory.CreateDirectory(prefs);
        await File.WriteAllTextAsync(Path.Combine(prefs, "Printers.xml"), PrintersXml(st.Assignments, info.NetBiosName, DateTime.UtcNow), new UTF8Encoding(false), ct);

        var gpoDn = $"CN={{{id.ToString().ToUpperInvariant()}}},CN=Policies,CN=System,{info.DistinguishedName}";
        var read = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("Identity", gpoDn).With("Properties", new[] { "versionNumber", "gPCUserExtensionNames" }), ct);
        read.EnsureSuccess();
        var obj = read.Objects.FirstOrDefault() ?? throw new InvalidOperationException($"GPO object not found in AD: {gpoDn}");
        var version = NextUserVersion(int.TryParse(obj.GetValueOrDefault("versionNumber")?.ToString(), out var v) ? v : 0);
        var extensions = AgentRollout.MergeExtensionNames(obj.GetValueOrDefault("gPCUserExtensionNames")?.ToString(), PrintersCse);
        (await ps.InvokeAsync(PsCommand.Of("Set-ADObject").FromModule(Ad).With("Identity", gpoDn)
            .With("Replace", new System.Collections.Hashtable { ["versionNumber"] = version, ["gPCUserExtensionNames"] = extensions }), ct)).EnsureSuccess();
        await File.WriteAllTextAsync(Path.Combine(gpoFolder, "GPT.INI"), $"[General]\r\nVersion={version}\r\ndisplayName={GpoName}\r\n", Encoding.ASCII, ct);

        var links = (await gpo.GetLinksAsync(ct)).GetValueOrDefault(id) ?? [];
        if (!links.Any(l => l.TargetDn.Equals(info.DistinguishedName, StringComparison.OrdinalIgnoreCase)))
            await gpo.LinkAsync(id, new LinkRequest(info.DistinguishedName, true, false), ct);

        st = Load();
        st.GpoId = id;
        st.DeployedUtc = DateTimeOffset.UtcNow;
        st.AllowServerDrivers = allowServerDrivers;
        Save(st);
        return await OverviewAsync(null, ct);
    }

    private async Task SetReg(Guid id, string key, string name, int value, CancellationToken ct) =>
        (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", key)
            .With("ValueName", name).With("Type", "DWord").With("Value", value), ct)).EnsureSuccess();
}
