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
public sealed record PrinterAssignment(Guid Id, string Unc, string Target, string? TargetDn, string? TargetName, string? TargetSid, bool Default, Guid? TargetBranch = null);

public sealed record PrinterAssignmentRequest(string Unc, string Target, string? TargetDn, bool Default, string? TargetName = null, Guid? TargetBranch = null);

/// <summary>A printer ServerGuard knows: created by it (<paramref name="Managed"/>) or registered (an existing share), and its branch (null = General).</summary>
public sealed record PrinterRecord(Guid Id, string Unc, Guid? BranchId, bool Managed, string? Host, string? Driver);

public sealed record RegisterPrinterRequest(string Unc, Guid? BranchId);

public sealed record PrinterView(Guid? Id, string Name, string Unc, string? Driver, string? Location, string? Status, string? Port, Guid? BranchId, bool Managed, bool OnServer);

public sealed record PrinterBranch(Guid Id, string Name, string Prefix, bool HasOu);

public sealed record PrinterOverview(
    string PrintServer, bool Local, IReadOnlyList<PrinterView> Printers, IReadOnlyList<PrinterBranch> Branches, IReadOnlyList<PrinterAssignment> Assignments,
    bool Deployed, Guid? GpoId, DateTimeOffset? DeployedUtc, bool AllowServerDrivers, string? Error);

public sealed record PrinterBranchInfo(Guid Id, string Name, string Prefix, string? OuDn);

/// <summary>The branches printers can belong to, and the machines of a branch (for "refresh now").</summary>
public interface IPrinterBranches
{
    IReadOnlyList<PrinterBranchInfo> Branches();
    IReadOnlyList<string> Machines(Guid branchId);
}

public static class PrinterTargets
{
    public const string Everyone = "everyone", Branch = "branch", Computer = "computer", ComputerGroup = "computerGroup",
        User = "user", UserGroup = "userGroup", UserOu = "userOu";
    /// <summary>Stored by older versions; read as <see cref="UserGroup"/> and <see cref="UserOu"/>.</summary>
    public const string Group = "group", Ou = "ou";

    public static string Normalize(string target) => target switch { Group => UserGroup, Ou => UserOu, _ => target };
}

/// <summary>
/// Printer deployment with Group Policy Preferences: one GPO "ServerGuard Printers" (linked to the domain) holds every
/// shared printer with item-level targeting (AD group or OU), so users get the right printers at sign-in, optionally as
/// their default. Optional "Package Point and Print" setting lets users install package-aware drivers from the
/// approved print server only (the safe setting after PrintNightmare).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PrinterService(IPowerShellExecutor ps, DomainService domain, GpoService gpo, IPrinterBranches branches)
{
    public const string GpoName = "ServerGuard Printers";
    /// <summary>Group Policy Preferences "Printers" user extension (client-side extension + tool).</summary>
    public const string PrintersCse = "[{00000000-0000-0000-0000-000000000000}{A8C42CEA-CDB8-4388-97F4-5831F933DA84}][{BC75B1ED-5833-4858-9BB8-CBF0B166DF9D}{A8C42CEA-CDB8-4388-97F4-5831F933DA84}]";
    private const string Ad = "ActiveDirectory";

    private sealed class State
    {
        public string? PrintServer { get; set; }
        public List<PrinterAssignment> Assignments { get; set; } = [];
        public List<PrinterRecord> Printers { get; set; } = [];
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
        IReadOnlyList<SharedPrinter> shared = [];
        string? error = null;
        try { shared = await PrintersAsync(ps0, ct); }
        catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException) { error = ex.Message; }
        if (!string.IsNullOrWhiteSpace(server) && error is null && st.PrintServer != ps0) { st.PrintServer = ps0; Save(st); }

        var known = branches.Branches().Select(b => b.Id).ToHashSet();
        // A printer whose branch was deleted shows under General, where it can be moved or removed.
        var records = st.Printers.Select(p => p.BranchId is { } b && !known.Contains(b) ? p with { BranchId = null } : p)
            .ToDictionary(p => p.Unc, StringComparer.OrdinalIgnoreCase);
        var views = shared.Select(p => records.TryGetValue(p.Unc, out var r)
                ? new PrinterView(r.Id, p.Name, p.Unc, p.Driver, p.Location, p.Status, p.Port, r.BranchId, r.Managed, true)
                : new PrinterView(null, p.Name, p.Unc, p.Driver, p.Location, p.Status, p.Port, null, false, true)).ToList();
        var listed = views.Select(v => v.Unc).ToHashSet(StringComparer.OrdinalIgnoreCase);
        views.AddRange(records.Values.Where(r => !listed.Contains(r.Unc))
            .Select(r => new PrinterView(r.Id, r.Unc[(r.Unc.LastIndexOf('\\') + 1)..], r.Unc, r.Driver, null, null, null, r.BranchId, r.Managed, false)));
        var branchList = branches.Branches().Select(b => new PrinterBranch(b.Id, b.Name, b.Prefix, !string.IsNullOrWhiteSpace(b.OuDn))).ToList();
        return new PrinterOverview(ps0, IsLocal(ps0), views, branchList, st.Assignments, st.GpoId is not null, st.GpoId, st.DeployedUtc, st.AllowServerDrivers, error);
    }

    public static bool IsLocal(string server) => server.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase)
        || server.Equals("localhost", StringComparison.OrdinalIgnoreCase);

    private PrinterBranchInfo? BranchOf(Guid? id) => id is { } b ? branches.Branches().FirstOrDefault(x => x.Id == b) : null;

    /// <summary>Adds an existing share (on the print server or any machine) to ServerGuard, or moves a known printer to another branch.</summary>
    public async Task<PrinterRecord> RegisterAsync(RegisterPrinterRequest r, CancellationToken ct)
    {
        var unc = PrinterRules.Unc(r.Unc);
        if (r.BranchId is not null && BranchOf(r.BranchId) is null) throw new KeyNotFoundException("Branch not found.");
        string? driver = null;
        var host = PrinterRules.HostOf(unc);
        try
        {
            var cmd = PsCommand.Of("Get-Printer").FromModule("PrintManagement").With("Name", unc[(unc.LastIndexOf('\\') + 1)..]);
            if (!IsLocal(host)) cmd = cmd.With("ComputerName", host);
            var res = await ps.InvokeAsync(cmd, ct);
            if (res.Success) driver = res.Objects.FirstOrDefault()?.Str("DriverName");
        }
        catch (PowerShellExecutionException) { } // the host may be off or unreachable: still saved, without details
        var st = Load();
        var existing = st.Printers.FindIndex(p => p.Unc.Equals(unc, StringComparison.OrdinalIgnoreCase));
        PrinterRecord rec;
        if (existing >= 0 && st.Printers[existing].BranchId != r.BranchId)
        {
            var assigned = st.Assignments.Where(a => a.Unc.Equals(unc, StringComparison.OrdinalIgnoreCase)).ToList();
            if (assigned.Any(a => PrinterTargets.Normalize(a.Target) == PrinterTargets.Branch))
                throw new ArgumentException("This printer is given to its branch. Remove that assignment first, then move it.");
            if (assigned.Count > 0 && r.BranchId is not null && string.IsNullOrWhiteSpace(BranchOf(r.BranchId)?.OuDn))
                throw new ArgumentException($"Give branch {BranchOf(r.BranchId)?.Name} an OU first (Branches).");
        }
        if (existing >= 0)
        {
            rec = st.Printers[existing] with { BranchId = r.BranchId, Driver = driver ?? st.Printers[existing].Driver };
            st.Printers[existing] = rec;
        }
        else
        {
            rec = new PrinterRecord(Guid.NewGuid(), unc, r.BranchId, false, host, driver);
            st.Printers.Add(rec);
        }
        Save(st);
        return rec;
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
        var unc = PrinterRules.Unc(r.Unc);
        var target = PrinterTargets.Normalize(r.Target ?? "");
        var st = Load();
        var printer = st.Printers.FirstOrDefault(p => p.Unc.Equals(unc, StringComparison.OrdinalIgnoreCase));
        if (printer?.BranchId is { } pb && string.IsNullOrWhiteSpace(BranchOf(pb)?.OuDn))
            throw new ArgumentException($"Give branch {BranchOf(pb)?.Name ?? pb.ToString()} an OU first (Branches).");
        string? dn = null, name = null, sid = null;
        Guid? branch = null;
        switch (target)
        {
            case PrinterTargets.Everyone: break;
            case PrinterTargets.Branch:
                var b = BranchOf(r.TargetBranch) ?? throw new KeyNotFoundException("Branch not found.");
                if (string.IsNullOrWhiteSpace(b.OuDn)) throw new ArgumentException($"Give branch {b.Name} an OU first (Branches).");
                if (printer?.BranchId is { } own && own != b.Id) throw new ArgumentException("A branch printer can only be given to its own branch.");
                branch = b.Id;
                name = b.Name;
                break;
            case PrinterTargets.Computer:
                name = DirectoryValidation.ComputerName(r.TargetName);
                var c = await ps.InvokeAsync(PsCommand.Of("Get-ADComputer").FromModule(Ad).With("Identity", name), ct);
                c.EnsureSuccess();
                if (c.Objects.Count == 0) throw new KeyNotFoundException("Computer not found.");
                break;
            case PrinterTargets.ComputerGroup or PrinterTargets.UserGroup:
                dn = DirectoryValidation.DistinguishedName(r.TargetDn);
                var g = await ps.InvokeAsync(PsCommand.Of("Get-ADGroup").FromModule(Ad).With("Identity", dn), ct);
                g.EnsureSuccess();
                var o = g.Objects.FirstOrDefault() ?? throw new KeyNotFoundException("Group not found.");
                sid = o.Str("SID") ?? throw new InvalidOperationException("Cannot read the group's SID.");
                name = o.Str("SamAccountName") ?? o.Str("Name");
                break;
            case PrinterTargets.User:
                var sam = DirectoryValidation.Sam(r.TargetName);
                var u = await ps.InvokeAsync(PsCommand.Of("Get-ADUser").FromModule(Ad).With("Identity", sam), ct);
                u.EnsureSuccess();
                var uo = u.Objects.FirstOrDefault() ?? throw new KeyNotFoundException("User not found.");
                sid = uo.Str("SID") ?? throw new InvalidOperationException("Cannot read the user's SID.");
                name = uo.Str("SamAccountName") ?? sam;
                break;
            case PrinterTargets.UserOu:
                dn = DirectoryValidation.DistinguishedName(r.TargetDn);
                name = dn;
                break;
            default: throw new ArgumentException("Target must be everyone, branch, computer, computerGroup, user, userGroup or userOu.");
        }
        if (st.Assignments.Any(a => a.Unc.Equals(unc, StringComparison.OrdinalIgnoreCase) && PrinterTargets.Normalize(a.Target) == target
                && string.Equals(a.TargetDn, dn, StringComparison.OrdinalIgnoreCase) && string.Equals(a.TargetName, name, StringComparison.OrdinalIgnoreCase) && a.TargetBranch == branch))
            throw new ArgumentException("This printer is already assigned to that target.");
        var a = new PrinterAssignment(Guid.NewGuid(), unc, target, dn, name, sid, r.Default, branch);
        st.Assignments.Add(a);
        Save(st);
        return a;
    }

    public Task<IReadOnlyList<PrinterDriverInfo>> DriversAsync(CancellationToken ct) => new PrintServerAdmin(ps).DriversAsync(ct);

    /// <summary>Creates a printer on the print server (only when it is this machine) and records it under its branch.</summary>
    public async Task<PrinterRecord> CreateAsync(CreatePrinterRequest r, CancellationToken ct)
    {
        var server = Load().PrintServer ?? Environment.MachineName;
        if (!IsLocal(server)) throw new InvalidOperationException($"Printers can be created only on this server ({Environment.MachineName}); the print server is {server}.");
        var branch = r.BranchId is null ? null : BranchOf(r.BranchId) ?? throw new KeyNotFoundException("Branch not found.");
        var share = await new PrintServerAdmin(ps).CreateAsync(r, branch?.Prefix, branch?.Name, ct);
        var unc = $"\\\\{Environment.MachineName}\\{share}";
        var st = Load();
        st.Printers.RemoveAll(p => p.Unc.Equals(unc, StringComparison.OrdinalIgnoreCase));
        var rec = new PrinterRecord(Guid.NewGuid(), unc, branch?.Id, true, r.Host.Trim(), r.Driver.Trim());
        st.Printers.Add(rec);
        Save(st);
        return rec;
    }

    /// <summary>Forgets a printer and its assignments; also removes it from the print server when ServerGuard created it there.</summary>
    public async Task<bool> DeleteAsync(Guid id, bool fromServer, CancellationToken ct)
    {
        var st = Load();
        var rec = st.Printers.FirstOrDefault(p => p.Id == id);
        if (rec is null) return false;
        if (fromServer && rec.Managed && IsLocal(PrinterRules.HostOf(rec.Unc)))
            _ = await new PrintServerAdmin(ps).DeleteAsync(rec.Unc[(rec.Unc.LastIndexOf('\\') + 1)..], ct);
        st = Load();
        st.Printers.RemoveAll(p => p.Id == id);
        st.Assignments.RemoveAll(a => a.Unc.Equals(rec.Unc, StringComparison.OrdinalIgnoreCase));
        Save(st);
        return true;
    }

    public bool Remove(Guid id)
    {
        var st = Load();
        if (st.Assignments.RemoveAll(a => a.Id == id) == 0) return false;
        Save(st);
        return true;
    }

    /// <summary>
    /// The Group Policy Preferences Printers.xml (pure, unit-tested). One item per printer (its assignments ORed, so a
    /// printer assigned twice stays while either matches), "remove when no longer applied", action Update (a hand-made
    /// connection is not deleted and recreated). A printer of a branch also needs the PC in that branch's computer OU.
    /// When some assignment sets the default, a default item (same printer, no removePolicy) comes first.
    /// </summary>
    public static string PrintersXml(IEnumerable<PrinterAssignment> assignments, Func<string, string?> branchOuOfPrinter, Func<Guid, string?> ouOfBranch,
        string netbios, DateTime changed)
    {
        var stamp = changed.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        var root = new XElement("Printers", new XAttribute("clsid", "{1F577D12-3D1B-471e-A1B7-060317597B9C}"));
        foreach (var group in assignments.GroupBy(a => a.Unc, StringComparer.OrdinalIgnoreCase))
        {
            var unc = group.First().Unc;
            var all = group.ToList();
            var branchOu = branchOuOfPrinter(unc);
            var defaults = all.Where(a => a.Default).ToList();
            if (defaults.Count > 0) root.Add(Item(unc, defaults, branchOu, true));
            root.Add(Item(unc, all, branchOu, false));
        }
        return new XDeclaration("1.0", "utf-8", null) + Environment.NewLine + root.ToString();

        XElement Item(string unc, List<PrinterAssignment> targets, string? branchOu, bool isDefault)
        {
            var share = unc[(unc.LastIndexOf('\\') + 1)..];
            var filters = new XElement("Filters");
            if (!targets.Any(a => PrinterTargets.Normalize(a.Target) == PrinterTargets.Everyone))
                filters.Add(new XElement("FilterCollection", new XAttribute("bool", "AND"), new XAttribute("not", "0"), targets.Select(a => Filter(a, unc))));
            if (branchOu is not null)
                filters.Add(new XElement("FilterOrgUnit", new XAttribute("bool", "AND"), new XAttribute("not", "0"), new XAttribute("name", branchOu),
                    new XAttribute("userContext", "0"), new XAttribute("directMember", "0")));
            return new XElement("SharedPrinter",
                new XAttribute("clsid", "{9A5E9697-9095-436d-A0EE-4D128FDFBCE5}"), new XAttribute("name", share), new XAttribute("status", share), new XAttribute("image", "2"),
                new XAttribute("changed", stamp), new XAttribute("uid", "{" + PrinterRules.ItemUid(unc, isDefault).ToString().ToUpperInvariant() + "}"),
                new XAttribute("bypassErrors", "1"), new XAttribute("userContext", "1"), isDefault ? null : new XAttribute("removePolicy", "1"),
                new XElement("Properties", new XAttribute("action", "U"), new XAttribute("comment", ""), new XAttribute("path", unc), new XAttribute("location", ""),
                    new XAttribute("default", isDefault ? "1" : "0"), new XAttribute("skipLocal", "0"), new XAttribute("deleteAll", "0"), new XAttribute("persistent", "0"),
                    new XAttribute("deleteMaps", "0"), new XAttribute("port", "")),
                filters.HasElements ? filters : null);
        }

        XElement Filter(PrinterAssignment a, string unc)
        {
            XAttribute Or() => new("bool", "OR");
            XAttribute Not() => new("not", "0");
            return PrinterTargets.Normalize(a.Target) switch
            {
                PrinterTargets.Branch => new XElement("FilterOrgUnit", Or(), Not(),
                    new XAttribute("name", (a.TargetBranch is { } b ? ouOfBranch(b) : null) ?? throw new ArgumentException($"The branch of an assignment of {unc} has no OU: give the branch an OU first (Branches).")),
                    new XAttribute("userContext", "0"), new XAttribute("directMember", "0")),
                PrinterTargets.Computer => new XElement("FilterComputer", Or(), Not(), new XAttribute("type", "NETBIOS"), new XAttribute("name", a.TargetName ?? "")),
                PrinterTargets.ComputerGroup => new XElement("FilterGroup", Or(), Not(), new XAttribute("name", $"{netbios}\\{a.TargetName}"),
                    new XAttribute("sid", a.TargetSid ?? ""), new XAttribute("userContext", "0"), new XAttribute("primaryGroup", "0"), new XAttribute("localGroup", "0")),
                PrinterTargets.User => new XElement("FilterUser", Or(), Not(), new XAttribute("name", $"{netbios}\\{a.TargetName}"), new XAttribute("sid", a.TargetSid ?? "")),
                PrinterTargets.UserGroup => new XElement("FilterGroup", Or(), Not(), new XAttribute("name", $"{netbios}\\{a.TargetName}"),
                    new XAttribute("sid", a.TargetSid ?? ""), new XAttribute("userContext", "1"), new XAttribute("primaryGroup", "0"), new XAttribute("localGroup", "0")),
                PrinterTargets.UserOu => new XElement("FilterOrgUnit", Or(), Not(), new XAttribute("name", a.TargetDn ?? ""),
                    new XAttribute("userContext", "1"), new XAttribute("directMember", "0")),
                _ => throw new ArgumentException($"Unknown printer target '{a.Target}'."),
            };
        }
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
        var id = existing?.Id ?? await gpo.CreateAsync(new NewGpoRequest(GpoName, "Printers for branches, computers and users. Managed by ServerGuard.", null), ct);

        // Branch printers need their branch OU; a branch printer only reaches PCs of its branch.
        var branchOus = branches.Branches().ToDictionary(b => b.Id, b => string.IsNullOrWhiteSpace(b.OuDn) ? null : b.OuDn);
        var printerBranch = st.Printers.ToDictionary(p => p.Unc, p => p.BranchId, StringComparer.OrdinalIgnoreCase);
        string? BranchOuOfPrinter(string unc)
        {
            if (printerBranch.GetValueOrDefault(unc) is not { } b) return null;
            if (!branchOus.TryGetValue(b, out var ou)) throw new ArgumentException($"The branch of {unc} was deleted: move the printer to a branch or General first.");
            return ou ?? throw new ArgumentException($"The branch of {unc} has no OU: give the branch an OU first (Branches).");
        }
        var xml = PrintersXml(st.Assignments, BranchOuOfPrinter, b => branchOus.GetValueOrDefault(b), info.NetBiosName, DateTime.UtcNow);

        // Drivers: since PrintNightmare only admins may install them, unless the admin allows it here, from the approved print servers only.
        var servers = ApprovedServers(st.PrintServer ?? Environment.MachineName, st.Assignments.Select(a => a.Unc));
        const string pkg = @"HKLM\Software\Policies\Microsoft\Windows NT\Printers\PackagePointAndPrint";
        const string pnp = @"HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint";
        if (allowServerDrivers)
        {
            await SetReg(id, pkg, "PackagePointAndPrintOnly", 1, ct);
            await SetReg(id, pkg, "PackagePointAndPrintServerList", 1, ct);
            // Start the approved list from scratch so a host that is no longer used stops being trusted.
            await ps.InvokeAsync(PsCommand.Of("Remove-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", pkg + @"\ListofServers"), ct);
            foreach (var s in servers)
                (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", pkg + @"\ListofServers")
                    .With("ValueName", s).With("Type", "String").With("Value", s), ct)).EnsureSuccess();
            await SetReg(id, pnp, "RestrictDriverInstallationToAdministrators", 0, ct);
            await SetReg(id, pnp, "Restricted", 1, ct);
            await SetReg(id, pnp, "TrustedServers", 1, ct);
            (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", pnp)
                .With("ValueName", "ServerList").With("Type", "String").With("Value", string.Join(';', servers)), ct)).EnsureSuccess();
            await SetReg(id, pnp, "NoWarningNoElevationOnInstall", 0, ct);
            await SetReg(id, pnp, "UpdatePromptSettings", 0, ct);
        }
        else
        {
            // Turned off (or never on): take the values away; a key that is not there is fine.
            foreach (var k in new[] { pkg + @"\ListofServers", pnp, pkg })
                await ps.InvokeAsync(PsCommand.Of("Remove-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", k), ct);
        }
        // Windows 10/11 would otherwise move the default printer on its own and undo the default set here.
        await SetReg(id, @"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows", "LegacyDefaultPrinterMode", 1, ct);

        var gpoFolder = Path.Combine(sysvol, "Policies", $"{{{id.ToString().ToUpperInvariant()}}}");
        var prefs = Path.Combine(gpoFolder, "User", "Preferences", "Printers");
        Directory.CreateDirectory(prefs);
        await File.WriteAllTextAsync(Path.Combine(prefs, "Printers.xml"), xml, new UTF8Encoding(false), ct);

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

    /// <summary>The print server and every host a printer is assigned from (pure, unit-tested).</summary>
    public static IReadOnlyList<string> ApprovedServers(string printServer, IEnumerable<string> uncs) =>
        [.. new[] { printServer }.Concat(uncs.Select(PrinterRules.HostOf)).Distinct(StringComparer.OrdinalIgnoreCase)];

    private async Task SetReg(Guid id, string key, string name, int value, CancellationToken ct) =>
        (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", key)
            .With("ValueName", name).With("Type", "DWord").With("Value", value), ct)).EnsureSuccess();
}
