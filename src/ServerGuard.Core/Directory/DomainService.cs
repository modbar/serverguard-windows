using ServerGuard.Core.Execution;
using V = ServerGuard.Core.Directory.DirectoryValidation;

namespace ServerGuard.Core.Directory;

/// <summary>Server role / forest operations: status, prerequisites, AD DS role install, promotion, rename, restart.</summary>
public sealed class DomainService(IPowerShellExecutor ps)
{
    public const string AdModule = "ActiveDirectory";
    private static readonly TimeSpan Long = TimeSpan.FromMinutes(45);

    public async Task<DomainStatus> GetStatusAsync(CancellationToken ct = default)
    {
        var csTask = ps.InvokeAsync(PsCommand.Of("Get-CimInstance").With("ClassName", "Win32_ComputerSystem"), ct);
        var osTask = ps.InvokeAsync(PsCommand.Of("Get-CimInstance").With("ClassName", "Win32_OperatingSystem"), ct);
        var featTask = ps.InvokeAsync(PsCommand.Of("Get-WindowsFeature").With("Name", new[] { "AD-Domain-Services" })
            .FromModule("ServerManager").InWindowsPowerShell(), ct);
        var modTask = ps.InvokeAsync(PsCommand.Of("Get-Module").Switch("ListAvailable").With("Name", AdModule), ct);
        var rebootTask = Task.WhenAll(
            ps.InvokeAsync(PsCommand.Of("Test-Path").With("Path", @"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"), ct),
            ps.InvokeAsync(PsCommand.Of("Test-Path").With("Path", @"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"), ct));
        var netTask = GetNetworkAsync(ct);
        await Task.WhenAll(csTask, osTask, featTask, modTask, rebootTask, netTask);

        var cs = csTask.Result.Objects.FirstOrDefault() ?? new Dictionary<string, object?>();
        var os = osTask.Result.Objects.FirstOrDefault() ?? new Dictionary<string, object?>();
        var name = cs.Str("Name") ?? Environment.MachineName;
        var partOfDomain = cs.Bool("PartOfDomain");
        var role = cs.Int("DomainRole") ?? 0;           // 4 = backup DC, 5 = primary DC
        var isDc = role >= 4;
        var isServer = (os.Int("ProductType") ?? 1) != 1;
        bool? roleInstalled = featTask.Result.Success && featTask.Result.Objects.Count > 0 ? featTask.Result.Objects[0].Bool("Installed") : null;
        var moduleAvailable = modTask.Result.Objects.Count > 0;
        var rebootPending = rebootTask.Result.Any(r => r.Objects.FirstOrDefault()?.Bool("Value") == true);
        var network = netTask.Result;

        DomainInfo? domain = null;
        string? domainError = null;
        if ((partOfDomain || isDc) && moduleAvailable)
        {
            try { domain = await GetDomainInfoAsync(ct); }
            catch (PowerShellExecutionException ex) { domainError = ex.Message; }
        }

        var checks = new List<PrerequisiteCheck>
        {
            new("server", isServer ? CheckState.Ok : CheckState.Failed, os.Str("Caption")),
            new("staticIp", network.Count > 0 && network.All(n => !n.Dhcp) ? CheckState.Ok : CheckState.Failed,
                string.Join(", ", network.Where(n => n.Dhcp).Select(n => n.Alias))),
            new("computerName", V.IsDefaultServerName(name) ? CheckState.Warning : CheckState.Ok, name),
            new("dnsServers", network.Any(n => n.DnsServers.Count > 0) ? CheckState.Ok : CheckState.Warning,
                string.Join(", ", network.SelectMany(n => n.DnsServers).Distinct())),
            new("rebootPending", rebootPending ? CheckState.Warning : CheckState.Ok, null),
        };

        return new DomainStatus(name, os.Str("Caption"), isServer, partOfDomain, partOfDomain ? cs.Str("Domain") : null,
            isDc, roleInstalled, moduleAvailable, rebootPending, network, checks, domain, domainError);
    }

    private async Task<IReadOnlyList<NetworkAdapterInfo>> GetNetworkAsync(CancellationToken ct)
    {
        var ifaces = await ps.InvokeAsync(PsCommand.Of("Get-NetIPInterface").With("AddressFamily", "IPv4").With("ConnectionState", "Connected"), ct);
        var addrs = await ps.InvokeAsync(PsCommand.Of("Get-NetIPAddress").With("AddressFamily", "IPv4"), ct);
        var dns = await ps.InvokeAsync(PsCommand.Of("Get-DnsClientServerAddress").With("AddressFamily", "IPv4"), ct);

        return ifaces.Objects
            .Where(i => !(i.Str("InterfaceAlias") ?? "").StartsWith("Loopback", StringComparison.OrdinalIgnoreCase))
            .Select(i =>
            {
                var alias = i.Req("InterfaceAlias");
                return new NetworkAdapterInfo(alias,
                    string.Equals(i.Str("Dhcp"), "Enabled", StringComparison.OrdinalIgnoreCase),
                    addrs.Objects.Where(a => a.Str("InterfaceAlias") == alias).Select(a => $"{a.Str("IPAddress")}/{a.Str("PrefixLength")}").ToList(),
                    dns.Objects.Where(d => d.Str("InterfaceAlias") == alias).SelectMany(d => d.List("ServerAddresses")).ToList());
            }).ToList();
    }

    public async Task<DomainInfo> GetDomainInfoAsync(CancellationToken ct = default)
    {
        var d = (await ps.InvokeAsync(PsCommand.Of("Get-ADDomain").FromModule(AdModule), ct)).Single("Get-ADDomain");
        var forest = await ps.InvokeAsync(PsCommand.Of("Get-ADForest").FromModule(AdModule), ct);
        var f = forest.Objects.FirstOrDefault() ?? new Dictionary<string, object?>();
        var dcs = await ps.InvokeAsync(PsCommand.Of("Get-ADDomainController").With("Filter", "*").FromModule(AdModule), ct);

        return new DomainInfo(d.Req("DNSRoot"), d.Req("NetBIOSName"), d.Req("DistinguishedName"), d.Str("DomainMode"), f.Str("ForestMode"),
            d.Str("PDCEmulator"), d.Str("RIDMaster"), d.Str("InfrastructureMaster"), f.Str("SchemaMaster"), f.Str("DomainNamingMaster"),
            d.Str("UsersContainer"), d.Str("ComputersContainer"),
            dcs.Objects.Select(dc => new DomainControllerInfo(dc.Req("HostName"), dc.Str("IPv4Address"), dc.Str("Site"),
                dc.Bool("IsGlobalCatalog"), dc.Bool("IsReadOnly"), dc.Str("OperatingSystem"))).ToList());
    }

    // ---------- long-running operations (called from background jobs) ----------

    public Task<PsResult> InstallAdRoleAsync(CancellationToken ct = default) =>
        ps.InvokeAsync(PsCommand.Of("Install-WindowsFeature")
            .With("Name", new[] { "AD-Domain-Services", "DNS" })
            .Switch("IncludeManagementTools")
            .FromModule("ServerManager").InWindowsPowerShell().WithTimeout(Long), ct);

    public static PsCommand ForestCommand(NewForestRequest req, bool testOnly)
    {
        var domain = V.DomainName(req.DomainName);
        var netbios = V.NetBios(req.NetBiosName);
        var dsrm = V.Password(req.SafeModePassword, "DSRM password");
        return PsCommand.Of(testOnly ? "Test-ADDSForestInstallation" : "Install-ADDSForest")
            .With("DomainName", domain)
            .With("DomainNetbiosName", netbios)
            .With("SafeModeAdministratorPassword", Secure.From(dsrm))
            .With("InstallDns", true)
            .With("NoRebootOnCompletion", true)
            .With("Force", true)
            .FromModule("ADDSDeployment").InWindowsPowerShell().WithTimeout(Long);
    }

    public static PsCommand AdditionalDcCommand(AdditionalDcRequest req, bool testOnly)
    {
        var domain = V.DomainName(req.DomainName);
        var user = V.Optional(req.AdminUser, 128) ?? throw new DirectoryValidationException("Domain admin user is required.");
        if (string.IsNullOrEmpty(req.AdminPassword)) throw new DirectoryValidationException("Domain admin password is required.");
        var dsrm = V.Password(req.SafeModePassword, "DSRM password");
        var site = V.Optional(req.SiteName, 63);
        if (req.ReadOnly && site is null) throw new DirectoryValidationException("A read-only DC needs its AD site (create the branch site first).");
        return PsCommand.Of(testOnly ? "Test-ADDSDomainControllerInstallation" : "Install-ADDSDomainController")
            .With("DomainName", domain)
            .With("Credential", new PsCredentialValue(user, Secure.From(req.AdminPassword)))
            .With("SafeModeAdministratorPassword", Secure.From(dsrm))
            .Switch("ReadOnlyReplica", req.ReadOnly)
            .WithIf(site is not null, "SiteName", site)
            .With("InstallDns", true)
            .With("NoRebootOnCompletion", true)
            .With("Force", true)
            .FromModule("ADDSDeployment").InWindowsPowerShell().WithTimeout(Long);
    }

    public Task<PsResult> RunAsync(PsCommand command, CancellationToken ct = default) => ps.InvokeAsync(command, ct);

    public async Task RenameComputerAsync(string newName, CancellationToken ct = default) =>
        (await ps.InvokeAsync(PsCommand.Of("Rename-Computer").With("NewName", V.ComputerName(newName)).With("Force", true), ct)).EnsureSuccess();

    public async Task RestartAsync(CancellationToken ct = default) =>
        (await ps.InvokeAsync(PsCommand.Of("Restart-Computer").With("Force", true), ct)).EnsureSuccess();
}

internal static class PsResultExtensions
{
    public static IReadOnlyDictionary<string, object?> Single(this PsResult r, string what)
    {
        r.EnsureSuccess();
        return r.Objects.FirstOrDefault() ?? throw new PowerShellExecutionException($"{what} returned no data.");
    }
}
