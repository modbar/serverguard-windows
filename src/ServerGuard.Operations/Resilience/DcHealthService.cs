using System.Net;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using ServerGuard.Core.Execution;

namespace ServerGuard.Operations.Resilience;

public sealed record DcInfo(
    string Name, string? HostName, string? Site, string? Ip, bool ReadOnly, bool GlobalCatalog, IReadOnlyList<string> Roles, string? Os);

public sealed record ReplicationFailure(string Server, string? Partner, int FailureCount, DateTimeOffset? FirstFailure, string? LastError);

public sealed record AdSite(string Name, IReadOnlyList<string> Subnets);

public sealed record DcHealth(IReadOnlyList<DcInfo> Controllers, IReadOnlyList<ReplicationFailure> Failures, IReadOnlyList<AdSite> Sites,
    IReadOnlyList<string> Warnings, string? Error);

public sealed record NewSiteRequest(string Name, string Subnet);

/// <summary>
/// Domain controllers, replication and sites. One DC for 200+ users is a single point of failure: this page says so,
/// and prepares branch sites (site + subnet) so a read-only DC (RODC) can be promoted in a branch from the Domain page.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class DcHealthService(IPowerShellExecutor ps)
{
    private const string Ad = "ActiveDirectory";

    [GeneratedRegex(@"^[A-Za-z0-9\-]{1,63}$")]
    private static partial Regex SiteRx();

    /// <summary>"192.168.2.0/24" → normalized network/prefix; null if invalid (pure, unit-tested).</summary>
    public static string? NormalizeSubnet(string? value)
    {
        var parts = (value ?? "").Trim().Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork
            || !int.TryParse(parts[1], out var prefix) || prefix is < 8 or > 30) return null;
        var bytes = ip.GetAddressBytes();
        var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        var n = ((uint)bytes[0] << 24 | (uint)bytes[1] << 16 | (uint)bytes[2] << 8 | bytes[3]) & mask;
        return $"{n >> 24}.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}/{prefix}";
    }

    /// <summary>Plain-language warnings (pure, unit-tested).</summary>
    public static IReadOnlyList<string> Assess(IReadOnlyList<DcInfo> dcs, IReadOnlyList<ReplicationFailure> failures)
    {
        var w = new List<string>();
        var writable = dcs.Count(d => !d.ReadOnly);
        if (writable < 2) w.Add("single-dc");
        if (dcs.Count(d => d.GlobalCatalog) < 2) w.Add("single-gc");
        if (failures.Any(f => f.FailureCount > 0)) w.Add("replication");
        return w;
    }

    public async Task<DcHealth> HealthAsync(CancellationToken ct)
    {
        try
        {
            var dcs = await ps.InvokeAsync(PsCommand.Of("Get-ADDomainController").FromModule(Ad).With("Filter", "*"), ct);
            dcs.EnsureSuccess();
            var list = dcs.Objects.Select(o => new DcInfo(o.Req("Name"), o.Str("HostName"), o.Str("Site"), o.Str("IPv4Address"),
                    o.Bool("IsReadOnly"), o.Bool("IsGlobalCatalog"), o.List("OperationMasterRoles"), o.Str("OperatingSystem")))
                .OrderBy(d => d.ReadOnly).ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase).ToList();

            var failures = new List<ReplicationFailure>();
            if (list.Count > 1)
            {
                var domain = (await ps.InvokeAsync(PsCommand.Of("Get-ADDomain").FromModule(Ad), ct)).Objects.FirstOrDefault()?.Str("DNSRoot");
                if (domain is not null)
                {
                    var f = await ps.InvokeAsync(PsCommand.Of("Get-ADReplicationFailure").FromModule(Ad).With("Target", domain).With("Scope", "Domain"), ct);
                    if (f.Success)
                        failures = f.Objects.Select(o => new ReplicationFailure(o.Req("Server"), o.Str("Partner"), o.Int("FailureCount") ?? 0,
                            o.Date("FirstFailureTime"), o.Str("LastError"))).Where(x => x.FailureCount > 0).ToList();
                }
            }

            var sites = await ps.InvokeAsync(PsCommand.Of("Get-ADReplicationSite").FromModule(Ad).With("Filter", "*"), ct);
            var subnets = await ps.InvokeAsync(PsCommand.Of("Get-ADReplicationSubnet").FromModule(Ad).With("Filter", "*"), ct);
            var siteList = sites.Objects.Select(s =>
            {
                var dn = s.Req("DistinguishedName");
                return new AdSite(s.Req("Name"), subnets.Objects.Where(n => string.Equals(n.Str("Site"), dn, StringComparison.OrdinalIgnoreCase))
                    .Select(n => n.Req("Name")).ToList());
            }).OrderBy(s => s.Name).ToList();
            return new DcHealth(list, failures, siteList, Assess(list, failures), null);
        }
        catch (PowerShellExecutionException ex)
        {
            return new DcHealth([], [], [], [], ex.Message);
        }
    }

    /// <summary>A branch site with its subnet: computers in that subnet then use the branch's DC (an RODC there).</summary>
    public async Task<AdSite> CreateSiteAsync(NewSiteRequest req, CancellationToken ct)
    {
        var name = (req.Name ?? "").Trim();
        if (!SiteRx().IsMatch(name)) throw new ArgumentException("Site name: letters, digits and - only (e.g. Alex-Branch).");
        var subnet = NormalizeSubnet(req.Subnet) ?? throw new ArgumentException("Subnet like 192.168.2.0/24.");
        var existing = await ps.InvokeAsync(PsCommand.Of("Get-ADReplicationSite").FromModule(Ad).With("Filter", $"Name -eq '{name}'"), ct);
        if (!existing.Success || existing.Objects.Count == 0)
            (await ps.InvokeAsync(PsCommand.Of("New-ADReplicationSite").FromModule(Ad).With("Name", name)
                .With("Description", "Branch site (ServerGuard)"), ct)).EnsureSuccess();
        (await ps.InvokeAsync(PsCommand.Of("New-ADReplicationSubnet").FromModule(Ad).With("Name", subnet).With("Site", name), ct)).EnsureSuccess();
        // Without a site link the branch DC would never replicate: add the site to the default link (every site already in it).
        var link = await ps.InvokeAsync(PsCommand.Of("Set-ADReplicationSiteLink").FromModule(Ad).With("Identity", "DEFAULTIPSITELINK")
            .With("SitesIncluded", new System.Collections.Hashtable { ["Add"] = name }), ct);
        if (!link.Success && !string.Join(" ", link.Errors).Contains("already", StringComparison.OrdinalIgnoreCase)) link.EnsureSuccess();
        return new AdSite(name, [subnet]);
    }
}
