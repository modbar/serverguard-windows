using System.Globalization;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Distribution;
using ServerGuard.Core.Software;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Software.Distribution;

/// <summary>A branch's distribution point: one always-on agent PC that holds the branch's files and serves them on the LAN.</summary>
public sealed class DistributionPoint
{
    public Guid BranchId { get; set; }
    public Guid AgentId { get; set; }
    public string Drive { get; set; } = "";
    public int QuotaGb { get; set; } = 100;
    public TimeOnly WindowStart { get; set; } = new(22, 0);
    public TimeOnly WindowEnd { get; set; } = new(6, 0);
    public int SpeedMbit { get; set; } = 20;
    public int Port { get; set; } = 8531;
    public string ProtectedTicketKey { get; set; } = "";
    public string? Thumbprint { get; set; }
    public DpStateReport? State { get; set; }
    public DateTimeOffset? StateUtc { get; set; }
    public int FailedPasses { get; set; }
    public string SetBy { get; set; } = "";
    public DateTimeOffset SetUtc { get; set; }
}

public sealed record DpRequest(Guid AgentId, string Drive, int QuotaGb, string WindowStart, string WindowEnd, int SpeedMbit, int Port);

/// <summary>Distribution points per branch: settings, the files each should hold, what it reports, and (for branch PCs) where to
/// download from.</summary>
public sealed class DistributionPointService(
    JoinService join, AgentRegistry agents, SoftwareCatalog catalog, SecretBox secrets, Func<IEnumerable<Guid>> resetKitPackageIds,
    Func<CancellationToken, Task<DomainInfo>> domainInfo, TimeProvider clock)
{
    public static readonly TimeSpan WantedCacheFor = TimeSpan.FromHours(1);
    private readonly string _file = JsonFile.PathOf("distribution", "distribution-points.json");
    private readonly Lock _lock = new();
    private readonly Dictionary<Guid, (DateTimeOffset At, IReadOnlyList<DpContentItem> Items)> _wanted = [];

    private List<DistributionPoint> Load() => JsonFile.Load<List<DistributionPoint>>(_file) ?? [];

    public IReadOnlyList<DistributionPoint> All() { lock (_lock) return Load(); }

    public DistributionPoint? Get(Guid branchId) { lock (_lock) return Load().FirstOrDefault(d => d.BranchId == branchId); }

    private DistributionPoint? OfAgent(Guid agentId) { lock (_lock) return Load().FirstOrDefault(d => d.AgentId == agentId); }

    internal BranchView? Branch(Guid branchId) => join.Branches().FirstOrDefault(b => b.Id == branchId);

    /// <summary>The agent's reported addresses (not the address HQ sees, which is often its ZeroTier IP) in the subnets.</summary>
    internal static string? IpIn(AgentRecord? a, IReadOnlyList<string> subnets) =>
        a?.Last?.IpAddresses.FirstOrDefault(ip => subnets.Count > 0 && JoinService.InSubnets(ip, subnets));

    // ---------------- settings ----------------

    public async Task<DistributionPoint> SetAsync(Guid branchId, DpRequest req, string actor, CancellationToken ct)
    {
        var branch = Branch(branchId) ?? throw new KeyNotFoundException("Branch not found.");
        if (branch.Subnets.Count == 0)
            throw new ArgumentException("Add the branch's own network (for example 192.168.20.0/24) to the branch first.");
        var agent = agents.Get(req.AgentId) ?? throw new ArgumentException("Choose a device with the agent.");
        if (IpIn(agent, branch.Subnets) is null)
            throw new ArgumentException($"{agent.MachineName} is not on this branch's network ({string.Join(", ", branch.Subnets)}).");
        if (!AgentFeatures.AtLeast(agent.Last?.AgentVersion, AgentFeatures.MinDistributionPoint))
            throw new ArgumentException($"Update the agent on {agent.MachineName} first (needs {AgentFeatures.MinDistributionPoint} or later).");
        var drive = (req.Drive ?? "").Trim().TrimEnd('\\').ToUpperInvariant();
        if (agent.Last?.Disks.Any(d => string.Equals(d.Name.TrimEnd('\\'), drive, StringComparison.OrdinalIgnoreCase)) != true)
            throw new ArgumentException($"{agent.MachineName} has no drive {drive}.");
        if (req.QuotaGb < 10) throw new ArgumentException("Give the distribution point at least 10 GB.");
        if (req.Port is < 1024 or > 65535) throw new ArgumentException("The port must be between 1024 and 65535.");
        if (req.SpeedMbit < 0) throw new ArgumentException("The speed limit cannot be negative (0 = no limit).");
        var start = Time(req.WindowStart);
        var end = Time(req.WindowEnd);
        try
        {
            var info = await domainInfo(ct);
            if (info.DomainControllers.Any(dc => dc.HostName.StartsWith(agent.MachineName + ".", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(dc.HostName, agent.MachineName, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException($"{agent.MachineName} is a domain controller: choose another PC.");
        }
        catch (Exception ex) when (ex is not ArgumentException and not OperationCanceledException) { /* directory unreachable: skip the check */ }

        lock (_lock)
        {
            var list = Load();
            if (list.Any(d => d.AgentId == agent.Id && d.BranchId != branchId))
                throw new ArgumentException($"{agent.MachineName} is already the distribution point of another branch.");
            var dp = list.FirstOrDefault(d => d.BranchId == branchId);
            if (dp is null || dp.AgentId != agent.Id)
            {
                list.RemoveAll(d => d.BranchId == branchId);
                dp = new DistributionPoint { BranchId = branchId, AgentId = agent.Id, ProtectedTicketKey = secrets.Protect(DpTickets.NewKey())! };
                list.Add(dp);
            }
            dp.Drive = drive;
            dp.QuotaGb = req.QuotaGb;
            dp.WindowStart = start;
            dp.WindowEnd = end;
            dp.SpeedMbit = req.SpeedMbit;
            dp.Port = req.Port;
            dp.SetBy = actor;
            dp.SetUtc = clock.GetUtcNow();
            JsonFile.Save(_file, list);
            _wanted.Remove(branchId);
            return dp;
        }
    }

    public Task RemoveAsync(Guid branchId, string actor)
    {
        lock (_lock)
        {
            var list = Load();
            if (list.RemoveAll(d => d.BranchId == branchId) == 0) throw new KeyNotFoundException("This branch has no distribution point.");
            JsonFile.Save(_file, list);
            _wanted.Remove(branchId);
        }
        return Task.CompletedTask;
    }

    private static TimeOnly Time(string? s) =>
        TimeOnly.TryParseExact((s ?? "").Trim(), "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)
            ? t : throw new ArgumentException("Write the sync window as HH:mm, for example 22:00.");

    /// <summary>What the distribution point PC must do; null when it is none.</summary>
    public DpAgentSettings? SettingsFor(Guid agentId)
    {
        if (OfAgent(agentId) is not { } dp || Branch(dp.BranchId) is not { } b || secrets.Unprotect(dp.ProtectedTicketKey) is not { } key) return null;
        return new(dp.BranchId, dp.Drive, dp.QuotaGb * (1L << 30), dp.WindowStart, dp.WindowEnd, dp.SpeedMbit, dp.Port, key, b.Subnets);
    }

    // ---------------- content ----------------

    /// <summary>The agents in the branch (by their reported addresses).</summary>
    internal IReadOnlyList<AgentRecord> BranchAgents(BranchView b) =>
        agents.List().Select(s => agents.Get(s.Id)).OfType<AgentRecord>().Where(a => IpIn(a, b.Subnets) is not null).ToList();

    /// <summary>Everything the branch's PCs install from the Software Center, plus the reset kit's installers; smallest first.</summary>
    public async Task<IReadOnlyList<DpContentItem>> WantedAsync(Guid branchId, CancellationToken ct)
    {
        lock (_lock)
            if (_wanted.TryGetValue(branchId, out var c) && clock.GetUtcNow() - c.At < WantedCacheFor) return c.Items;
        var b = Branch(branchId);
        List<DpContentItem> items = [];
        if (b is not null)
        {
            var packages = catalog.Packages().Where(p => p.Ready).ToDictionary(p => p.Id);
            foreach (var a in BranchAgents(b))
                foreach (var p in await catalog.ForComputerAsync(a.MachineName, a.Last?.LoggedOnUsers ?? [], ct))
                    if (p.Action == PackageActions.Install) items.Add(new(p.Sha256, p.Size, DpContentKinds.Package, p.Name));
            foreach (var id in resetKitPackageIds())
                if (packages.TryGetValue(id, out var p)) items.Add(new(p.Sha256, p.Size, DpContentKinds.Package, p.Name));
        }
        var result = items.DistinctBy(i => i.Sha256, StringComparer.OrdinalIgnoreCase).OrderBy(i => i.Size).ThenBy(i => i.Name, StringComparer.Ordinal).ToList();
        lock (_lock) _wanted[branchId] = (clock.GetUtcNow(), result);
        return result;
    }

    /// <summary>The DP may fetch this file from HQ only when it is on its wanted list.</summary>
    public async Task<bool> MayFetchAsync(Guid agentId, string sha256, CancellationToken ct) =>
        OfAgent(agentId) is { } dp && (await WantedAsync(dp.BranchId, ct)).Any(i => string.Equals(i.Sha256, sha256, StringComparison.OrdinalIgnoreCase));

    /// <summary>Where HQ keeps the file with this SHA-256 (a Software Center package), or null.</summary>
    public string? FileOf(string sha256) =>
        catalog.Packages().FirstOrDefault(p => p.Ready && string.Equals(p.Sha256, sha256, StringComparison.OrdinalIgnoreCase)) is { } p
            && File.Exists(catalog.FilePath(p)) ? catalog.FilePath(p) : null;

    // ---------------- state ----------------

    public void ReportState(Guid agentId, DpStateReport r)
    {
        lock (_lock)
        {
            var list = Load();
            if (list.FirstOrDefault(d => d.AgentId == agentId) is not { } dp) return;
            // The DP repeats its last pass on every check-in: only a new pass (new LastSyncUtc) counts for or against it.
            if (r.LastSyncUtc is { } at && at != dp.State?.LastSyncUtc)
                dp.FailedPasses = string.IsNullOrEmpty(r.LastError) ? 0 : dp.FailedPasses + 1;
            dp.State = r;
            dp.StateUtc = clock.GetUtcNow();
            if (!string.IsNullOrEmpty(r.Thumbprint)) dp.Thumbprint = r.Thumbprint;
            JsonFile.Save(_file, list);
        }
    }
}
