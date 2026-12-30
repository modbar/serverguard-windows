using System.Globalization;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Join;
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
    /// <summary>Room for branch backups, apart from the content quota.</summary>
    public int BackupQuotaGb { get; set; } = 100;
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

public sealed record DpStatusView(
    Guid BranchId, string Branch, Guid AgentId, string Device, string State, int Held, int Wanted, long BytesUsed, long WantedBytes, long QuotaBytes,
    long? FreeBytes, DateTimeOffset? LastSyncUtc, DateTimeOffset? SeenUtc, string? LastError, int Fallbacks7d, IReadOnlyList<string> Waiting,
    string Drive, int QuotaGb, string WindowStart, string WindowEnd, int SpeedMbit, int Port, int BackupQuotaGb = 100);

public static class DpStates
{
    public const string Synced = "synced";
    public const string Syncing = "syncing";
    public const string Off = "off";
    public const string Error = "error";
    public const string DoesNotFit = "doesNotFit";
}

/// <summary>A PC that could become the branch's distribution point (on its network); <see cref="Supported"/> = agent 1.26+.</summary>
public sealed record DpCandidate(Guid AgentId, string Machine, string? Version, bool Online, string? Ip, IReadOnlyList<DiskMetric> Disks, bool Supported);

public sealed record DpRequest(Guid AgentId, string Drive, int QuotaGb, string WindowStart, string WindowEnd, int SpeedMbit, int Port, int BackupQuotaGb = 100);

/// <summary>Distribution points per branch: settings, the files each should hold, what it reports, and (for branch PCs) where to
/// download from.</summary>
public sealed class DistributionPointService(
    JoinService join, AgentRegistry agents, SoftwareCatalog catalog, SecretBox secrets, Func<IEnumerable<Guid>> resetKitPackageIds,
    Func<CancellationToken, Task<DomainInfo>> domainInfo, TimeProvider clock)
{
    public static readonly TimeSpan WantedCacheFor = TimeSpan.FromHours(1);

    /// <summary>The server's Windows image as content (empty when none is ready); set at startup.</summary>
    public Func<IReadOnlyList<DpContentItem>> ImageContent { get; set; } = () => [];
    /// <summary>Where HQ keeps an image file by SHA-256, or null; set at startup.</summary>
    public Func<string, string?> ImageFile { get; set; } = _ => null;
    /// <summary>The branch backup sets this DP keeps (by DP agent id); set at startup.</summary>
    public Func<Guid, IReadOnlyList<Guid>> BackupSetsFor { get; set; } = _ => [];
    /// <summary>What the DP reported it holds of each backup set; set at startup.</summary>
    public Action<Guid, IReadOnlyList<DpBackupSetState>> OnBackupState { get; set; } = (_, _) => { };
    /// <summary>How long the DP keeps branch backups; set at startup.</summary>
    public Func<int> BackupRetentionDays { get; set; } = () => Core.Backup.BranchBackupRules.DefaultRetentionDays;
    public static readonly TimeSpan MaxWait = TimeSpan.FromHours(36);
    private readonly string _file = JsonFile.PathOf("distribution", "distribution-points.json");
    private readonly Lock _lock = new();
    private readonly Dictionary<Guid, (DateTimeOffset At, string Stamp, IReadOnlyList<DpContentItem> Items)> _wanted = [];
    private readonly Dictionary<string, IReadOnlyList<Guid>> _waiting = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _waitingSince = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Users each branch PC reported in the last 7 days: the wanted list is made at night, when few are signed in.</summary>
    private readonly Dictionary<Guid, Dictionary<string, DateTimeOffset>> _recentUsers = [];
    public static readonly TimeSpan RecentUsersFor = TimeSpan.FromDays(7);
    private readonly List<(Guid BranchId, DateTimeOffset At, DpFallbackReport Report)> _fallbacks = [];
    public static readonly TimeSpan OffAlertAfter = TimeSpan.FromHours(24);
    public const int FailedPassesAlert = 3;
    public const string AlertPrefix = "dp:";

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
        foreach (var other in join.Branches().Where(o => o.Id != branchId))
            if (other.Subnets.FirstOrDefault(o => branch.Subnets.Any(m => Overlap(m, o))) is { } clash)
                throw new ArgumentException($"This branch's network overlaps {other.Name} ({clash}): give each branch its own LAN subnet first.");
        if (IpIn(agent, branch.Subnets) is null)
            throw new ArgumentException($"{agent.MachineName} is not on this branch's network ({string.Join(", ", branch.Subnets)}).");
        if (!AgentFeatures.AtLeast(agent.Last?.AgentVersion, AgentFeatures.MinDistributionPoint))
            throw new ArgumentException($"Update the agent on {agent.MachineName} first (needs {AgentFeatures.MinDistributionPoint} or later).");
        var drive = (req.Drive ?? "").Trim().TrimEnd('\\').ToUpperInvariant();
        if (agent.Last?.Disks.Any(d => string.Equals(d.Name.TrimEnd('\\'), drive, StringComparison.OrdinalIgnoreCase)) != true)
            throw new ArgumentException($"{agent.MachineName} has no drive {drive}.");
        if (req.QuotaGb < 10) throw new ArgumentException("Give the distribution point at least 10 GB.");
        if (req.BackupQuotaGb is < 0 or > 100_000) throw new ArgumentException("The backup space is 0 to 100000 GB (0 = no branch backups on it).");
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
            if (list.Any(d => d.AgentId == agent.Id && d.BranchId != branchId && Branch(d.BranchId) is not null))
                throw new ArgumentException($"{agent.MachineName} is already the distribution point of another branch.");
            var dp = list.FirstOrDefault(d => d.BranchId == branchId);
            if (dp is null || dp.AgentId != agent.Id)
            {
                list.RemoveAll(d => d.BranchId == branchId || d.AgentId == agent.Id); // and a record left by a deleted branch
                dp = new DistributionPoint { BranchId = branchId, AgentId = agent.Id, ProtectedTicketKey = secrets.Protect(DpTickets.NewKey())! };
                list.Add(dp);
            }
            dp.Drive = drive;
            dp.QuotaGb = req.QuotaGb;
            dp.BackupQuotaGb = req.BackupQuotaGb;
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

    private static bool Overlap(string a, string b)
    {
        static string Net(string cidr) => cidr.Split('/')[0].Trim();
        return JoinService.InSubnets(Net(a), [b]) || JoinService.InSubnets(Net(b), [a]);
    }

    private static TimeOnly Time(string? s) =>
        TimeOnly.TryParseExact((s ?? "").Trim(), "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)
            ? t : throw new ArgumentException("Write the sync window as HH:mm, for example 22:00.");

    /// <summary>What the distribution point PC must do; null when it is none (no record, or its branch was deleted). Throws when the
    /// record is there but its key cannot be read (e.g. the server moved to a new machine), so the PC does not take it for "removed".</summary>
    public DpAgentSettings? SettingsFor(Guid agentId)
    {
        if (OfAgent(agentId) is not { } dp || Branch(dp.BranchId) is not { } b) return null;
        var key = secrets.Unprotect(dp.ProtectedTicketKey)
            ?? throw new InvalidOperationException("The distribution point's ticket key cannot be read on this server: set the distribution point again.");
        return new(dp.BranchId, dp.Drive, dp.QuotaGb * (1L << 30), dp.WindowStart, dp.WindowEnd, dp.SpeedMbit, dp.Port, key, b.Subnets,
            dp.BackupQuotaGb * (1L << 30), BackupSetsFor(agentId), BackupRetentionDays());
    }

    // ---------------- content ----------------

    /// <summary>The agents in the branch (by their reported addresses).</summary>
    internal IReadOnlyList<AgentRecord> BranchAgents(BranchView b) =>
        agents.List().Select(s => agents.Get(s.Id)).OfType<AgentRecord>().Where(a => IpIn(a, b.Subnets) is not null).ToList();

    public IReadOnlyList<DpCandidate> Candidates(Guid branchId)
    {
        if (Branch(branchId) is not { } b) return [];
        var now = clock.GetUtcNow();
        return [.. BranchAgents(b).OrderBy(a => a.MachineName, StringComparer.OrdinalIgnoreCase).Select(a => new DpCandidate(a.Id, a.MachineName, a.Last?.AgentVersion,
            a.LastSeenUtc is { } seen && now - seen <= DpRules.SeenWithin, IpIn(a, b.Subnets), a.Last?.Disks ?? [],
            AgentFeatures.AtLeast(a.Last?.AgentVersion, AgentFeatures.MinDistributionPoint)))];
    }

    /// <summary>Everything the branch's PCs install from the Software Center, plus the reset kit's installers; smallest first.</summary>
    public async Task<IReadOnlyList<DpContentItem>> WantedAsync(Guid branchId, CancellationToken ct)
    {
        var stamp = CatalogStamp();
        lock (_lock)
            if (_wanted.TryGetValue(branchId, out var c) && c.Stamp == stamp && clock.GetUtcNow() - c.At < WantedCacheFor) return c.Items;
        var b = Branch(branchId);
        List<DpContentItem> items = [];
        if (b is not null)
        {
            var packages = catalog.Packages().Where(p => p.Ready).ToDictionary(p => p.Id);
            foreach (var a in BranchAgents(b))
                foreach (var p in await catalog.ForComputerAsync(a.MachineName, UsersOf(a), ct))
                    if (p.Action == PackageActions.Install) items.Add(new(p.Sha256, p.Size, DpContentKinds.Package, p.Name));
            foreach (var id in resetKitPackageIds())
                if (packages.TryGetValue(id, out var p)) items.Add(new(p.Sha256, p.Size, DpContentKinds.Package, p.Name));
        }
        // Packages first (smallest first), then the Windows image: packages fill the quota before the ~5 GB image does.
        var images = b is not null && Get(branchId) is not null ? ImageContent() : [];
        var result = items.DistinctBy(i => i.Sha256, StringComparer.OrdinalIgnoreCase).OrderBy(i => i.Size).ThenBy(i => i.Name, StringComparer.Ordinal)
            .Concat(images.OrderBy(i => i.Size).ThenBy(i => i.Name, StringComparer.Ordinal))
            .DistinctBy(i => i.Sha256, StringComparer.OrdinalIgnoreCase).ToList();
        lock (_lock) _wanted[branchId] = (clock.GetUtcNow(), stamp, result);
        return result;
    }

    /// <summary>Changes when a package or an assignment changes, so a new assignment is on the wanted list at once.</summary>
    private string CatalogStamp() =>
        string.Join('|', catalog.Packages().Select(p => $"{p.Id}:{p.Sha256}:{p.Ready}")) + "#" + string.Join('|', catalog.Assignments().Select(a => a.Id))
        + "#" + string.Join('|', resetKitPackageIds()) + "#" + string.Join('|', ImageContent().Select(i => i.Sha256));

    /// <summary>The users the wanted list counts for this PC: signed in now, or reported in the last 7 days.</summary>
    public IReadOnlyList<string> RecentUsers(Guid agentId) => agents.Get(agentId) is { } a ? UsersOf(a) : [];

    private IReadOnlyList<string> UsersOf(AgentRecord a)
    {
        var now = clock.GetUtcNow();
        HashSet<string> users = new(a.Last?.LoggedOnUsers ?? [], StringComparer.OrdinalIgnoreCase);
        lock (_lock)
            if (_recentUsers.TryGetValue(a.Id, out var seen))
            {
                foreach (var old in seen.Where(u => now - u.Value > RecentUsersFor).Select(u => u.Key).ToList()) seen.Remove(old);
                users.UnionWith(seen.Keys);
            }
        return [.. users.Order(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>The DP may fetch this file from HQ only when it is on its wanted list.</summary>
    public async Task<bool> MayFetchAsync(Guid agentId, string sha256, CancellationToken ct) =>
        OfAgent(agentId) is { } dp && (await WantedAsync(dp.BranchId, ct)).Any(i => string.Equals(i.Sha256, sha256, StringComparison.OrdinalIgnoreCase));

    /// <summary>Where HQ keeps the file with this SHA-256 (a Software Center package or a Windows image file), or null.</summary>
    public string? FileOf(string sha256) =>
        catalog.Packages().FirstOrDefault(p => p.Ready && string.Equals(p.Sha256, sha256, StringComparison.OrdinalIgnoreCase)) is { } p
            && File.Exists(catalog.FilePath(p)) ? catalog.FilePath(p) : ImageFile(sha256);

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
            dp.State = r with { Backup = null }; // kept by branch backup, not here
            JsonFile.Save(_file, list);
        }
        if (r.Backup is { } held) OnBackupState(agentId, held);
    }

    // ---------------- where branch PCs download from ----------------

    private sealed record ClientDp(DistributionPoint Dp, string Key, string Host, Guid ClientId, HashSet<string> Held);

    /// <summary>The working distribution point this client may use, or null (then it downloads from HQ as before 1.26).</summary>
    private ClientDp? WorkingDpFor(AgentRecord? client)
    {
        if (client is null || !AgentFeatures.AtLeast(client.Last?.AgentVersion, AgentFeatures.MinDistributionPoint)) return null;
        var now = clock.GetUtcNow();
        foreach (var dp in All())
        {
            if (dp.AgentId == client.Id || Branch(dp.BranchId) is not { } b) continue;
            var subnet = b.Subnets.FirstOrDefault(s => IpIn(client, [s]) is not null);
            if (subnet is null) continue;
            var server = agents.Get(dp.AgentId);
            var working = server?.LastSeenUtc is { } seen && now - seen <= DpRules.SeenWithin
                && AgentFeatures.AtLeast(server.Last?.AgentVersion, AgentFeatures.MinDistributionPoint)
                && dp.FailedPasses == 0 && dp.State is not null && dp.StateUtc is { } said && now - said <= DpRules.SeenWithin
                && !string.IsNullOrEmpty(dp.Thumbprint);
            if (!working || secrets.Unprotect(dp.ProtectedTicketKey) is not { } key) return null;
            var host = IpIn(server, [subnet]) ?? IpIn(server, b.Subnets);
            if (host is null) return null;
            return new(dp, key, host, client.Id, dp.State!.Held.ToHashSet(StringComparer.OrdinalIgnoreCase));
        }
        return null;
    }

    /// <summary>The branch a PC is in, by its reported LAN addresses.</summary>
    public BranchView? BranchOf(AgentRecord? a) => a is null ? null : join.Branches().FirstOrDefault(b => IpIn(a, b.Subnets) is not null);

    /// <summary>A branch backup store on the client's working DP: the set's folder there and a ticket for it (rw for the owner's
    /// nightly run, ro for a restore). Null when the DP is not working.</summary>
    public Core.Backup.BackupStoreRef? DpBackupStore(AgentRecord? client, Guid setId, bool write) =>
        WorkingDpFor(client) is not { } c ? null : new(Core.Backup.BackupStoreKinds.Dp,
            $"https://{c.Host}:{c.Dp.Port}/sg-dp/backup/{setId:N}/",
            DpTickets.Issue(c.Key, c.ClientId, Core.Backup.BranchBackupRules.Scope(setId, write), clock.GetUtcNow() + Core.Backup.BranchBackupRules.TicketLife),
            c.Dp.Thumbprint);

    private PackageSource SourceOf(ClientDp c, string sha256) => new(
        $"https://{c.Host}:{c.Dp.Port}/sg-dp/content/{sha256.ToLowerInvariant()}",
        DpTickets.Issue(c.Key, c.ClientId, sha256, clock.GetUtcNow() + DpRules.TicketLife), c.Dp.Thumbprint!);

    /// <summary>Software Center packages for a branch PC: the DP first when it holds the file. A non-urgent file it lacks waits for its
    /// next sync (left out, shown as waiting) only when the DP will fetch it: on its wanted list, fitting its space, and for at most
    /// <see cref="MaxWait"/>. Urgent ones, removals, and everything when the DP is not working, go to HQ.</summary>
    public async Task<IReadOnlyList<AgentPackage>> ApplySourcesAsync(Guid clientAgentId, IReadOnlyList<AgentPackage> packages, CancellationToken ct,
        IReadOnlyList<string>? users = null)
    {
        var client = agents.Get(clientAgentId);
        var now = clock.GetUtcNow();
        if (client is not null && users is { Count: > 0 })
            lock (_lock)
            {
                if (!_recentUsers.TryGetValue(client.Id, out var seen)) _recentUsers[client.Id] = seen = new(StringComparer.OrdinalIgnoreCase);
                foreach (var u in users) seen[u] = now;
            }
        var c = WorkingDpFor(client);
        List<Guid> waiting = [];
        List<AgentPackage> result = [];
        if (c is null) result.AddRange(packages);
        else
        {
            var urgent = catalog.Packages().Where(p => p.Urgent).Select(p => p.Id).ToHashSet();
            var planned = await PlannedAsync(c.Dp, ct);
            foreach (var p in packages)
            {
                if (p.Action != PackageActions.Install) result.Add(p);
                else if (c.Held.Contains(p.Sha256)) result.Add(p with { Sources = [SourceOf(c, p.Sha256)] });
                else if (urgent.Contains(p.Id) || !planned.Contains(p.Sha256) || WaitedTooLong(client!.MachineName, p.Id, now)) result.Add(p);
                else waiting.Add(p.Id);
            }
        }
        if (client is not null)
            lock (_lock)
            {
                var prefix = client.MachineName + "|";
                foreach (var k in _waitingSince.Keys.Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                        && !waiting.Contains(Guid.Parse(k[prefix.Length..]))).ToList())
                    _waitingSince.Remove(k);
                if (waiting.Count > 0) _waiting[client.MachineName] = waiting;
                else _waiting.Remove(client.MachineName);
            }
        return result;
    }

    /// <summary>The files the DP will fetch next pass: wanted, not held, and fitting its quota and the space it reported.</summary>
    private async Task<HashSet<string>> PlannedAsync(DistributionPoint dp, CancellationToken ct)
    {
        var wanted = await WantedAsync(dp.BranchId, ct);
        var sizes = wanted.DistinctBy(w => w.Sha256, StringComparer.OrdinalIgnoreCase).ToDictionary(w => w.Sha256, w => w.Size, StringComparer.OrdinalIgnoreCase);
        var held = (dp.State?.Held ?? []).Distinct(StringComparer.OrdinalIgnoreCase).ToDictionary(h => h, h => sizes.GetValueOrDefault(h), StringComparer.OrdinalIgnoreCase);
        var plan = DpRules.PlanSync(wanted, held, dp.QuotaGb * (1L << 30), dp.State?.FreeBytes ?? 0, DpRules.FreeFloorBytes);
        return plan.Download.Select(d => d.Sha256).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private bool WaitedTooLong(string machine, Guid packageId, DateTimeOffset now) => WaitedTooLong($"{machine}|{packageId}", now);

    private bool WaitedTooLong(string key, DateTimeOffset now)
    {
        lock (_lock)
        {
            if (!_waitingSince.TryGetValue(key, out var since)) _waitingSince[key] = since = now;
            return now - since > MaxWait;
        }
    }

    /// <summary>The Windows image for an image job: the DP for the files it holds. The job waits (no download yet) while the DP will fetch
    /// a file it lacks, unless "download from HQ now" was asked, for at most <see cref="MaxWait"/> per job; otherwise HQ.</summary>
    public async Task<(IReadOnlyList<WindowsImageFile> Files, bool Waiting)> ImageSourcesAsync(Guid clientAgentId, IReadOnlyList<WindowsImageFile> files,
        bool fromHqNow, Guid jobId, CancellationToken ct)
    {
        var client = agents.Get(clientAgentId);
        if (WorkingDpFor(client) is not { } c) return (files, false);
        var missing = files.Where(f => !c.Held.Contains(f.Sha256)).ToList();
        if (missing.Count > 0 && !fromHqNow)
        {
            var planned = await PlannedAsync(c.Dp, ct);
            // A key of its own ("image|..."), so the Software Center pass for this PC does not clear it.
            if (missing.All(f => planned.Contains(f.Sha256)) && !WaitedTooLong($"image|{client!.MachineName}|{jobId}", clock.GetUtcNow()))
                return (files, true);
        }
        return ([.. files.Select(f => c.Held.Contains(f.Sha256) ? f with { Sources = [SourceOf(c, f.Sha256)] } : f)], false);
    }

    /// <summary>The reset kit's installers never wait: the DP when it holds the file, else HQ.</summary>
    public IReadOnlyList<ResetKitInstaller> ApplySources(Guid clientAgentId, IReadOnlyList<ResetKitInstaller> installers)
    {
        if (WorkingDpFor(agents.Get(clientAgentId)) is not { } c) return installers;
        return [.. installers.Select(i => c.Held.Contains(i.Sha256) ? i with { Sources = [SourceOf(c, i.Sha256)] } : i)];
    }

    /// <summary>Machine → packages it is waiting for from its distribution point.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<Guid>> Waiting()
    {
        lock (_lock) return new Dictionary<string, IReadOnlyList<Guid>>(_waiting, StringComparer.OrdinalIgnoreCase);
    }

    // ---------------- status, fallbacks and alerts ----------------

    /// <summary>A branch PC could not use its distribution point (kept 7 days, shown on the DP card).</summary>
    public void RecordFallback(Guid agentId, DpFallbackReport r)
    {
        var client = agents.Get(agentId);
        var dp = All().FirstOrDefault(d => Branch(d.BranchId) is { } b && IpIn(client, b.Subnets) is not null);
        if (dp is null) return;
        var now = clock.GetUtcNow();
        lock (_lock)
        {
            _fallbacks.RemoveAll(f => now - f.At > TimeSpan.FromDays(7));
            if (_fallbacks.Count < 10_000) _fallbacks.Add((dp.BranchId, now, r));
        }
    }

    private IReadOnlyList<DpContentItem>? CachedWanted(Guid branchId)
    {
        lock (_lock) return _wanted.TryGetValue(branchId, out var c) ? c.Items : null;
    }

    /// <summary>The wanted list is bigger than the quota, or than the space the DP said it has above the 10 GB floor.</summary>
    private static bool DoesNotFit(DistributionPoint dp, IReadOnlyList<DpContentItem>? wanted)
    {
        if (wanted is null) return false;
        var need = wanted.Sum(w => w.Size);
        var room = dp.QuotaGb * (1L << 30);
        if (dp.State is { } st) room = Math.Min(room, st.BytesUsed + st.FreeBytes - DpRules.FreeFloorBytes);
        return need > room;
    }

    public IReadOnlyList<DpStatusView> Status()
    {
        var now = clock.GetUtcNow();
        var waiting = Waiting();
        List<DpStatusView> list = [];
        foreach (var dp in All())
        {
            var b = Branch(dp.BranchId);
            var agent = agents.Get(dp.AgentId);
            var wanted = CachedWanted(dp.BranchId);
            var held = dp.State?.Held.ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
            var heldWanted = wanted?.Count(w => held.Contains(w.Sha256)) ?? held.Count;
            var seen = agent?.LastSeenUtc;
            var state = seen is null || now - seen > DpRules.SeenWithin ? DpStates.Off
                : dp.FailedPasses > 0 ? DpStates.Error
                : DoesNotFit(dp, wanted) ? DpStates.DoesNotFit
                : dp.State is null || heldWanted < (wanted?.Count ?? 0) ? DpStates.Syncing
                : DpStates.Synced;
            int fallbacks;
            lock (_lock) fallbacks = _fallbacks.Count(f => f.BranchId == dp.BranchId && now - f.At <= TimeSpan.FromDays(7));
            var machines = b is null ? [] : BranchAgents(b).Select(a => a.MachineName).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var names = catalog.Packages().ToDictionary(p => p.Id, p => p.Name);
            var waitingNames = waiting.Where(w => machines.Contains(w.Key)).SelectMany(w => w.Value).Distinct()
                .Select(id => names.GetValueOrDefault(id, id.ToString())).Order(StringComparer.OrdinalIgnoreCase).ToList();
            list.Add(new(dp.BranchId, b?.Name ?? "?", dp.AgentId, agent?.MachineName ?? "?", state, heldWanted, wanted?.Count ?? 0,
                dp.State?.BytesUsed ?? 0, wanted?.Sum(w => w.Size) ?? 0, dp.QuotaGb * (1L << 30), dp.State?.FreeBytes, dp.State?.LastSyncUtc, seen,
                dp.State?.LastError, fallbacks, waitingNames, dp.Drive, dp.QuotaGb, dp.WindowStart.ToString("HH:mm", CultureInfo.InvariantCulture),
                dp.WindowEnd.ToString("HH:mm", CultureInfo.InvariantCulture), dp.SpeedMbit, dp.Port, dp.BackupQuotaGb));
        }
        return list;
    }

    /// <summary>Alerts: DP off for 24 h (warning), sync failing 3 passes in a row (warning), files that don't fit (info).</summary>
    public void Evaluate(Infrastructure.Monitoring.AlertService alerts)
    {
        var now = clock.GetUtcNow();
        HashSet<string> active = [];
        foreach (var dp in All())
        {
            var name = Branch(dp.BranchId)?.Name ?? "?";
            var agent = agents.Get(dp.AgentId);
            var device = agent?.MachineName ?? "?";
            var key = $"{AlertPrefix}{dp.BranchId}:";
            if (agent?.LastSeenUtc is not { } seen || now - seen > OffAlertAfter)
            {
                active.Add(key + "off");
                alerts.Raise(key + "off", Infrastructure.Monitoring.Severity.Warning, "devices", $"Distribution point of {name} ({device}) has been off for a day",
                    "Branch PCs download from HQ over the link until it is back. Turn the PC on, or choose another distribution point.", device);
            }
            if (dp.FailedPasses >= FailedPassesAlert)
            {
                active.Add(key + "sync");
                alerts.Raise(key + "sync", Infrastructure.Monitoring.Severity.Warning, "devices", $"Distribution point of {name} ({device}) cannot sync",
                    $"The last {dp.FailedPasses} sync passes failed: {dp.State?.LastError}", device);
            }
            if (DoesNotFit(dp, CachedWanted(dp.BranchId)))
            {
                active.Add(key + "fit");
                alerts.Raise(key + "fit", Infrastructure.Monitoring.Severity.Info, "devices", $"Not all files fit on the distribution point of {name}",
                    "Raise its space quota or free space on its drive; the files that don't fit come from HQ.", device);
            }
        }
        alerts.ResolveOthers(AlertPrefix, active);
    }
}
