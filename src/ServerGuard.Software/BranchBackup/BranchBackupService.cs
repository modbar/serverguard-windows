using System.Security.Cryptography;
using System.Text;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Backup;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Software.Distribution;

namespace ServerGuard.Software.BranchBackup;

/// <summary>Branch backup settings (web: Join devices → Branch backup). BranchSpeedMbit: per branch, the HQ upload limit shared by its PCs.</summary>
public sealed record BranchBackupSettings(bool Enabled = false, int RetentionDays = BranchBackupRules.DefaultRetentionDays, string WindowStart = "22:00",
    string WindowEnd = "06:00", int MaxFileGb = 2, IReadOnlyList<string>? SkipExtensions = null, int HqQuotaGb = 500,
    IReadOnlyDictionary<Guid, int>? BranchSpeedMbit = null)
{
    public static readonly IReadOnlyList<string> DefaultSkip = [".iso", ".vhd", ".vhdx", ".tmp", ".ost"];
    public const int DefaultSpeedMbit = 10;
    public IReadOnlyList<string> Skip => SkipExtensions ?? DefaultSkip;
    public int SpeedOf(Guid branch) => BranchSpeedMbit?.GetValueOrDefault(branch) is > 0 and var v ? v : DefaultSpeedMbit;
}

public sealed record BackupSnapshotView(Guid Id, DateTimeOffset At, int Files, long Bytes);

/// <summary>A set as the web shows it. State: ok | late | error | old-home. Never the key.</summary>
public sealed record BackupSetView(Guid Id, string Machine, Guid BranchId, string Branch, string Home, Guid? DpAgentId, DateTimeOffset CreatedUtc,
    DateTimeOffset? LastUtc, int Files, long Bytes, long StoreBytes, string? LastError, bool Full, string State, IReadOnlyList<BackupSnapshotView> Snapshots);

/// <summary>Branch backup on the server: one set per branch + machine name (a re-enrolled PC keeps its set), each with a fixed home (the
/// branch's DP, or HQ), its key sealed with SecretBox, tonight's plan per PC, restore orders that grant read-only access, and alerts.</summary>
public sealed class BranchBackupService(DistributionPointService dp, JoinService join, AgentRegistry agents, SecretBox secrets, AlertService alerts,
    TimeProvider clock)
{
    private sealed class SetRecord
    {
        public Guid Id { get; set; }
        public Guid BranchId { get; set; }
        public string Machine { get; set; } = "";
        /// <summary>The agent the set belongs to: the name a PC reports is not proof of who it is.</summary>
        public Guid AgentId { get; set; }
        /// <summary>When its agent was last seen: the 30-day drop counts from here, also after the agent was removed or renamed.</summary>
        public DateTimeOffset LastSeenUtc { get; set; }
        public string Home { get; set; } = BackupStoreKinds.Hq;
        public Guid? DpAgentId { get; set; }
        public string SealedKey { get; set; } = "";
        public DateTimeOffset CreatedUtc { get; set; }
        public DateTimeOffset? OldHomeSinceUtc { get; set; }
        public DateTimeOffset? LastUtc { get; set; }
        public int Files { get; set; }
        public long Bytes { get; set; }
        public long StoreBytes { get; set; }
        public string? LastError { get; set; }
        public bool Full { get; set; }
        public List<BackupSnapshotView> Snapshots { get; set; } = [];
    }

    private sealed class OrderRecord
    {
        public Guid TargetAgentId { get; set; }
        public Guid SetId { get; set; }
        public DateTimeOffset CreatedUtc { get; set; }
    }

    private sealed class State
    {
        public BranchBackupSettings Settings { get; set; } = new();
        public List<SetRecord> Sets { get; set; } = [];
        public List<OrderRecord> Orders { get; set; } = [];
    }

    public const string Old = "old-home";
    public static readonly TimeSpan OrderLife = TimeSpan.FromDays(7);
    private const int SnapshotsKept = 60;
    private readonly string _file = JsonFile.PathOf("branch-backup", "sets.json");
    private readonly Lock _lock = new();
    private State? _state;

    private State S => _state ??= JsonFile.Load<State>(_file) ?? new State();
    private void Save() => JsonFile.Save(_file, S);

    /// <summary>With the skip list filled in (the defaults when never set), so what the web edits and saves back keeps them.</summary>
    public BranchBackupSettings Settings() { lock (_lock) return S.Settings with { SkipExtensions = S.Settings.Skip }; }

    public void Save(BranchBackupSettings settings, string actor)
    {
        if (settings.RetentionDays is < 1 or > 60) throw new ArgumentException("Keep backups for 1 to 60 days.");
        if (!TimeOnly.TryParse(settings.WindowStart, out _) || !TimeOnly.TryParse(settings.WindowEnd, out _)) throw new ArgumentException("Use HH:mm for the window.");
        if (settings.MaxFileGb is < 1 or > 100) throw new ArgumentException("The largest file is 1 to 100 GB.");
        if (settings.HqQuotaGb is < 10 or > 100_000) throw new ArgumentException("The HQ space is 10 GB or more.");
        if (settings.BranchSpeedMbit?.Values.Any(v => v is < 1 or > 10_000) == true) throw new ArgumentException("Speeds are 1 to 10000 Mbit/s.");
        var skip = (settings.SkipExtensions ?? BranchBackupSettings.DefaultSkip)
            .Select(e => e.Trim().ToLowerInvariant()).Where(e => e.Length > 0).Select(e => e.StartsWith('.') ? e : "." + e).Distinct().ToList();
        lock (_lock)
        {
            S.Settings = settings with { SkipExtensions = skip };
            Save();
        }
        _ = actor;
    }

    // ---------------- tonight's plan ----------------

    private static bool Eligible(AgentRecord? a) =>
        a?.Last is { } r && !r.Os.Contains("Server", StringComparison.OrdinalIgnoreCase) && AgentFeatures.AtLeast(r.AgentVersion, AgentFeatures.MinBranchBackup);

    private bool Owns(AgentRecord a, SetRecord s) => s.AgentId == a.Id && dp.BranchOf(a)?.Id == s.BranchId;

    /// <summary>A re-enrolled PC (reinstall, Reset or a fresh Windows) gets a new agent id under the same name: it takes over the set only
    /// when the old agent is gone and it enrolled after that agent was last seen, so a running PC's set can't be claimed by name.</summary>
    private bool TakesOver(AgentRecord a, SetRecord s) =>
        s.AgentId != a.Id && agents.Get(s.AgentId) is null && a.EnrolledUtc >= s.LastSeenUtc
        && s.Machine.Equals(a.MachineName, StringComparison.OrdinalIgnoreCase);

    /// <summary>Tonight's backup for this PC, or null: backups off, a server, an agent before 1.27, not in a branch, or a DP home whose DP is
    /// not working tonight (skipped, never sent to HQ).</summary>
    public BackupPlan? PlanFor(Guid agentId)
    {
        var a = agents.Get(agentId);
        if (!Eligible(a) || dp.BranchOf(a) is not { } branch) return null;
        var now = clock.GetUtcNow();
        SetRecord set;
        BranchBackupSettings settings;
        int hqPeers;
        lock (_lock)
        {
            settings = S.Settings;
            if (!settings.Enabled) return null;
            var point = dp.Get(branch.Id);
            var home = point is null ? BackupStoreKinds.Hq : BackupStoreKinds.Dp;
            var current = S.Sets.FirstOrDefault(s => s.OldHomeSinceUtc is null && s.BranchId == branch.Id && s.AgentId == a!.Id)
                ?? S.Sets.FirstOrDefault(s => s.OldHomeSinceUtc is null && s.BranchId == branch.Id && TakesOver(a!, s));
            if (current is not null && current.AgentId != a!.Id)
            {
                foreach (var old in S.Sets.Where(s => s.AgentId == current.AgentId && s.BranchId == branch.Id)) old.AgentId = a.Id; // old homes too
                Save();
            }
            if (current is not null && (current.Home != home || current.DpAgentId != point?.AgentId))
            {
                current.OldHomeSinceUtc = now; // the DP was set, replaced or removed: a new set on the new home
                current = null;
            }
            if (current is null)
            {
                current = new SetRecord
                {
                    Id = Guid.NewGuid(), BranchId = branch.Id, Machine = a!.MachineName.ToUpperInvariant(), AgentId = a.Id, LastSeenUtc = now,
                    Home = home, DpAgentId = point?.AgentId,
                    SealedKey = secrets.Protect(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)))
                        ?? throw new InvalidOperationException("The backup key could not be sealed."), CreatedUtc = now,
                };
                S.Sets.Add(current);
                Save();
            }
            set = current;
            hqPeers = S.Sets.Count(s => s.OldHomeSinceUtc is null && s.BranchId == branch.Id && s.Home == BackupStoreKinds.Hq);
        }
        BackupStoreRef? store = set.Home == BackupStoreKinds.Dp ? dp.DpBackupStore(a, set.Id, write: true) : HqStore(set.Id);
        if (store is null || secrets.Unprotect(set.SealedKey) is not { } key) return null;
        var start = TimeOnly.Parse(settings.WindowStart);
        var end = TimeOnly.Parse(settings.WindowEnd);
        var windowMinutes = (int)((end - start).TotalMinutes is var m && m <= 0 ? m + 1440 : m);
        // DP: the LAN takes them all at once, spread over the first hour. HQ: spread over the whole window, sharing the branch's limit.
        var spread = set.Home == BackupStoreKinds.Dp ? Math.Min(60, windowMinutes) : Math.Max(1, windowMinutes - 60);
        var speed = set.Home == BackupStoreKinds.Dp ? 0 : Math.Max(1, settings.SpeedOf(branch.Id) / Math.Max(1, hqPeers));
        return new BackupPlan(set.Id, key, store, start, end, StableMinute(set.Machine, spread), (long)settings.MaxFileGb << 30, settings.Skip, speed);
    }

    private static BackupStoreRef HqStore(Guid set) => new(BackupStoreKinds.Hq, $"api/agent/backup/{set:N}/", "", null);

    private static int StableMinute(string machine, int spread) =>
        (int)(BitConverter.ToUInt32(SHA256.HashData(Encoding.UTF8.GetBytes(machine.ToUpperInvariant())), 0) % (uint)Math.Max(1, spread));

    // ---------------- results ----------------

    /// <summary>A night's result from the set's owner. False for anyone else.</summary>
    public bool Done(Guid agentId, BackupDoneReport r)
    {
        if (agents.Get(agentId) is not { } a) return false;
        string fullKey;
        bool anyFull;
        lock (_lock)
        {
            if (S.Sets.FirstOrDefault(s => s.Id == r.SetId) is not { } set || !Owns(a, set)) return false;
            fullKey = FullKey(set);
            if (r.Error is null && r.SnapshotId is { } snap)
            {
                set.LastUtc = r.At;
                set.Files = r.Files;
                set.Bytes = r.Bytes;
                set.LastError = null;
                set.Full = false;
                set.Snapshots.Add(new BackupSnapshotView(snap, r.At, r.Files, r.Bytes));
                if (set.Snapshots.Count > SnapshotsKept) set.Snapshots.RemoveRange(0, set.Snapshots.Count - SnapshotsKept);
            }
            else
            {
                set.LastError = r.Error ?? "The backup did not finish.";
                set.Full = r.Full;
            }
            // The store's alert stays while any current set on it was last refused for space.
            anyFull = S.Sets.Any(s => s.Full && s.OldHomeSinceUtc is null && FullKey(s) == fullKey);
            Save();
        }
        if (r.Full)
            alerts.Raise(fullKey, Severity.Warning, "devices", "Branch backup space is full",
                $"{a.MachineName} could not back up: {r.Error}", "branch-backup");
        else if (!anyFull) alerts.Resolve(fullKey);
        if (r.Error is null) alerts.Resolve(LateKey(r.SetId));
        return true;
    }

    private static string FullKey(SetRecord s) => s.Home == BackupStoreKinds.Dp ? $"backup:full:{s.DpAgentId:N}" : "backup:full:hq";
    private static string LateKey(Guid set) => $"backup:late:{set:N}";

    /// <summary>The DP's report of what it holds per set.</summary>
    public void DpHolds(Guid dpAgentId, IReadOnlyList<Core.Distribution.DpBackupSetState> held)
    {
        lock (_lock)
        {
            foreach (var h in held)
                if (S.Sets.FirstOrDefault(s => s.Id == h.SetId && s.DpAgentId == dpAgentId) is { } set) set.StoreBytes = h.Bytes;
            Save();
        }
    }

    /// <summary>"No backup for 3 days" for PCs that are on, and the 30-day drops (old homes, machines gone).</summary>
    public void Evaluate()
    {
        var now = clock.GetUtcNow();
        List<Guid> late = [], fine = [], dropped = [];
        lock (_lock)
        {
            var changed = false;
            foreach (var s in S.Sets.ToList())
            {
                var owner = agents.Get(s.AgentId);
                // Kept on the set, so a removed or renamed agent's backups stay their 30 days. Saved when it moved an hour, not every 30 s.
                if (owner?.LastSeenUtc is { } seenNow && seenNow - s.LastSeenUtc > TimeSpan.FromHours(1)) { s.LastSeenUtc = seenNow; changed = true; }
                DateTimeOffset? lastSeen = owner?.LastSeenUtc is { } ownerSeen && ownerSeen > s.LastSeenUtc ? ownerSeen : s.LastSeenUtc;
                if ((s.OldHomeSinceUtc is { } since && now - since > BranchBackupRules.DropAfter)
                    || (s.OldHomeSinceUtc is null && now - lastSeen > BranchBackupRules.DropAfter))
                {
                    S.Sets.Remove(s);
                    dropped.Add(s.Id);
                    continue;
                }
                if (s.OldHomeSinceUtc is not null || !S.Settings.Enabled) { fine.Add(s.Id); continue; }
                var on = owner?.LastSeenUtc is { } ls && now - ls <= TimeSpan.FromHours(24);
                if (on && now - (s.LastUtc ?? s.CreatedUtc) > BranchBackupRules.NoBackupAlertAfter) late.Add(s.Id);
                else fine.Add(s.Id);
            }
            if (S.Orders.RemoveAll(o => now - o.CreatedUtc > OrderLife) > 0 || dropped.Count > 0 || changed) Save(); // runs every 30 s: write only on change
        }
        foreach (var id in late)
        {
            var v = Sets().FirstOrDefault(x => x.Id == id);
            alerts.Raise(LateKey(id), Severity.Warning, "devices", $"No backup of {v?.Machine} for 3 days",
                v?.LastError is { } e ? "Last error: " + e : "The PC was on but did not back up.", "branch-backup");
        }
        foreach (var id in fine.Concat(dropped)) alerts.Resolve(LateKey(id));
    }

    // ---------------- views ----------------

    public IReadOnlyList<BackupSetView> Sets()
    {
        var names = join.Branches().ToDictionary(b => b.Id, b => b.Name);
        var now = clock.GetUtcNow();
        lock (_lock)
            return [.. S.Sets.Select(s => new BackupSetView(s.Id, s.Machine, s.BranchId, names.GetValueOrDefault(s.BranchId) ?? "", s.Home, s.DpAgentId,
                s.CreatedUtc, s.LastUtc, s.Files, s.Bytes, s.StoreBytes, s.LastError, s.Full,
                s.OldHomeSinceUtc is not null ? Old : s.LastError is not null ? "error"
                    : now - (s.LastUtc ?? s.CreatedUtc) > BranchBackupRules.NoBackupAlertAfter ? "late" : "ok",
                [.. s.Snapshots.OrderByDescending(x => x.At)]))];
    }

    /// <summary>The sets a device page offers: its own and the other sets of its branch.</summary>
    public IReadOnlyList<BackupSetView> SetsFor(Guid agentId) =>
        agents.Get(agentId) is { } a && dp.BranchOf(a) is { } b ? [.. Sets().Where(s => s.BranchId == b.Id)] : [];

    public IReadOnlyList<Guid> SetsForDp(Guid dpAgentId) { lock (_lock) return [.. S.Sets.Where(s => s.Home == BackupStoreKinds.Dp && s.DpAgentId == dpAgentId).Select(s => s.Id)]; }

    public IReadOnlyList<Guid> HqSets() { lock (_lock) return [.. S.Sets.Where(s => s.Home == BackupStoreKinds.Hq).Select(s => s.Id)]; }

    public Guid? LatestSnapshot(Guid setId) { lock (_lock) return S.Sets.FirstOrDefault(s => s.Id == setId)?.Snapshots.LastOrDefault()?.Id; }

    /// <summary>The newest set of this machine in this branch (for "restore the last backup" after a reset or install).</summary>
    public Guid? CurrentSetOf(Guid agentId)
    {
        if (agents.Get(agentId) is not { } a) return null;
        lock (_lock) return S.Sets.Where(s => Owns(a, s) && s.Snapshots.Count > 0).OrderByDescending(s => s.LastUtc).FirstOrDefault()?.Id;
    }

    public void Delete(Guid setId, string actor)
    {
        lock (_lock)
        {
            if (S.Sets.RemoveAll(s => s.Id == setId) == 0) throw new KeyNotFoundException("No such backup.");
            S.Orders.RemoveAll(o => o.SetId == setId);
            Save();
        }
        alerts.Resolve(LateKey(setId));
        _ = actor;
    }

    // ---------------- restore ----------------

    /// <summary>Queue backup-restore of a snapshot to a PC of the set's branch. The PC may then read that set (read-only) for 7 days.</summary>
    public AgentCommand OrderRestore(Guid targetAgentId, Guid setId, Guid snapshotId, string? user, string actor)
    {
        var target = agents.Get(targetAgentId) ?? throw new KeyNotFoundException("Agent not found.");
        if (!Eligible(target)) throw new ArgumentException($"Update the agent on this PC first (needs {AgentFeatures.MinBranchBackup} or later).");
        var branch = dp.BranchOf(target);
        lock (_lock)
        {
            var set = S.Sets.FirstOrDefault(s => s.Id == setId) ?? throw new KeyNotFoundException("No such backup.");
            if (branch?.Id != set.BranchId) throw new ArgumentException("Restore a backup to a PC of the same branch.");
            if (set.Snapshots.All(s => s.Id != snapshotId)) throw new ArgumentException("No such snapshot in this backup.");
        }
        user = user?.Trim() is { Length: > 0 } u ? u : null;
        if (user is not null && (user.Length > 100 || user.Contains('|'))) throw new ArgumentException("Not a user name.");
        var cmd = agents.Queue(targetAgentId, AgentCommandTypes.BackupRestore, new BackupRestoreOrder(setId, snapshotId, user).Argument(), actor,
            fromResetJob: true);
        lock (_lock)
        {
            S.Orders.Add(new OrderRecord { TargetAgentId = targetAgentId, SetId = setId, CreatedUtc = clock.GetUtcNow() });
            Save();
        }
        return cmd;
    }

    private bool MayRead(AgentRecord a, SetRecord s, DateTimeOffset now) =>
        Owns(a, s) || S.Orders.Any(o => o.TargetAgentId == a.Id && o.SetId == s.Id && now - o.CreatedUtc <= OrderLife);

    /// <summary>The key and a read-only store for a set this agent owns or has a restore order for; null otherwise (or a DP not reachable).</summary>
    public RestoreAccess? RestoreAccessFor(Guid agentId, Guid setId)
    {
        if (agents.Get(agentId) is not { } a) return null;
        SetRecord set;
        int speed;
        lock (_lock)
        {
            if (S.Sets.FirstOrDefault(s => s.Id == setId) is not { } found || !MayRead(a, found, clock.GetUtcNow())) return null;
            set = found;
            speed = S.Settings.SpeedOf(set.BranchId);
        }
        var store = set.Home == BackupStoreKinds.Dp ? dp.DpBackupStore(a, set.Id, write: false) : HqStore(set.Id);
        if (store is null || secrets.Unprotect(set.SealedKey) is not { } key) return null;
        return new RestoreAccess(key, store, set.Home == BackupStoreKinds.Dp ? 0 : speed);
    }

    /// <summary>The HQ store: writes only by the owner of a current HQ set; reads by the owner or a restore order.</summary>
    public bool MayAccessHq(Guid agentId, Guid setId, bool write)
    {
        if (agents.Get(agentId) is not { } a) return false;
        lock (_lock)
        {
            if (S.Sets.FirstOrDefault(s => s.Id == setId && s.Home == BackupStoreKinds.Hq) is not { } set) return false;
            return write ? Owns(a, set) && set.OldHomeSinceUtc is null : MayRead(a, set, clock.GetUtcNow());
        }
    }

    /// <summary>Plugs branch backup into the distribution point (its settings and reports) and into Reset/Install (restore when back).</summary>
    public void WireTo(DistributionPointService point, Infrastructure.Join.ResetJoinService? resets = null)
    {
        point.BackupSetsFor = SetsForDp;
        point.OnBackupState = DpHolds;
        point.BackupRetentionDays = RetentionDays;
        if (resets is null) return;
        resets.CurrentBackupSet = CurrentSetOf;
        resets.OnCompletedRestore = (agent, set) =>
        {
            var snap = LatestSnapshot(set) ?? throw new InvalidOperationException("The backup has no snapshot.");
            OrderRestore(agent, set, snap, null, "reset-and-join");
            return Task.CompletedTask;
        };
    }

    public int RetentionDays() { lock (_lock) return S.Settings.RetentionDays; }

    public long HqQuotaBytes() { lock (_lock) return (long)S.Settings.HqQuotaGb << 30; }
}
