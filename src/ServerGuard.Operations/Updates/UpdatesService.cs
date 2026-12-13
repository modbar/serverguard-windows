using ServerGuard.Core.Operations;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Operations.Updates;

public sealed class DeviceUpdateState
{
    public string Machine { get; set; } = "";
    public int? Pending { get; set; }
    public List<PendingUpdate> Updates { get; set; } = [];
    public DateTimeOffset? ScanUtc { get; set; }
    public UpdateInstallResult? LastInstall { get; set; }
    public bool Installing { get; set; }
    public DateTimeOffset? InstallRequestedUtc { get; set; }
    public string? InstallRequestedBy { get; set; }
    public DateTimeOffset? InstallPickedUtc { get; set; }
    public bool ScanRequested { get; set; }
    public DateTimeOffset? ReportedUtc { get; set; }
    /// <summary>The agent's last confirmation that Windows Update is stopped on the computer.</summary>
    public UpdateBlockState? Block { get; set; }
}

/// <summary>"Stop Windows Update on every computer (agent)": on = each agent stops it on its computer and confirms.</summary>
public sealed record UpdateBlockSetting(bool Enabled, string? ChangedBy = null, DateTimeOffset? ChangedUtc = null);

public static class BlockStatuses
{
    public const string Confirmed = "confirmed";
    public const string NotBlocked = "notBlocked";
    public const string Stale = "stale";
    public const string Unknown = "unknown";
}

public static class UpdateStatuses
{
    public const string Installing = "installing";
    public const string Requested = "requested";
    public const string Reboot = "reboot";
    public const string Pending = "pending";
    public const string Stale = "stale";
    public const string Ok = "ok";
    public const string Unknown = "unknown";
}

public sealed record DeviceUpdateRow(
    Guid AgentId, string Machine, bool Online, string? Os, DateTimeOffset? LastUpdateInstalled, int? DaysSinceUpdate, bool RebootPending,
    int? Pending, IReadOnlyList<PendingUpdate> Updates, DateTimeOffset? ScanUtc, UpdateInstallResult? LastInstall, DateTimeOffset? InstallRequestedUtc,
    string Status, UpdateBlockState? Block = null, string BlockStatus = BlockStatuses.Unknown);

/// <summary>One update across all computers: how many miss it, and whether IT approved it.</summary>
public sealed record UpdateCatalogItem(string Kb, string Title, string? Severity, int Devices, bool Approved, string? ApprovedBy, DateTimeOffset? ApprovedUtc);

public sealed record UpdatesOverview(int Devices, int UpToDate, int WithPending, int Stale, int RebootPending, IReadOnlyList<DeviceUpdateRow> Rows,
    IReadOnlyList<UpdateCatalogItem> Catalog, UpdateBlockSetting? Block = null, int BlockConfirmed = 0);

public sealed record UpdateBlockRequest(bool Enabled);

public sealed record ApproveUpdateRequest(string Kb, string? Title);

public sealed record UpdateRequest(IReadOnlyList<Guid>? AgentIds, bool AllWithPending = false);

/// <summary>Windows Update across the agents: who is behind, install now, restart the ones waiting for a restart.</summary>
public sealed class UpdatesService(AgentRegistry agents, AlertService alerts, TimeProvider clock)
{
    public const int StaleDays = 30;
    private readonly string _file = JsonFile.PathOf("operations", "updates.json");
    private readonly string _approvalsFile = JsonFile.PathOf("operations", "update-approvals.json");
    private readonly string _blockFile = JsonFile.PathOf("operations", "update-block.json");
    private UpdateBlockSetting? _block;

    /// <summary>A confirmation older than this no longer counts (agents re-confirm every 6 hours while online).</summary>
    public static readonly TimeSpan BlockConfirmationMaxAge = TimeSpan.FromHours(24);

    public UpdateBlockSetting BlockSetting
    {
        get { lock (_gate) return _block ??= JsonFile.Load<UpdateBlockSetting>(_blockFile) ?? new(false); }
    }

    /// <summary>Turns "Stop Windows Update" on every computer on or off. Off: agents remove only the settings they wrote.</summary>
    public UpdateBlockSetting SetBlock(bool enabled, string actor)
    {
        UpdateBlockSetting s;
        List<string> machines;
        lock (_gate)
        {
            s = _block = new UpdateBlockSetting(enabled, actor, clock.GetUtcNow());
            JsonFile.Save(_blockFile, s);
            machines = [.. States.Keys];
        }
        if (!enabled) foreach (var m in machines) alerts.Resolve(BlockAlertKey(m));
        return s;
    }

    private static string BlockAlertKey(string machine) => $"update-block:{machine.ToUpperInvariant()}";

    /// <summary>What the dashboard shows for a computer's confirmation (pure, unit-tested).</summary>
    public static string ClassifyBlock(UpdateBlockState? b, DateTimeOffset now) => b switch
    {
        null => BlockStatuses.Unknown,
        { Blocked: false } => BlockStatuses.NotBlocked,
        _ when now - b.CheckedUtc > BlockConfirmationMaxAge => BlockStatuses.Stale,
        _ => BlockStatuses.Confirmed,
    };
    private readonly Lock _gate = new();
    private Dictionary<string, DeviceUpdateState>? _states;
    private List<UpdateApproval>? _approvals;

    private List<UpdateApproval> Approvals => _approvals ??= JsonFile.Load<List<UpdateApproval>>(_approvalsFile) ?? [];

    private Dictionary<string, DeviceUpdateState> States =>
        _states ??= (JsonFile.Load<List<DeviceUpdateState>>(_file) ?? []).ToDictionary(s => s.Machine, StringComparer.OrdinalIgnoreCase);

    private void Save() => JsonFile.Save(_file, States.Values.ToList());

    private DeviceUpdateState For(string machine) =>
        States.TryGetValue(machine, out var s) ? s : States[machine] = new DeviceUpdateState { Machine = machine };

    /// <summary>The single status shown for a computer, most urgent first (pure, unit-tested).</summary>
    public static string Classify(DeviceUpdateState? s, DateTimeOffset? lastInstalled, bool rebootPending, DateTimeOffset now)
    {
        if (s is { Installing: true }) return UpdateStatuses.Installing;
        if (s is { InstallRequestedUtc: not null, InstallPickedUtc: null }) return UpdateStatuses.Requested;
        if (rebootPending) return UpdateStatuses.Reboot;
        if (s?.Pending > 0) return UpdateStatuses.Pending;
        if (lastInstalled is { } d && now - d > TimeSpan.FromDays(StaleDays)) return UpdateStatuses.Stale;
        if (s?.Pending == 0) return UpdateStatuses.Ok;
        return lastInstalled is null ? UpdateStatuses.Unknown : UpdateStatuses.Ok;
    }

    public AgentUpdateOrders Orders(string machine)
    {
        lock (_gate)
        {
            var s = For(machine);
            var install = s is { InstallRequestedUtc: not null, InstallPickedUtc: null };
            var scan = s.ScanRequested;
            if (install) s.InstallPickedUtc = clock.GetUtcNow();
            s.ScanRequested = false;
            if (install || scan) Save();
            return new AgentUpdateOrders(install, scan, [.. Approvals.Select(a => a.Kb)], BlockSetting.Enabled);
        }
    }

    public void Accept(string machine, AgentUpdateReport r)
    {
        UpdateInstallResult? newResult = null;
        lock (_gate)
        {
            var s = For(machine);
            if (r.LastInstall is { } li && li.At != s.LastInstall?.At) newResult = li;
            s.Pending = r.Pending ?? s.Pending;
            s.Updates = (r.Updates ?? s.Updates).Take(50).ToList();
            s.ScanUtc = r.ScanUtc ?? s.ScanUtc;
            s.LastInstall = r.LastInstall ?? s.LastInstall;
            s.Installing = r.Installing;
            s.ReportedUtc = clock.GetUtcNow();
            s.Block = r.Block ?? s.Block;
            if (!r.Installing && newResult is not null) { s.InstallRequestedUtc = null; s.InstallPickedUtc = null; s.InstallRequestedBy = null; }
            Save();
        }
        if (r.Block is { } b)
        {
            if (b.Blocked || !BlockSetting.Enabled) alerts.Resolve(BlockAlertKey(machine));
            else
                alerts.Raise(BlockAlertKey(machine), Severity.Warning, "updates", $"Windows Update is not stopped on {machine}",
                    b.Error is { } e ? $"The agent could not stop it: {e}" : $"Missing: {string.Join(", ", b.Missing)}", machine);
        }
        if (newResult is { } n)
        {
            var key = $"updates-failed:{machine.ToUpperInvariant()}";
            if (n.Failed > 0 || n.Error is not null)
                alerts.Raise(key, Severity.Warning, "updates", $"Windows Update failed on {machine}", n.Error ?? $"{n.Failed} update(s) failed, {n.Installed} installed.", machine);
            else alerts.Resolve(key);
        }
    }

    public UpdatesOverview Overview()
    {
        var now = clock.GetUtcNow();
        Dictionary<string, DeviceUpdateState> snapshot;
        lock (_gate) snapshot = new(States, StringComparer.OrdinalIgnoreCase);
        var rows = agents.List().Select(a =>
        {
            var s = snapshot.GetValueOrDefault(a.MachineName);
            var status = Classify(s, a.LastUpdateInstalled, a.RebootPending, now);
            return new DeviceUpdateRow(a.Id, a.MachineName, a.Online, a.Os, a.LastUpdateInstalled,
                a.LastUpdateInstalled is { } d ? (int)(now - d).TotalDays : null, a.RebootPending,
                s?.Pending, s?.Updates ?? [], s?.ScanUtc, s?.LastInstall, s?.InstallRequestedUtc, status, s?.Block, ClassifyBlock(s?.Block, now));
        }).OrderBy(r => Array.IndexOf([UpdateStatuses.Reboot, UpdateStatuses.Stale, UpdateStatuses.Pending, UpdateStatuses.Installing, UpdateStatuses.Requested, UpdateStatuses.Unknown, UpdateStatuses.Ok], r.Status))
          .ThenBy(r => r.Machine, StringComparer.OrdinalIgnoreCase).ToList();
        List<UpdateApproval> approvals;
        lock (_gate) approvals = [.. Approvals];
        return new UpdatesOverview(rows.Count, rows.Count(r => r.Status == UpdateStatuses.Ok), rows.Count(r => r.Pending > 0),
            rows.Count(r => r.DaysSinceUpdate > StaleDays), rows.Count(r => r.RebootPending), rows, Catalog(snapshot.Values, approvals),
            BlockSetting, rows.Count(r => r.BlockStatus == BlockStatuses.Confirmed));
    }

    /// <summary>Every update missing somewhere (by KB), most computers first, then approved ones no computer misses (pure).</summary>
    public static List<UpdateCatalogItem> Catalog(IEnumerable<DeviceUpdateState> states, IReadOnlyList<UpdateApproval> approvals)
    {
        var byKb = approvals.ToDictionary(a => a.Kb, StringComparer.OrdinalIgnoreCase);
        var missing = states.SelectMany(s => s.Updates.Where(u => u.Kb is not null).DistinctBy(u => u.Kb, StringComparer.OrdinalIgnoreCase))
            .GroupBy(u => u.Kb!, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var a = byKb.GetValueOrDefault(g.Key);
                var first = g.First();
                return new UpdateCatalogItem(g.Key.ToUpperInvariant(), first.Title, g.Select(u => u.Severity).FirstOrDefault(x => x is not null), g.Count(),
                    a is not null, a?.ApprovedBy, a?.ApprovedUtc);
            })
            .OrderByDescending(i => i.Devices).ThenBy(i => i.Kb, StringComparer.Ordinal).ToList();
        var listed = missing.Select(i => i.Kb).ToHashSet(StringComparer.OrdinalIgnoreCase);
        missing.AddRange(approvals.Where(a => !listed.Contains(a.Kb))
            .Select(a => new UpdateCatalogItem(a.Kb, a.Title ?? a.Kb, null, 0, true, a.ApprovedBy, a.ApprovedUtc)));
        return missing;
    }

    /// <summary>Allows an update: every computer missing it installs it by itself (no restart). Approving twice changes nothing.</summary>
    public UpdateApproval Approve(string kb, string? title, string actor)
    {
        var k = UpdateKb.Normalize(kb);
        lock (_gate)
        {
            if (Approvals.FirstOrDefault(a => a.Kb == k) is { } existing) return existing;
            var t = title?.Trim() is { Length: > 0 } x ? x[..Math.Min(300, x.Length)] : null;
            var a = new UpdateApproval(k, t, actor, clock.GetUtcNow());
            Approvals.Add(a);
            JsonFile.Save(_approvalsFile, Approvals);
            return a;
        }
    }

    /// <summary>Withdraws an approval (computers that installed it keep it).</summary>
    public bool Revoke(string kb)
    {
        var k = UpdateKb.Normalize(kb);
        lock (_gate)
        {
            if (Approvals.RemoveAll(a => a.Kb == k) == 0) return false;
            JsonFile.Save(_approvalsFile, Approvals);
            return true;
        }
    }

    private IReadOnlyList<Guid> Pick(UpdateRequest req, Func<DeviceUpdateRow, bool> all) =>
        req.AllWithPending ? Overview().Rows.Where(all).Select(r => r.AgentId).ToList() : (req.AgentIds ?? []).Distinct().ToList();

    /// <summary>Asks the agents to install all missing updates now (no automatic restart).</summary>
    public int RequestInstall(UpdateRequest req, string actor)
    {
        var ids = Pick(req, r => r.Pending > 0 || r.Status == UpdateStatuses.Stale);
        var n = 0;
        lock (_gate)
        {
            foreach (var id in ids)
            {
                if (agents.Get(id) is not { } a) continue;
                var s = For(a.MachineName);
                s.InstallRequestedUtc = clock.GetUtcNow();
                s.InstallRequestedBy = actor;
                s.InstallPickedUtc = null;
                n++;
            }
            Save();
        }
        return n;
    }

    public int RequestScan(UpdateRequest req)
    {
        var ids = Pick(req, _ => true);
        lock (_gate)
        {
            foreach (var id in ids) if (agents.Get(id) is { } a) For(a.MachineName).ScanRequested = true;
            Save();
        }
        return ids.Count;
    }

    /// <summary>Restarts the computers that wait for a restart (users get a 1-minute warning from the agent).</summary>
    public int RestartPending(UpdateRequest req, string actor)
    {
        var ids = Pick(req, r => r.RebootPending);
        var n = 0;
        foreach (var id in ids)
            if (agents.Get(id) is not null) { agents.Queue(id, Core.Agents.AgentCommandTypes.Restart, null, actor); n++; }
        return n;
    }
}
