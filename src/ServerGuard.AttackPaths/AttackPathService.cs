using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.AttackPaths;

public sealed record AttackPathReport(
    DateTimeOffset ScannedUtc, double Seconds, string Domain, int Nodes, int Edges, int Tier0, int ExposedCount, int BroadCount,
    IReadOnlyList<ExposedPrincipal> Exposed, IReadOnlyList<AttackFinding> Findings, IReadOnlyList<string> Tier0Accounts, int Sessions, string? Error);

public sealed record AttackPathTrend(DateTimeOffset At, int Exposed, int Broad, int Findings);

public sealed record AttackPathOverview(AttackPathReport? Last, IReadOnlyList<AttackPathTrend> History, bool Running);

/// <summary>
/// Attack path analysis: who in the company can, step by step, end up controlling the domain — through nested groups,
/// AD permissions, Group Policy, delegation or an admin logged on to their PC. Read-only; runs daily and on demand.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AttackPathService(IAdCollector collector, AgentRegistry agents, AlertService alerts, TimeProvider clock, ILogger<AttackPathService> logger)
{
    public const int MaxHistory = 60;

    private sealed class State
    {
        public AttackPathReport? Last { get; set; }
        public List<AttackPathTrend> History { get; set; } = [];
    }

    private readonly string _file = JsonFile.PathOf("attackpaths", "attackpaths.json");
    private readonly SemaphoreSlim _scan = new(1, 1);
    private readonly Lock _gate = new();
    private State? _state;
    private State St => _state ??= JsonFile.Load<State>(_file) ?? new State();

    public AttackPathOverview Overview()
    {
        lock (_gate) return new AttackPathOverview(St.Last, [.. St.History], _scan.CurrentCount == 0);
    }

    /// <summary>Logged-on users reported by the agents: (computer, sAMAccountName).</summary>
    public IReadOnlyList<(string Computer, string User)> Sessions() =>
        [.. agents.List().SelectMany(a => a.LoggedOnUsers.Select(u => (a.MachineName, u.Split('\\')[^1].Split('@')[0])))
            .Where(s => s.Item2.Length > 0).Distinct()];

    public async Task<AttackPathReport> ScanAsync(CancellationToken ct)
    {
        await _scan.WaitAsync(ct);
        try
        {
            var sw = Stopwatch.StartNew();
            var sessions = Sessions();
            AttackPathReport report;
            try
            {
                var snap = await Task.Run(() => collector.Collect(sessions, ct), ct);
                var g = AttackGraph.Analyze(snap);
                report = new AttackPathReport(clock.GetUtcNow(), Math.Round(sw.Elapsed.TotalSeconds, 1), snap.DomainName, g.Nodes, g.Edges, g.Tier0,
                    g.Exposed.Count(e => !e.Broad), g.Exposed.Count(e => e.Broad), g.Exposed, g.Findings, g.Tier0Names, sessions.Count, null);
            }
            catch (Exception ex) when (ex is COMException or InvalidOperationException or UnauthorizedAccessException or ArgumentException)
            {
                logger.LogWarning(ex, "Attack path scan failed");
                report = new AttackPathReport(clock.GetUtcNow(), Math.Round(sw.Elapsed.TotalSeconds, 1), "", 0, 0, 0, 0, 0, [], [], [], sessions.Count,
                    ex.Message.Trim());
            }
            int? previousExposed;
            lock (_gate)
            {
                previousExposed = St.Last?.Error is null ? St.Last?.ExposedCount : null;
                St.Last = report;
                if (report.Error is null)
                {
                    St.History.Add(new AttackPathTrend(report.ScannedUtc, report.ExposedCount, report.BroadCount, report.Findings.Count));
                    if (St.History.Count > MaxHistory) St.History.RemoveRange(0, St.History.Count - MaxHistory);
                }
                JsonFile.Save(_file, St);
            }
            if (report.Error is null) RaiseAlerts(report, previousExposed);
            return report;
        }
        finally { _scan.Release(); }
    }

    private void RaiseAlerts(AttackPathReport r, int? previousExposed)
    {
        var broad = r.Exposed.Where(e => e.Broad).Select(e => e.Name).ToList();
        if (broad.Count > 0)
            alerts.Raise("attackpaths:broad", Severity.Critical, "security", $"Every user can reach domain admin: {string.Join(", ", broad)}",
                "An attack path starts from a group everybody is in. Open Attack paths to see the steps and remove the permission or membership.");
        else alerts.Resolve("attackpaths:broad");
        var dcsync = r.Findings.Where(f => f.Kind == FindingKinds.DcSync).Select(f => f.Subject).ToList();
        if (dcsync.Count > 0)
            alerts.Raise("attackpaths:dcsync", Severity.Critical, "security", $"Non-admin accounts can copy every password (DCSync): {string.Join(", ", dcsync)}",
                "Remove the 'Replicating Directory Changes' rights from them on the domain object.");
        else alerts.Resolve("attackpaths:dcsync");
        if (previousExposed is { } prev && r.ExposedCount > prev)
            alerts.Raise("attackpaths:more", Severity.Warning, "security", $"More accounts have a path to domain admin ({prev} → {r.ExposedCount})",
                "Something changed in group memberships or AD permissions since the last scan.");
        else if (previousExposed is { } p2 && r.ExposedCount <= p2) alerts.Resolve("attackpaths:more");
    }
}

/// <summary>Daily scan (first one a few minutes after start).</summary>
[SupportedOSPlatform("windows")]
public sealed class AttackPathScheduler(AttackPathService svc, ILogger<AttackPathScheduler> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromMinutes(5), stoppingToken); } catch (OperationCanceledException) { return; }
        while (!stoppingToken.IsCancellationRequested)
        {
            var last = svc.Overview().Last?.ScannedUtc;
            if (last is null || DateTimeOffset.UtcNow - last > TimeSpan.FromHours(23))
            {
                try { await svc.ScanAsync(stoppingToken); }
                catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Attack path scan failed"); }
            }
            try { await Task.Delay(TimeSpan.FromHours(1), stoppingToken); } catch (OperationCanceledException) { break; }
        }
    }
}
