using ServerGuard.Core.Agents;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Directory;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Api.Monitoring;

public sealed record AdStats(int Users, int Enabled, int Disabled, int Locked, int PasswordExpired, int NeverLoggedOn, int Computers, DateTimeOffset At);

/// <summary>The server's own metrics (sampled every 30 s, 4 h kept) and cached AD statistics.</summary>
public sealed class ServerMetrics
{
    private readonly Queue<MetricPoint> _points = new();
    public MetricsCollector Collector { get; } = new();
    public AdStats? Ad { get; set; }

    public void Add(MetricPoint p)
    {
        lock (_points)
        {
            _points.Enqueue(p);
            while (_points.Count > 480) _points.Dequeue();
        }
    }

    public IReadOnlyList<MetricPoint> Points()
    {
        lock (_points) return [.. _points];
    }
}

/// <summary>Samples metrics and evaluates alert rules: devices offline, disks full, Defender, failed/stale backups, locked accounts.</summary>
public sealed class MonitoringService(
    ServerMetrics metrics, AgentRegistry agents, AlertService alerts, BackupStore backups, DirectoryService directory,
    AgentWatch watch, IServiceProvider services, TimeProvider clock, ILogger<MonitoringService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var tick = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                Sample();
                if (tick % 2 == 0) Evaluate();
                if (tick % 10 == 0) await RefreshAdAsync(stoppingToken);
                if (tick % 2 == 1) agents.FlushIfDirty();
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Monitoring tick failed"); }
            tick++;
            try { await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken); } catch (OperationCanceledException) { break; }
        }
        agents.FlushIfDirty();
    }

    private void Sample()
    {
        var (total, used) = MetricsCollector.Memory();
        metrics.Add(new MetricPoint(clock.GetUtcNow(), metrics.Collector.CpuPercent(), total > 0 ? Math.Round(100.0 * used / total, 1) : 0));
    }

    private void Evaluate()
    {
        var now = clock.GetUtcNow();
        var active = new HashSet<string>();

        void Disk(string host, IEnumerable<DiskMetric> disks)
        {
            foreach (var d in disks.Where(d => d.TotalBytes > 0))
            {
                var pct = 100.0 * (d.TotalBytes - d.FreeBytes) / d.TotalBytes;
                if (pct < 90) continue;
                var key = $"disk:{host}:{d.Name}";
                active.Add(key);
                alerts.Raise(key, pct >= 97 ? Severity.Critical : Severity.Warning, "devices",
                    $"{host}: disk {d.Name} is {pct:0}% full", $"{d.FreeBytes / 1073741824.0:0.0} GB free of {d.TotalBytes / 1073741824.0:0} GB", host);
            }
        }

        // ---- this server
        Disk(Environment.MachineName, MetricsCollector.Disks());
        var recent = metrics.Points().TakeLast(10).ToList();
        if (recent.Count == 10 && recent.Average(p => p.Cpu) > 90)
        {
            active.Add("cpu:server");
            alerts.Raise("cpu:server", Severity.Warning, "devices", $"{Environment.MachineName}: CPU above 90% for 5 minutes", null, Environment.MachineName);
        }

        // ---- agents
        // First the alerts a silent agent cannot hide: stopped while the device is on, protections turned off.
        var stopped = watch.Evaluate(active);
        foreach (var a in agents.List())
        {
            var rec = agents.Get(a.Id);
            if (rec?.Last is not { } r) continue;
            if (!a.Online && a.LastSeenUtc is { } seen && now - seen < TimeSpan.FromDays(7))
            {
                if (stopped.Contains(a.Id) || watch.Quiet(a.Id)) continue; // one alert per condition; paused for maintenance
                var key = $"offline:{a.Id}";
                active.Add(key);
                alerts.Raise(key, Severity.Warning, "devices", $"{a.MachineName} is offline", $"Last report {seen:u}", a.MachineName);
                continue; // stale data: skip the other checks
            }
            Disk(a.MachineName, r.Disks);
            if (r.Defender is { } d)
            {
                if (!d.RealTimeProtection && !watch.AntivirusOff(a.Id) && !watch.Quiet(a.Id))
                {
                    active.Add($"defender-rt:{a.Id}");
                    alerts.Raise($"defender-rt:{a.Id}", Severity.Critical, "security", $"{a.MachineName}: Defender real-time protection is OFF", null, a.MachineName);
                }
                if (d.SignatureAgeDays > 3)
                {
                    active.Add($"defender-sig:{a.Id}");
                    alerts.Raise($"defender-sig:{a.Id}", Severity.Warning, "security", $"{a.MachineName}: antivirus signatures are {d.SignatureAgeDays} days old", null, a.MachineName);
                }
                if (d.ActiveThreats > 0)
                {
                    active.Add($"defender-threat:{a.Id}");
                    alerts.Raise($"defender-threat:{a.Id}", Severity.Critical, "security", $"{a.MachineName}: {d.ActiveThreats} active threat(s) detected", d.DescribeThreats(), a.MachineName);
                    if (d.Threats?.Where(t => t.Category == "ransomware").ToList() is { Count: > 0 } ransom) RansomCase(a.Id, a.MachineName, r, ransom, now);
                }
            }
            if (a.Online) Performance(a.Id, a.MachineName, r, now, active);
        }

        // ---- backups
        var history = backups.History();
        foreach (var job in backups.Jobs().Where(j => j.Enabled))
        {
            var last = history.FirstOrDefault(r => r.JobId == job.Id && r.Status != RunStatus.Running);
            if (last is { Status: RunStatus.Failed })
            {
                active.Add($"backup-failed:{job.Id}");
                alerts.Raise($"backup-failed:{job.Id}", Severity.Critical, "backup", $"Backup '{job.Name}' failed", last.Error, "backup");
            }
            var lastOk = history.FirstOrDefault(r => r.JobId == job.Id && r.Status is RunStatus.Succeeded or RunStatus.Warning);
            var maxAge = job.Schedule.Kind switch
            {
                ScheduleKind.Hourly => TimeSpan.FromHours(job.Schedule.IntervalHours * 3),
                ScheduleKind.Daily => TimeSpan.FromDays(job.Schedule.Days.Count >= 5 ? 2 : 8),
                _ => (TimeSpan?)null,
            };
            if (maxAge is { } age && (lastOk is null ? now - (backups.LastScheduled(job.Id) ?? now) > age : now - lastOk.StartedUtc > age))
            {
                active.Add($"backup-stale:{job.Id}");
                alerts.Raise($"backup-stale:{job.Id}", Severity.Warning, "backup", $"Backup '{job.Name}' has not succeeded recently",
                    lastOk is null ? "No successful run yet" : $"Last success {lastOk.StartedUtc:u}", "backup");
            }
        }

        // ---- AD
        if (metrics.Ad is { Locked: > 0 } ad)
        {
            active.Add("ad:locked");
            alerts.Raise("ad:locked", Severity.Info, "directory", $"{ad.Locked} locked user account(s)", "Unlock them from Users & Groups.", "ad");
        }

        if (OperatingSystem.IsWindows()) services.GetService<ServerGuard.Infrastructure.Join.ResetJoinService>()?.Evaluate(active, alerts);
        if (OperatingSystem.IsWindows()) services.GetService<ServerGuard.Software.Distribution.DistributionPointService>()?.Evaluate(alerts);
        if (OperatingSystem.IsWindows()) services.GetService<ServerGuard.Software.BranchBackup.BranchBackupService>()?.Evaluate();
        if (OperatingSystem.IsWindows() && DateTimeOffset.UtcNow.Minute == 7) services.GetService<ServerGuard.Software.BranchBackup.BranchBackupHqStore>()?.Sweep();

        foreach (var prefix in new[] { "disk:", "cpu:", "offline:", "defender-", "perf-", "backup-", "ad:locked", ServerGuard.Infrastructure.Join.ResetJoinService.AlertPrefix }.Concat(AgentWatch.Prefixes))
            alerts.ResolveOthers(prefix, active);
    }

    private readonly Dictionary<Guid, DateTimeOffset> _ransomSignaled = [];

    /// <summary>Ransomware on a device: open (or add to) a recovery case, at most every 10 minutes per device.</summary>
    private void RansomCase(Guid id, string machine, AgentReport r, List<ActiveThreat> ransom, DateTimeOffset now)
    {
        if (_ransomSignaled.TryGetValue(id, out var last) && now - last < TimeSpan.FromMinutes(10)) return;
        _ransomSignaled[id] = now;
        if (services.GetService<RansomRecovery>() is not { } recovery) return;
        // An old detection that is still active must not make a week of normal work look like damage: at most a day back.
        var at = ransom.Select(t => t.Detected).OfType<DateTimeOffset>().DefaultIfEmpty(now).Min();
        if (at < now.AddDays(-1)) at = now.AddDays(-1);
        _ = Task.Run(async () =>
        {
            try { await recovery.SignalAsync(new RansomSignal(machine, id, r.IpAddresses, null, at, "defender", []), CancellationToken.None); }
            catch (Exception ex) { logger.LogWarning(ex, "Could not open a ransomware case for {Machine}", machine); }
        });
    }

    /// <summary>A program the agent found keeping the CPU busy, or memory that stays nearly full.</summary>
    private void Performance(Guid id, string machine, AgentReport r, DateTimeOffset now, HashSet<string> active)
    {
        var policy = agents.Performance();
        if (r.Heavy is { Count: > 0 } heavy)
        {
            var key = $"perf-cpu:{id}";
            active.Add(key);
            var top = heavy.MaxBy(h => h.CpuPercent)!;
            var detail = string.Join(", ", heavy.Select(h =>
                $"{h.Name} {h.CpuPercent:0}% for {(int)(now - h.Since).TotalMinutes} min{(h.Lowered ? " (priority lowered)" : "")}"));
            alerts.Raise(key, Severity.Warning, "devices", $"{machine}: {top.Name} keeps the CPU at {top.CpuPercent:0}%", detail, machine);
        }
        if (r.MemoryHighSince is { } since)
        {
            var key = $"perf-mem:{id}";
            active.Add(key);
            var used = r.MemoryTotalBytes > 0 ? $"{100.0 * r.MemoryUsedBytes / r.MemoryTotalBytes:0}% used" : "nearly full";
            var detail = string.Join(", ", r.TopProcesses.Take(3).Select(p => $"{p.Name} {p.MemoryBytes / (1024.0 * 1024 * 1024):0.0} GB"));
            alerts.Raise(key, Severity.Warning, "devices",
                $"{machine}: memory {used} for {(int)(now - since).TotalMinutes} min (limit {policy.MemoryPercent}%)", detail, machine);
        }
    }

    private async Task RefreshAdAsync(CancellationToken ct)
    {
        try
        {
            var users = await directory.GetUsersAsync(null, ct);
            var computers = await directory.GetComputersAsync(ct);
            metrics.Ad = new AdStats(users.Count, users.Count(u => u.Enabled), users.Count(u => !u.Enabled), users.Count(u => u.LockedOut),
                users.Count(u => u.PasswordExpired), users.Count(u => u.Enabled && u.LastLogon is null), computers.Count, clock.GetUtcNow());
        }
        catch (Exception ex) when (ex is Core.Execution.PowerShellExecutionException or DirectoryValidationException)
        {
            metrics.Ad = null; // no domain yet
        }
    }
}
