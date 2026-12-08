using ServerGuard.Core.Auditing;
using ServerGuard.Core.Backup;
using ServerGuard.Infrastructure.Backup;

namespace ServerGuard.Api.Backup;

/// <summary>
/// Starts scheduled jobs. A run missed while the server was off starts once when the service comes back.
/// A newly created job first runs at its next scheduled time, not immediately.
/// </summary>
public sealed class BackupScheduler(BackupStore store, BackupEngine engine, IAuditLog audit, TimeProvider clock, ILogger<BackupScheduler> logger)
    : BackgroundService
{
    private static readonly TimeSpan Tick = TimeSpan.FromSeconds(30);

    public static DateTimeOffset? NextRun(BackupJob job, DateTimeOffset? lastScheduled, DateTimeOffset now) =>
        job.Enabled ? job.Schedule.NextAfter(lastScheduled ?? now, TimeZoneInfo.Local) : null;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(20), stoppingToken); // let the service finish starting
        while (!stoppingToken.IsCancellationRequested)
        {
            try { RunDueJobs(); }
            catch (Exception ex) { logger.LogError(ex, "Backup scheduler tick failed"); }
            await Task.Delay(Tick, stoppingToken);
        }
    }

    private void RunDueJobs()
    {
        var now = clock.GetUtcNow();
        foreach (var job in store.Jobs().Where(j => j.Enabled && j.Schedule.Kind != ScheduleKind.Manual))
        {
            var last = store.LastScheduled(job.Id);
            if (last is null)
            {
                store.SetLastScheduled(job.Id, now);
                continue;
            }
            var due = NextRun(job, last, now);
            if (due is null || due > now) continue;
            if (engine.Current is { Status: RunStatus.Running }) return; // one at a time; retry next tick

            var started = engine.TryStart(job, "schedule", "scheduler", r =>
                _ = audit.AppendAsync(new AuditEvent("scheduler", "backup.run", r.JobName,
                    r.Error ?? $"{r.ArchiveName} ({r.FileCount} files)", r.Status is RunStatus.Succeeded or RunStatus.Warning)));
            if (started is null) return;
            store.SetLastScheduled(job.Id, now);
            logger.LogInformation("Scheduled backup {Job} started (was due {Due})", job.Name, due);
            return;
        }
    }
}
