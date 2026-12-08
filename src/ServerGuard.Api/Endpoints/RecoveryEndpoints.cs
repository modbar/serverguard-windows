using ServerGuard.Api.Auth;
using ServerGuard.Api.Operations;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Recovery;

namespace ServerGuard.Api.Endpoints;

public static class RecoveryEndpoints
{
    public sealed record RebindRequest(string Folder, string RecoveryKey, bool Force);

    public static RouteGroupBuilder MapRecoveryEndpoints(this RouteGroupBuilder api)
    {
        var r = api.MapGroup("/recovery").RequireAuthorization(Policies.ManageBackups);

        r.MapGet("/readiness", async (RecoveryService rec, DomainService domain, CancellationToken ct) =>
        {
            int? dcs = null;
            try { dcs = (await domain.GetDomainInfoAsync(ct)).DomainControllers.Count; }
            catch (Exception ex) when (ex is Core.Execution.PowerShellExecutionException or DirectoryValidationException) { }
            return Results.Ok(new { readiness = rec.Evaluate(dcs), tests = rec.Tests().Take(20) });
        });

        r.MapPost("/restore-test", (HttpContext ctx, RecoveryService rec, AlertService alerts, OperationTracker ops) =>
        {
            try
            {
                var op = ops.Start("recovery.restore-test", ctx.User.UserName(), AuthEndpoints.Ip(ctx), null, async (o, ct) =>
                {
                    o.Log("Testing the newest archive of every job (full decrypt, hash check, real extraction)...");
                    var results = await rec.RunRestoreTestsAsync(ct);
                    foreach (var t in results) o.Log($"{(t.Passed ? "PASS" : "FAIL")}  {t.JobName}  {t.Archive}  {t.Files} files  {t.Error}");
                    if (results.Count == 0) o.Log("No archives found yet.");
                    RestoreTestScheduler.Report(results, alerts);
                    return results.All(t => t.Passed);
                });
                return Results.Accepted($"/api/operations/{op.Id}", op.Snapshot());
            }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        });

        r.MapPost("/rebind", async (RebindRequest req, HttpContext ctx, RecoveryService rec, IAuditLog audit) =>
        {
            try
            {
                var id = rec.Rebind(req.Folder, req.RecoveryKey, req.Force);
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "recovery.vault.rebind", id.ToString(), req.Folder, true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(new { vaultId = id });
            }
            catch (BackupConfigException ex)
            {
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "recovery.vault.rebind", null, ex.Message, false, AuthEndpoints.Ip(ctx)));
                return Results.BadRequest(new { error = ex.Message });
            }
        });
        return api;
    }
}

/// <summary>Weekly automatic restore test of the newest archive of every job; failures raise a critical alert.</summary>
public sealed class RestoreTestScheduler(RecoveryService recovery, BackupEngine engine, AlertService alerts, TimeProvider clock, ILogger<RestoreTestScheduler> logger)
    : BackgroundService
{
    public static void Report(IReadOnlyList<RestoreTest> results, AlertService alerts)
    {
        foreach (var t in results)
            if (t.Passed) alerts.Resolve($"restore-test:{t.JobId}");
            else alerts.Raise($"restore-test:{t.JobId}", Severity.Critical, "backup", $"Restore test failed for '{t.JobName}'", $"{t.Archive}: {t.Error}", "recovery");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromMinutes(10), stoppingToken); } catch (OperationCanceledException) { return; }
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var last = recovery.Tests().Select(t => t.TestedUtc).DefaultIfEmpty().Max();
                if (clock.GetUtcNow() - last > TimeSpan.FromDays(7) && engine.Current is not { Status: RunStatus.Running })
                {
                    var results = await recovery.RunRestoreTestsAsync(stoppingToken);
                    Report(results, alerts);
                    logger.LogInformation("Automatic restore test: {Passed}/{Total} passed", results.Count(r => r.Passed), results.Count);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Restore test failed to run"); }
            try { await Task.Delay(TimeSpan.FromHours(6), stoppingToken); } catch (OperationCanceledException) { break; }
        }
    }
}
