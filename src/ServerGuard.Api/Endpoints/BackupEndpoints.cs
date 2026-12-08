using ServerGuard.Api.Auth;
using ServerGuard.Api.Backup;
using ServerGuard.Api.Operations;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Backup;

namespace ServerGuard.Api.Endpoints;

public static class BackupEndpoints
{
    public sealed record RecoveryCheck(string RecoveryKey);
    public sealed record ArchiveRequest(string Path, string? RecoveryKey);
    public sealed record RestoreRequest(string Path, string Destination, string? Prefix, string? RecoveryKey, bool StripPrefix = false);

    public static RouteGroupBuilder MapBackupEndpoints(this RouteGroupBuilder api)
    {
        var b = api.MapGroup("/backup").RequireAuthorization(Policies.ManageBackups);

        // ---- Encryption vault
        b.MapGet("/vault", (VaultStore v) => Results.Ok(v.Status()));
        b.MapPost("/vault/init", async (HttpContext ctx, VaultStore v, IAuditLog audit) =>
        {
            try
            {
                var key = v.Initialize();
                ctx.RequestServices.GetRequiredService<Infrastructure.Recovery.RecoveryService>().RecordRecoveryKeyCheck();
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "backup.vault.create", v.Status().Fingerprint, null, true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(new { recoveryKey = key, status = v.Status() });
            }
            catch (BackupConfigException ex) { return Results.Conflict(new { error = ex.Message }); }
        });
        b.MapPost("/vault/check", (RecoveryCheck req, VaultStore v, Infrastructure.Recovery.RecoveryService rec) => Wrap(() =>
        {
            var valid = v.CheckRecoveryKey(req.RecoveryKey);
            if (valid) rec.RecordRecoveryKeyCheck();
            return Results.Ok(new { valid });
        }));

        // ---- Capabilities of this server (which sources can work)
        b.MapGet("/capabilities", async (IPowerShellExecutor ps, CancellationToken ct) =>
        {
            var wsb = await ps.InvokeAsync(PsCommand.Of("Get-WindowsFeature").With("Name", "Windows-Server-Backup")
                .FromModule("ServerManager").InWindowsPowerShell(), ct);
            var gpo = await ps.InvokeAsync(PsCommand.Of("Get-Module").Switch("ListAvailable").With("Name", "GroupPolicy"), ct);
            var ad = await ps.InvokeAsync(PsCommand.Of("Get-Module").Switch("ListAvailable").With("Name", "ActiveDirectory"), ct);
            var systemDrive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").ToUpperInvariant();
            return Results.Ok(new
            {
                windowsServerBackup = wsb.Success && wsb.Objects.Count > 0 ? wsb.Objects[0].Bool("Installed") : (bool?)null,
                groupPolicyModule = gpo.Objects.Count > 0,
                activeDirectoryModule = ad.Objects.Count > 0,
                systemDrive,
                volumes = DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed)
                    .Select(d => new { name = d.Name.TrimEnd('\\'), label = d.VolumeLabel, freeBytes = d.AvailableFreeSpace, totalBytes = d.TotalSize }),
            });
        });
        b.MapPost("/install-wsb", (HttpContext ctx, IPowerShellExecutor ps, OperationTracker ops) =>
        {
            try
            {
                var op = ops.Start("backup.wsb.install", ctx.User.UserName(), AuthEndpoints.Ip(ctx), "Windows-Server-Backup", async (op, ct) =>
                {
                    op.Log("Installing Windows Server Backup...");
                    var r = await ps.InvokeAsync(PsCommand.Of("Install-WindowsFeature").With("Name", "Windows-Server-Backup")
                        .FromModule("ServerManager").InWindowsPowerShell().WithTimeout(TimeSpan.FromMinutes(30)), ct);
                    foreach (var e in r.Errors) op.Log("ERROR: " + e);
                    return r.Success;
                });
                return Results.Accepted($"/api/operations/{op.Id}", op.Snapshot());
            }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        });

        // ---- Jobs
        b.MapGet("/jobs", (BackupStore store, TimeProvider clock) =>
        {
            var now = clock.GetUtcNow();
            var history = store.History();
            return Results.Ok(store.Jobs().Select(j => new
            {
                job = j,
                nextRun = BackupScheduler.NextRun(j, store.LastScheduled(j.Id) ?? now, now),
                lastRun = history.FirstOrDefault(r => r.JobId == j.Id) is { } last ? last with { Log = [] } : null,
            }));
        });
        b.MapPost("/jobs", (BackupJob job, HttpContext ctx, BackupStore store, IAuditLog audit) =>
            SaveJob(job with { Id = Guid.NewGuid() }, ctx, store, audit, "backup.job.create"));
        b.MapPut("/jobs/{id:guid}", (Guid id, BackupJob job, HttpContext ctx, BackupStore store, IAuditLog audit) =>
            store.Job(id) is null ? Task.FromResult(Results.NotFound()) : SaveJob(job with { Id = id }, ctx, store, audit, "backup.job.update"));
        b.MapDelete("/jobs/{id:guid}", async (Guid id, HttpContext ctx, BackupStore store, IAuditLog audit) =>
        {
            var job = store.Job(id);
            if (job is null || !store.Delete(id)) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "backup.job.delete", job.Name, "archives were kept", true, AuthEndpoints.Ip(ctx)));
            return Results.Ok();
        });
        b.MapPost("/jobs/{id:guid}/run", async (Guid id, HttpContext ctx, BackupStore store, BackupEngine engine, IAuditLog audit) =>
        {
            var job = store.Job(id);
            if (job is null) return Results.NotFound();
            var user = ctx.User.UserName();
            var ip = AuthEndpoints.Ip(ctx);
            BackupRun? run;
            try
            {
                run = engine.TryStart(job, "manual", user, r =>
                    _ = audit.AppendAsync(new AuditEvent(user, "backup.run", r.JobName, r.Error ?? $"{r.ArchiveName} ({r.FileCount} files)",
                        r.Status is RunStatus.Succeeded or RunStatus.Warning, ip)));
            }
            catch (BackupConfigException ex) { return Results.BadRequest(new { error = ex.Message }); }
            if (run is null) return Results.Conflict(new { error = "Another backup is already running." });
            await audit.AppendAsync(new AuditEvent(user, "backup.run.start", job.Name, null, true, ip));
            return Results.Accepted(null, run);
        });

        // ---- Runs
        b.MapGet("/current", (BackupEngine engine) => Results.Ok(engine.Current));
        b.MapGet("/runs", (BackupStore store) => Results.Ok(store.History().Take(100).Select(r => r with { Log = [] })));
        b.MapGet("/runs/{id:guid}", (Guid id, BackupStore store, BackupEngine engine) =>
            engine.Current is { } c && c.Id == id ? Results.Ok(c)
            : store.History().FirstOrDefault(r => r.Id == id) is { } r ? Results.Ok(r) : Results.NotFound());

        // ---- Archives
        b.MapGet("/archives", (BackupEngine engine) => Results.Ok(engine.ListArchives()));
        b.MapPost("/archives/manifest", (ArchiveRequest req, BackupEngine engine) =>
            Wrap(() => Results.Ok(engine.ReadManifest(req.Path, req.RecoveryKey))));
        b.MapPost("/archives/verify", (ArchiveRequest req, HttpContext ctx, BackupEngine engine, OperationTracker ops) =>
            StartOp(ctx, ops, "backup.archive.verify", req.Path, async op =>
            {
                op.Log($"Verifying {Path.GetFileName(req.Path)} (decrypt + re-hash every file)...");
                var v = await engine.VerifyAsync(req.Path, req.RecoveryKey);
                op.Log(v.Valid ? $"Archive is intact: {v.FilesChecked} files, {v.BytesChecked / 1048576d:0.0} MB checked." : "ARCHIVE IS DAMAGED: " + v.Error);
                return v.Valid;
            }));
        b.MapPost("/archives/restore", (RestoreRequest req, HttpContext ctx, BackupEngine engine, OperationTracker ops) =>
            StartOp(ctx, ops, "backup.archive.restore", req.Path, async op =>
            {
                op.Log($"Restoring {Path.GetFileName(req.Path)} to {req.Destination}" + (string.IsNullOrWhiteSpace(req.Prefix) ? "" : $" (only {req.Prefix})"));
                var r = await engine.RestoreAsync(req.Path, req.Destination, req.Prefix, req.RecoveryKey, CancellationToken.None, req.StripPrefix);
                op.Log($"Restored {r.FilesRestored} files ({r.BytesRestored / 1048576d:0.0} MB). Every file matched its recorded hash.");
                return true;
            }));

        return api;
    }

    private static async Task<IResult> SaveJob(BackupJob job, HttpContext ctx, BackupStore store, IAuditLog audit, string action)
    {
        try
        {
            var saved = store.Upsert(BackupJobValidation.Normalize(job));
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), action, saved.Name, null, true, AuthEndpoints.Ip(ctx)));
            return Results.Ok(saved);
        }
        catch (BackupConfigException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static IResult Wrap(Func<IResult> f)
    {
        try { return f(); }
        catch (Exception ex) when (ex is BackupConfigException or ArchiveCorruptException) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static IResult StartOp(HttpContext ctx, OperationTracker ops, string kind, string target, Func<Operation, Task<bool>> work)
    {
        try
        {
            var op = ops.Start(kind, ctx.User.UserName(), AuthEndpoints.Ip(ctx), target, async (o, _) =>
            {
                try { return await work(o); }
                catch (Exception ex) when (ex is BackupConfigException or ArchiveCorruptException)
                {
                    o.Log("ERROR: " + ex.Message);
                    return false;
                }
            });
            return Results.Accepted($"/api/operations/{op.Id}", op.Snapshot());
        }
        catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
    }
}
