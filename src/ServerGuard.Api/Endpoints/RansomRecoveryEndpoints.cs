using System.Runtime.Versioning;
using Microsoft.AspNetCore.Authorization;
using ServerGuard.Api.Auth;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Backup;

namespace ServerGuard.Api.Endpoints;

public sealed record RansomRestoreRequest(string Folder, bool IncludeMissing = true);
public sealed record RansomFolderRequest(string Path);
public sealed record RansomStartRequest(DateTimeOffset StartedUtc);

/// <summary>Getting files back after ransomware: cases, scans against the last backup before the attack, restore in place.</summary>
[SupportedOSPlatform("windows")]
public static class RansomRecoveryEndpoints
{
    public static RouteGroupBuilder MapRansomRecoveryEndpoints(this RouteGroupBuilder api)
    {
        var g = api.MapGroup("/ransom-recovery");

        // Security and backup operators both see the cases; only backup operators change files.
        static async Task<bool> CanView(HttpContext ctx, IAuthorizationService authz) =>
            (await authz.AuthorizeAsync(ctx.User, Policies.ManageSecurity)).Succeeded || (await authz.AuthorizeAsync(ctx.User, Policies.ManageBackups)).Succeeded;

        g.MapGet("/cases", async (HttpContext ctx, IAuthorizationService authz, RansomCases cases, RansomRecovery r) =>
            await CanView(ctx, authz) ? Results.Ok(new { cases = cases.List(), job = r.Job }) : Results.Forbid()).RequireAuthorization();

        g.MapGet("/cases/{id:guid}", async (Guid id, HttpContext ctx, IAuthorizationService authz, RansomCases cases, RansomRecovery r) =>
            !await CanView(ctx, authz) ? Results.Forbid()
            : cases.Get(id) is { } c ? Results.Ok(new { @case = c, scans = r.Scans(id), job = r.Job?.CaseId == id ? r.Job : null }) : Results.NotFound())
            .RequireAuthorization();

        g.MapPost("/cases/{id:guid}/scan", async (Guid id, RansomRecovery r) =>
        {
            // Reads every manifest and walks the folders: off the request thread.
            try { return Results.Ok(await Task.Run(() => r.Scan(id))); }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        }).RequireAuthorization(Policies.ManageBackups);

        g.MapPost("/cases/{id:guid}/restore", async (Guid id, RansomRestoreRequest req, HttpContext ctx, RansomRecovery r, IAuditLog audit) =>
        {
            var user = ctx.User.UserName();
            var ip = AuthEndpoints.Ip(ctx);
            try
            {
                var job = r.StartRestore(id, req.Folder, req.IncludeMissing, user, report =>
                    _ = audit.AppendAsync(new AuditEvent(user, "backup.ransom-restore", report.Folder,
                        $"from {report.Archive}: {report.Restored} restored, {report.Quarantined} moved to {report.QuarantineFolder}, {report.Skipped.Count} skipped",
                        report.Skipped.Count == 0, ip)));
                await audit.AppendAsync(new AuditEvent(user, "backup.ransom-restore.start", job.Folder, req.IncludeMissing ? "with missing files" : "changed files only", true, ip));
                return Results.Ok(job);
            }
            catch (KeyNotFoundException) { return Results.NotFound(); }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        }).RequireAuthorization(Policies.ManageBackups);

        g.MapPost("/cases/{id:guid}/folders", async (Guid id, RansomFolderRequest req, HttpContext ctx, RansomCases cases, IAuditLog audit) =>
        {
            if (string.IsNullOrWhiteSpace(req.Path) || !Path.IsPathFullyQualified(req.Path.Trim()) || req.Path.StartsWith(@"\\", StringComparison.Ordinal))
                return Results.BadRequest(new { error = "Give the folder's full path on this server, e.g. D:\\Shares\\Finance." });
            if (cases.AddFolder(id, req.Path) is not { } c) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "backup.ransom-case.folder", RansomCases.Norm(req.Path), null, true, AuthEndpoints.Ip(ctx)));
            return Results.Ok(c);
        }).RequireAuthorization(Policies.ManageBackups);

        g.MapPost("/cases/{id:guid}/start", async (Guid id, RansomStartRequest req, HttpContext ctx, RansomCases cases, IAuditLog audit) =>
        {
            try
            {
                if (cases.SetStart(id, req.StartedUtc) is not { } c) return Results.NotFound();
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "backup.ransom-case.start", c.Device ?? c.Id.ToString(), $"{req.StartedUtc:u}", true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(c);
            }
            catch (ArgumentOutOfRangeException ex) { return Results.BadRequest(new { error = ex.Message.Split(" (")[0] }); }
        }).RequireAuthorization(Policies.ManageBackups);

        g.MapPost("/cases/{id:guid}/close", async (Guid id, HttpContext ctx, RansomCases cases, IAuditLog audit) =>
        {
            if (cases.Close(id, ctx.User.UserName()) is not { } c) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "backup.ransom-case.close", c.Device ?? c.Id.ToString(), null, true, AuthEndpoints.Ip(ctx)));
            return Results.Ok(c);
        }).RequireAuthorization(Policies.ManageBackups);

        g.MapPost("/cases/{id:guid}/disconnect", async (Guid id, HttpContext ctx, RansomRecovery r, RansomCases cases, IAuditLog audit, CancellationToken ct) =>
        {
            try
            {
                var n = await r.DisconnectAsync(id, ct);
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "security.ransom-disconnect", cases.Get(id)?.Device,
                    string.Join(", ", cases.Get(id)?.Ips ?? []), true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(new { addresses = n });
            }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        }).RequireAuthorization(Policies.ManageSecurity);

        return api;
    }
}
