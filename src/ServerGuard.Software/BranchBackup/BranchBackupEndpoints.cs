using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;

namespace ServerGuard.Software.BranchBackup;

public sealed record BackupRestoreRequest(Guid SetId, Guid SnapshotId, string? User);

[SupportedOSPlatform("windows")]
public static class BranchBackupEndpoints
{
    public static IEndpointRouteBuilder MapBranchBackup(this IEndpointRouteBuilder app)
    {
        // ---- admin
        var g = app.MapGroup("/api/branch-backup").RequireAuthorization(Policies.ManageDomain);
        g.MapGet("/settings", (BranchBackupService b) => Results.Ok(b.Settings()));
        g.MapPut("/settings", (BranchBackupSettings req, HttpContext ctx, BranchBackupService b, IAuditLog audit, CancellationToken ct) =>
            SoftwareModule.Guarded(async () =>
            {
                b.Save(req, SoftwareModule.Actor(ctx));
                var s = b.Settings();
                await audit.AppendAsync(new AuditEvent(SoftwareModule.Actor(ctx), "backup.branch.settings", "branch backup",
                    $"{(s.Enabled ? "on" : "off")}, keep {s.RetentionDays} days, {s.WindowStart}-{s.WindowEnd}, HQ {s.HqQuotaGb} GB", true, SoftwareModule.Ip(ctx)), ct);
                return Results.Ok(s);
            }));
        g.MapGet("/sets", (BranchBackupService b) => Results.Ok(b.Sets()));
        g.MapDelete("/sets/{id:guid}", (Guid id, HttpContext ctx, BranchBackupService b, IAuditLog audit, CancellationToken ct) =>
            SoftwareModule.Guarded(async () =>
            {
                var machine = b.Sets().FirstOrDefault(s => s.Id == id)?.Machine;
                b.Delete(id, SoftwareModule.Actor(ctx));
                await audit.AppendAsync(new AuditEvent(SoftwareModule.Actor(ctx), "backup.set.delete", machine ?? id.ToString(), id.ToString("N"), true,
                    SoftwareModule.Ip(ctx)), ct);
                return Results.Ok();
            }));

        var device = app.MapGroup("/api/agents").RequireAuthorization(Policies.ManageDomain);
        device.MapGet("/{id:guid}/backup", (Guid id, BranchBackupService b) => Results.Ok(b.SetsFor(id)));
        device.MapPost("/{id:guid}/backup-restore", (Guid id, BackupRestoreRequest req, HttpContext ctx, BranchBackupService b, AgentRegistry agents,
            IAuditLog audit, CancellationToken ct) => SoftwareModule.Guarded(async () =>
            {
                var cmd = b.OrderRestore(id, req.SetId, req.SnapshotId, req.User, SoftwareModule.Actor(ctx));
                var from = b.Sets().FirstOrDefault(s => s.Id == req.SetId)?.Machine;
                await audit.AppendAsync(new AuditEvent(SoftwareModule.Actor(ctx), "device.backup-restore", agents.Get(id)?.MachineName ?? id.ToString(),
                    $"from {from} snapshot {req.SnapshotId:N}{(req.User is { Length: > 0 } u ? " user " + u : "")}", true, SoftwareModule.Ip(ctx)), ct);
                return Results.Ok(new { commandId = cmd.Id });
            }));

        // ---- agents (1.27+)
        var agent = app.MapGroup("/api/agent/backup").AllowAnonymous();
        agent.MapGet("/plan", (HttpContext ctx, AgentRegistry reg, BranchBackupService b) =>
            SoftwareModule.AgentOf(ctx, reg) is not { } a ? Results.Unauthorized() : b.PlanFor(a.Id) is { } p ? Results.Ok(p) : Results.NoContent());
        agent.MapPost("/done", (BackupDoneReport r, HttpContext ctx, AgentRegistry reg, BranchBackupService b) =>
            SoftwareModule.AgentOf(ctx, reg) is not { } a ? Results.Unauthorized()
            : b.Done(a.Id, r) ? Results.Ok() : Results.StatusCode(StatusCodes.Status403Forbidden));
        agent.MapGet("/restore/{setId:guid}", (Guid setId, HttpContext ctx, AgentRegistry reg, BranchBackupService b) =>
            SoftwareModule.AgentOf(ctx, reg) is not { } a ? Results.Unauthorized()
            : b.RestoreAccessFor(a.Id, setId) is { } access ? Results.Ok(access) : Results.StatusCode(StatusCodes.Status403Forbidden));

        // The HQ store (branches without a distribution point).
        agent.MapMethods("/{setId:guid}/blobs/{id}", ["HEAD"], (Guid setId, string id, HttpContext ctx, AgentRegistry reg, BranchBackupHqStore hq) =>
            SoftwareModule.AgentOf(ctx, reg) is not { } a ? Results.Unauthorized() : Status(hq.Has(a.Id, setId, id)));
        agent.MapGet("/{setId:guid}/blobs/{id}", (Guid setId, string id, HttpContext ctx, AgentRegistry reg, BranchBackupHqStore hq) =>
        {
            if (SoftwareModule.AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            var s = hq.OpenBlob(a.Id, setId, id, out var r);
            return s is null ? Status(r) : Results.Stream(s, "application/octet-stream");
        });
        agent.MapPut("/{setId:guid}/blobs/{id}", async (Guid setId, string id, HttpContext ctx, AgentRegistry reg, BranchBackupHqStore hq, CancellationToken ct) =>
        {
            if (SoftwareModule.AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            if (ctx.Request.ContentLength is not { } length) return Results.StatusCode(StatusCodes.Status411LengthRequired);
            if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit) limit.MaxRequestBodySize = length;
            return Status(await hq.PutBlobAsync(a.Id, setId, id, ctx.Request.Body, length, ct));
        });
        agent.MapGet("/{setId:guid}/snapshots", (Guid setId, HttpContext ctx, AgentRegistry reg, BranchBackupHqStore hq) =>
        {
            if (SoftwareModule.AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            var list = hq.Snapshots(a.Id, setId, out var r);
            return list is null ? Status(r) : Results.Ok(list.Select(s => new { s.Id, s.Received, s.Bytes }));
        });
        agent.MapGet("/{setId:guid}/snapshots/{id:guid}", (Guid setId, Guid id, HttpContext ctx, AgentRegistry reg, BranchBackupHqStore hq) =>
        {
            if (SoftwareModule.AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            var s = hq.OpenSnapshot(a.Id, setId, id, out var r);
            return s is null ? Status(r) : Results.Stream(s, "application/json");
        });
        agent.MapPut("/{setId:guid}/snapshots/{id:guid}", async (Guid setId, Guid id, HttpContext ctx, AgentRegistry reg, BranchBackupHqStore hq, CancellationToken ct) =>
        {
            if (SoftwareModule.AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            // Kestrel's 30 MB default sits under the store's own cap, which then answers 413 itself.
            if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit) limit.MaxRequestBodySize = BranchBackupRules.MaxSnapshotBytes + 1L;
            return Status(await hq.PutSnapshotAsync(a.Id, setId, id, ctx.Request.Body, ct));
        });
        return app;
    }

    private static IResult Status(BackupStoreResult r) => Results.StatusCode((int)r);
}
