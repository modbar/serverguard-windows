using System.Runtime.Versioning;
using ServerGuard.Api.Auth;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Join;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using Microsoft.AspNetCore.Http.Features;

namespace ServerGuard.Api.Endpoints;

/// <summary>Reset and join: SuperAdmin resets Windows on a PC's OS drive; the agent fetches its kit and reports each step.</summary>
[SupportedOSPlatform("windows")]
public static class ResetJoinEndpoints
{
    public static RouteGroupBuilder MapResetJoinEndpoints(this RouteGroupBuilder api)
    {
        api.MapPost("/agents/{id:guid}/reset-and-join", async (Guid id, ResetStartRequest req, HttpContext ctx, ResetJoinService resets, AgentRegistry reg,
            IAuditLog audit, CancellationToken ct) =>
        {
            var user = ctx.User.UserName();
            var machine = reg.Get(id)?.MachineName;
            try
            {
                var job = await resets.StartAsync(id, req, user, ct);
                await audit.AppendAsync(new AuditEvent(user, "agent.reset-and-join", machine, $"→ {job.NewName} ({job.Branch})", true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(job);
            }
            catch (ResetInProgressException ex) { return Results.Conflict(new { error = ex.Message }); }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
            {
                await audit.AppendAsync(new AuditEvent(user, "agent.reset-and-join", machine, ex.Message, false, AuthEndpoints.Ip(ctx)), ct);
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        }).RequireAuthorization(Policies.ManageDomain);

        api.MapPost("/agents/{id:guid}/image-and-join", async (Guid id, ImageStartRequest req, HttpContext ctx, ResetJoinService resets, AgentRegistry reg,
            IAuditLog audit, CancellationToken ct) =>
        {
            var user = ctx.User.UserName();
            var machine = reg.Get(id)?.MachineName;
            try
            {
                var job = await resets.StartImageAsync(id, req, user, ct);
                var flags = string.Join(", ", new[] { req.NoDataDriveOk ? "no D: drive" : null, req.UnsupportedHardwareOk ? "unsupported hardware" : null,
                    req.FromHqNow ? "from HQ now" : null }.OfType<string>());
                await audit.AppendAsync(new AuditEvent(user, "device.image-and-join", machine, $"→ {job.NewName} ({job.Branch}){(flags.Length > 0 ? "; " + flags : "")}",
                    true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(job);
            }
            catch (ResetInProgressException ex) { return Results.Conflict(new { error = ex.Message }); }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
            {
                await audit.AppendAsync(new AuditEvent(user, "device.image-and-join", machine, ex.Message, false, AuthEndpoints.Ip(ctx)), ct);
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        }).RequireAuthorization(Policies.ManageDomain);

        api.MapPost("/agents/{id:guid}/retry-join", async (Guid id, HttpContext ctx, ResetJoinService resets, AgentRegistry reg, IAuditLog audit) =>
        {
            var user = ctx.User.UserName();
            try
            {
                var job = resets.RetryJoin(id, user);
                await audit.AppendAsync(new AuditEvent(user, "agent.retry-join", reg.Get(id)?.MachineName, job.NewName, true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(job);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        }).RequireAuthorization(Policies.ManageDomain);

        api.MapGet("/reset-jobs", (ResetJoinService resets, Guid? agentId) => Results.Ok(resets.Jobs(agentId).Take(100)))
            .RequireAuthorization(Policies.ViewDashboard);

        api.MapPost("/reset-jobs/{jobId:guid}/cancel", async (Guid jobId, HttpContext ctx, ResetJoinService resets, IAuditLog audit) =>
        {
            var user = ctx.User.UserName();
            if (!resets.Cancel(jobId, user)) return Results.BadRequest(new { error = "This reset can no longer be cancelled." });
            await audit.AppendAsync(new AuditEvent(user, "agent.reset-and-join.cancel", jobId.ToString(), null, true, AuthEndpoints.Ip(ctx)));
            return Results.Ok();
        }).RequireAuthorization(Policies.ManageDomain);

        api.MapGet("/join/reset-kit", (ResetJoinService resets) => Results.Ok(resets.Settings())).RequireAuthorization(Policies.ManageDomain);
        api.MapPut("/join/reset-kit", async (ResetKitSettings s, HttpContext ctx, ResetJoinService resets, IAuditLog audit) =>
        {
            try
            {
                var saved = resets.SaveSettings(s);
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "join.reset-kit", null, $"AnyDesk {s.AnyDeskPackageId}, ZeroTier {s.ZeroTierPackageId}", true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(saved);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        }).RequireAuthorization(Policies.ManageDomain);

        // ---- the Windows image (one for every PC) ----
        api.MapGet("/join/reset-kit/image", (WindowsImageService images) => Results.Ok(images.View())).RequireAuthorization(Policies.ManageDomain);
        // Raw body upload (no multipart limits): a Windows ISO is 5-7 GB.
        api.MapPut("/join/reset-kit/image", async (string fileName, HttpContext ctx, WindowsImageService images, IAuditLog audit, CancellationToken ct) =>
        {
            if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit) limit.MaxRequestBodySize = null;
            var user = ctx.User.UserName();
            try
            {
                var view = await images.StoreIsoAsync(fileName, ctx.Request.Body, user, ct);
                await audit.AppendAsync(new AuditEvent(user, "windows.image.upload", view.IsoName, $"{view.Editions.Count} editions", true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(view);
            }
            catch (ArgumentException ex)
            {
                await audit.AppendAsync(new AuditEvent(user, "windows.image.upload", fileName, ex.Message, false, AuthEndpoints.Ip(ctx)), ct);
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        }).RequireAuthorization(Policies.ManageDomain);
        api.MapPost("/join/reset-kit/image/edition", async (ImageEditionRequest req, HttpContext ctx, WindowsImageService images, IAuditLog audit, CancellationToken ct) =>
        {
            var user = ctx.User.UserName();
            try
            {
                var view = await images.ChooseEditionAsync(req.Index, user, ct);
                var name = view.Editions.FirstOrDefault(e => e.Index == req.Index)?.Name ?? $"index {req.Index}";
                await audit.AppendAsync(new AuditEvent(user, "windows.image.edition", name, "extracting", true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(view);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        }).RequireAuthorization(Policies.ManageDomain);
        api.MapPut("/join/reset-kit/image/key", async (ImageKeyRequest req, HttpContext ctx, WindowsImageService images, IAuditLog audit) =>
        {
            try
            {
                images.SetKey(req.Key, ctx.User.UserName());
                // Never the key itself in the audit log.
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "windows.image.key", null, string.IsNullOrWhiteSpace(req.Key) ? "cleared" : "set", true,
                    AuthEndpoints.Ip(ctx)));
                return Results.Ok(images.View());
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        }).RequireAuthorization(Policies.ManageDomain);
        api.MapDelete("/join/reset-kit/image", async (HttpContext ctx, WindowsImageService images, IAuditLog audit) =>
        {
            try
            {
                var name = images.View().Edition;
                images.Delete(ctx.User.UserName());
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "windows.image.delete", name, null, true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(images.View());
            }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        }).RequireAuthorization(Policies.ManageDomain);
        return api;
    }

    public sealed record ImageEditionRequest(int Index);
    public sealed record ImageKeyRequest(string? Key);

    public static WebApplication MapResetJoinAgentEndpoints(this WebApplication app)
    {
        var agent = app.MapGroup("/api/agent").AllowAnonymous();
        agent.MapGet("/reset-kit/{jobId:guid}", async (Guid jobId, HttpContext ctx, AgentRegistry reg, ResetJoinService resets, IConfiguration config,
            ServerGuard.Software.Distribution.DistributionPointService dp, CancellationToken ct) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            try
            {
                var kit = resets.Kit(a.Id, jobId, $"https://{ctx.Request.Host}", config["ServerGuard:Https:Thumbprint"]);
                kit = kit with { Installers = dp.ApplySources(a.Id, kit.Installers) }; // the branch DP first when it has them
                if (kit.Image is { } image)
                {
                    var hqNow = resets.Jobs(a.Id).FirstOrDefault(j => j.Id == jobId)?.FromHqNow ?? false;
                    var (files, waiting) = await dp.ImageSourcesAsync(a.Id, image.Files, hqNow, jobId, ct);
                    kit = kit with { Image = image with { Files = files, Waiting = waiting } };
                }
                return Results.Ok(kit);
            }
            catch (KeyNotFoundException) { return Results.NotFound(); }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        });
        // An image file from HQ, only for the agent of an open image job (Range: the agent resumes a 5 GB download).
        agent.MapGet("/reset-kit/{jobId:guid}/image/{sha256}", (Guid jobId, string sha256, HttpContext ctx, AgentRegistry reg, ResetJoinService resets) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            return resets.ImageFileFor(a.Id, jobId, sha256) is { } file
                ? Results.File(file, "application/octet-stream", enableRangeProcessing: true)
                : Results.NotFound();
        });
        agent.MapPost("/reset-step", (ResetStepReport r, HttpContext ctx, AgentRegistry reg, ResetJoinService resets) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            return resets.Report(a.Id, r) ? Results.Ok() : Results.Conflict(new { error = "No open reset job for this device: do not reset." });
        });
        return app;
    }

    private static AgentRecord? AgentOf(HttpContext ctx, AgentRegistry reg)
    {
        var id = Guid.TryParse(ctx.Request.Headers["X-Agent-Id"], out var g) ? g : Guid.Empty;
        var auth = ctx.Request.Headers.Authorization.ToString();
        return reg.Authenticate(id, auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : null);
    }
}
