using System.Runtime.Versioning;
using ServerGuard.Api.Auth;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Join;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;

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
            catch (ArgumentException ex)
            {
                await audit.AppendAsync(new AuditEvent(user, "agent.reset-and-join", machine, ex.Message, false, AuthEndpoints.Ip(ctx)), ct);
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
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
        return api;
    }

    public static WebApplication MapResetJoinAgentEndpoints(this WebApplication app)
    {
        var agent = app.MapGroup("/api/agent").AllowAnonymous();
        agent.MapGet("/reset-kit/{jobId:guid}", (Guid jobId, HttpContext ctx, AgentRegistry reg, ResetJoinService resets, IConfiguration config,
            ServerGuard.Software.Distribution.DistributionPointService dp) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            try
            {
                var kit = resets.Kit(a.Id, jobId, $"https://{ctx.Request.Host}", config["ServerGuard:Https:Thumbprint"]);
                return Results.Ok(kit with { Installers = dp.ApplySources(a.Id, kit.Installers) }); // the branch DP first when it has them
            }
            catch (KeyNotFoundException) { return Results.NotFound(); }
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
