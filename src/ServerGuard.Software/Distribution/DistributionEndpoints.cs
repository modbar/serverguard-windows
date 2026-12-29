using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Distribution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;

namespace ServerGuard.Software.Distribution;

[SupportedOSPlatform("windows")]
public static class DistributionEndpoints
{
    public static IEndpointRouteBuilder MapDistributionPoints(this IEndpointRouteBuilder app)
    {
        // ---- admin: one distribution point per branch
        var g = app.MapGroup("/api/distribution-points").RequireAuthorization(Policies.ManageDomain);
        g.MapGet("/", (DistributionPointService dp) => Results.Ok(dp.Status()));
        g.MapGet("/{branchId:guid}/candidates", (Guid branchId, DistributionPointService dp) => Results.Ok(dp.Candidates(branchId)));
        g.MapPut("/{branchId:guid}", (Guid branchId, DpRequest req, HttpContext ctx, DistributionPointService dp, AgentRegistry agents, IAuditLog audit, CancellationToken ct) =>
            SoftwareModule.Guarded(async () =>
            {
                var d = await dp.SetAsync(branchId, req, SoftwareModule.Actor(ctx), ct);
                await audit.AppendAsync(new AuditEvent(SoftwareModule.Actor(ctx), "branch.dp.set", dp.Branch(branchId)?.Name ?? branchId.ToString(),
                    $"{agents.Get(d.AgentId)?.MachineName} {d.Drive} {d.QuotaGb} GB {d.WindowStart:HH\\:mm}-{d.WindowEnd:HH\\:mm} {d.SpeedMbit} Mbit/s port {d.Port}",
                    true, SoftwareModule.Ip(ctx)), ct);
                return Results.Ok(dp.Status().FirstOrDefault(s => s.BranchId == branchId));
            }));
        g.MapDelete("/{branchId:guid}", (Guid branchId, HttpContext ctx, DistributionPointService dp, AgentRegistry agents, IAuditLog audit, CancellationToken ct) =>
            SoftwareModule.Guarded(async () =>
            {
                var device = dp.Get(branchId) is { } d ? agents.Get(d.AgentId)?.MachineName : null;
                await dp.RemoveAsync(branchId, SoftwareModule.Actor(ctx));
                await audit.AppendAsync(new AuditEvent(SoftwareModule.Actor(ctx), "branch.dp.remove", dp.Branch(branchId)?.Name ?? branchId.ToString(), device,
                    true, SoftwareModule.Ip(ctx)), ct);
                return Results.Ok();
            }));

        // ---- agents (1.26+): the distribution point PC, and branch PCs reporting a fallback
        var agent = app.MapGroup("/api/agent/dp").AllowAnonymous();
        agent.MapGet("/", (HttpContext ctx, AgentRegistry reg, DistributionPointService dp) =>
        {
            if (SoftwareModule.AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            var (s, error) = Settings(dp, a.Id);
            return error is not null ? Unavailable(error) : s is not null ? Results.Ok(s) : Results.NoContent();
        });
        agent.MapGet("/contents", async (HttpContext ctx, AgentRegistry reg, DistributionPointService dp, CancellationToken ct) =>
        {
            if (SoftwareModule.AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            var (s, error) = Settings(dp, a.Id);
            if (error is not null) return Unavailable(error);
            if (s is null) return Results.StatusCode(StatusCodes.Status403Forbidden);
            return Results.Ok(await dp.WantedAsync(s.BranchId, ct));
        });
        agent.MapGet("/content/{sha256}", async (string sha256, HttpContext ctx, AgentRegistry reg, DistributionPointService dp, CancellationToken ct) =>
        {
            if (SoftwareModule.AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            var (s, error) = Settings(dp, a.Id);
            if (error is not null) return Unavailable(error);
            if (s is null) return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (!await dp.MayFetchAsync(a.Id, sha256, ct) || dp.FileOf(sha256) is not { } file) return Results.NotFound();
            return Results.File(file, "application/octet-stream", enableRangeProcessing: true);
        });
        agent.MapPost("/state", (DpStateReport r, HttpContext ctx, AgentRegistry reg, DistributionPointService dp) =>
        {
            if (SoftwareModule.AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            dp.ReportState(a.Id, r);
            return Results.Ok();
        });
        agent.MapPost("/fallback", (DpFallbackReport r, HttpContext ctx, AgentRegistry reg, DistributionPointService dp) =>
        {
            if (SoftwareModule.AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            dp.RecordFallback(a.Id, r);
            return Results.Ok();
        });
        return app;
    }

    private static IResult Unavailable(string error) => Results.Problem(error, statusCode: StatusCodes.Status503ServiceUnavailable);

    /// <summary>The settings, or the reason they cannot be given now (then the PC keeps its role and asks again).</summary>
    private static (DpAgentSettings? Settings, string? Error) Settings(DistributionPointService dp, Guid agentId)
    {
        try { return (dp.SettingsFor(agentId), null); }
        catch (InvalidOperationException ex) { return (null, ex.Message); }
    }
}
