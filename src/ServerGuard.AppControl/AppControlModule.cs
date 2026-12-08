using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.AppControl;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;

namespace ServerGuard.AppControl;

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class AppControlModule
{
    public static IServiceCollection AddServerGuardAppControl(this IServiceCollection services)
    {
        services.AddSingleton<AppControlService>();
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";

    private static AgentRecord? AgentOf(HttpContext ctx, AgentRegistry reg)
    {
        var id = Guid.TryParse(ctx.Request.Headers["X-Agent-Id"], out var g) ? g : Guid.Empty;
        var auth = ctx.Request.Headers.Authorization.ToString();
        return reg.Authenticate(id, auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : null);
    }

    private static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (Exception ex) when (ex is InvalidOperationException or PowerShellExecutionException or IOException or UnauthorizedAccessException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static Task Audit(IAuditLog audit, HttpContext ctx, string action, string target, string? detail = null, bool ok = true) =>
        audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, detail, ok, Ip(ctx)));

    public static IEndpointRouteBuilder MapServerGuardAppControl(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/appcontrol").RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/", (AppControlService s) => Results.Ok(s.Overview()));
        g.MapGet("/events", (string? q, bool? blocked, int? max, AppControlService s) => Results.Ok(s.Events(q, blocked == true, max ?? 500)));
        g.MapPut("/settings", (AppControlSettings req, HttpContext ctx, AppControlService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.SaveSettingsAsync(req, Actor(ctx), ct);
            await Audit(audit, ctx, "appcontrol.settings", r.Mode,
                $"pilot={r.Pilot.Count}; excluded={r.Skip.Count}; servers={r.IncludeServers}; programFiles={r.AllowProgramFiles}; isg={r.UseIsg}");
            return Results.Ok(r);
        }));
        g.MapPost("/rules", (AppControlRuleRequest req, HttpContext ctx, AppControlService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.AddRuleAsync(req, Actor(ctx), ct);
            await Audit(audit, ctx, "appcontrol.rule.add", r.Name, $"{r.Kind}: {r.Publisher ?? r.Sha256 ?? r.Path}");
            return Results.Ok(r);
        }));
        g.MapPost("/rules/from-event", (AppControlFromEvent req, HttpContext ctx, AppControlService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.AddRuleAsync(s.SuggestFromEvent(req), Actor(ctx), ct);
            await Audit(audit, ctx, "appcontrol.rule.add", r.Name, $"{r.Kind} from event: {r.Publisher ?? r.Sha256}");
            return Results.Ok(r);
        }));
        g.MapDelete("/rules/{id:guid}", (Guid id, HttpContext ctx, AppControlService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            if (!await s.DeleteRuleAsync(id, Actor(ctx), ct)) return Results.NotFound();
            await Audit(audit, ctx, "appcontrol.rule.delete", id.ToString());
            return Results.NoContent();
        }));
        g.MapPost("/build", (HttpContext ctx, AppControlService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var p = await s.BuildAsync(Actor(ctx), ct);
            await Audit(audit, ctx, "appcontrol.build", $"v{p.Version}", $"{p.Rules} rule(s)");
            return Results.Ok(p);
        }));
        g.MapDelete("/events", (HttpContext ctx, AppControlService s, IAuditLog audit) => Guarded(async () =>
        {
            s.ClearEvents();
            await Audit(audit, ctx, "appcontrol.events.clear", "events");
            return Results.NoContent();
        }));

        var agent = app.MapGroup("/api/agent/appcontrol").AllowAnonymous();
        agent.MapGet("/", (HttpContext ctx, AgentRegistry reg, AppControlService s) =>
            AgentOf(ctx, reg) is { } a ? Results.Ok(s.Orders(a.MachineName, a.Last?.Os)) : Results.Unauthorized());
        agent.MapPost("/", (AgentAppControlReport report, HttpContext ctx, AgentRegistry reg, AppControlService s) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            s.Accept(a.MachineName, report);
            return Results.Ok();
        });
        return app;
    }
}
