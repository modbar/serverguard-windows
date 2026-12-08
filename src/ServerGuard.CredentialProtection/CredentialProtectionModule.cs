using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.CredentialProtection;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;

namespace ServerGuard.CredentialProtection;

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class CredentialProtectionModule
{
    public static IServiceCollection AddServerGuardCredentialProtection(this IServiceCollection services)
    {
        services.AddSingleton<CredentialProtectionService>();
        services.AddSingleton<AuthSiloService>();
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
        catch (DirectoryValidationException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (Exception ex) when (ex is InvalidOperationException or PowerShellExecutionException or IOException or UnauthorizedAccessException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static Task Audit(IAuditLog audit, HttpContext ctx, string action, string target, string? detail = null, bool ok = true) =>
        audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, detail, ok, Ip(ctx)));

    public static IEndpointRouteBuilder MapServerGuardCredentialProtection(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/credprotect").RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/", (CredentialProtectionService s) => Results.Ok(s.Overview()));
        g.MapPut("/settings", (CredentialSettings req, HttpContext ctx, CredentialProtectionService s, IAuditLog audit) => Guarded(async () =>
        {
            var r = s.SaveSettings(req);
            await Audit(audit, ctx, "credprotect.settings", r.LsaMode,
                $"lsaPilot={r.LsaPilot.Count}; credentialGuard={r.CredentialGuard} (pilot={r.CgPilot.Count}); wdigestOff={r.DisableWDigest}; excluded={r.Skip.Count}; servers={r.IncludeServers}");
            return Results.Ok(r);
        }));
        g.MapDelete("/events", (HttpContext ctx, CredentialProtectionService s, IAuditLog audit) => Guarded(async () =>
        {
            s.ClearEvents();
            await Audit(audit, ctx, "credprotect.events.clear", "lsa");
            return Results.NoContent();
        }));

        g.MapGet("/silo", async (AuthSiloService s, CancellationToken ct) => Results.Ok(await s.StatusAsync(ct)));
        g.MapPost("/silo/prepare", (HttpContext ctx, AuthSiloService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.PrepareAsync(ct);
            await Audit(audit, ctx, "credprotect.silo.prepare", AuthSiloService.ArmoringGpo);
            return Results.Ok(await s.StatusAsync(ct));
        }));
        g.MapPut("/silo", (SiloRequest req, HttpContext ctx, AuthSiloService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.SaveAsync(req, ct);
            await Audit(audit, ctx, "credprotect.silo.save", AuthSiloService.SiloName,
                $"{(req.Enforce ? "enforce" : "audit")}; members={r.Members.Count}; tgt={req.TgtMinutes}m");
            return Results.Ok(r);
        }));
        g.MapDelete("/silo", (HttpContext ctx, AuthSiloService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.DeleteAsync(ct);
            await Audit(audit, ctx, "credprotect.silo.delete", AuthSiloService.SiloName);
            return Results.NoContent();
        }));

        var agent = app.MapGroup("/api/agent/credprotect").AllowAnonymous();
        agent.MapGet("/", (HttpContext ctx, AgentRegistry reg, CredentialProtectionService s) =>
            AgentOf(ctx, reg) is { } a ? Results.Ok(s.Orders(a.MachineName, a.Last?.Os)) : Results.Unauthorized());
        agent.MapPost("/", (AgentCredentialReport report, HttpContext ctx, AgentRegistry reg, CredentialProtectionService s) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            s.Accept(a.MachineName, report);
            return Results.Ok();
        });
        return app;
    }
}
