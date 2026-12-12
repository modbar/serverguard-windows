using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;

namespace ServerGuard.Shortcuts;

/// <summary>Plug-in entry points: the API host calls AddServerGuardShortcuts and MapServerGuardShortcuts.</summary>
[SupportedOSPlatform("windows")]
public static class ShortcutsModule
{
    public static IServiceCollection AddServerGuardShortcuts(this IServiceCollection services)
    {
        services.AddSingleton<PortalShortcutService>();
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";
    private static int? Port(HttpContext c) => c.Request.Host.Port;

    private static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (Exception ex) when (ex is InvalidOperationException or PowerShellExecutionException or DirectoryValidationException or IOException or UnauthorizedAccessException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    public static IEndpointRouteBuilder MapServerGuardShortcuts(this IEndpointRouteBuilder app)
    {
        // Under /api/gpo so the "Group Policy changes" approval rule covers it.
        var g = app.MapGroup("/api/gpo/portal-shortcut").RequireAuthorization(Policies.ManageDomain);
        g.MapGet("/", (HttpContext ctx, PortalShortcutService s) => Results.Ok(s.Overview(Port(ctx))));
        g.MapPut("/", (PortalShortcutRequest req, HttpContext ctx, PortalShortcutService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            try
            {
                var r = await s.DeployAsync(req, Port(ctx), ct);
                await audit.AppendAsync(new AuditEvent(Actor(ctx), "portal-shortcut.deploy", PortalShortcutService.GpoName, $"{r.Name}: {r.PortalUrl} -> {r.Target} {r.TargetName}", true, Ip(ctx)));
                return Results.Ok(r);
            }
            catch (Exception ex)
            {
                await audit.AppendAsync(new AuditEvent(Actor(ctx), "portal-shortcut.deploy", PortalShortcutService.GpoName, ex.Message.Length > 500 ? ex.Message[..500] : ex.Message, false, Ip(ctx)));
                throw;
            }
        }));
        g.MapDelete("/", (HttpContext ctx, PortalShortcutService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.RemoveAsync(Port(ctx), ct);
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "portal-shortcut.remove", PortalShortcutService.GpoName, null, true, Ip(ctx)));
            return Results.Ok(r);
        }));
        return app;
    }
}
