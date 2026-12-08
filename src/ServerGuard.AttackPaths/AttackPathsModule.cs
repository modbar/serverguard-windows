using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;

namespace ServerGuard.AttackPaths;

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class AttackPathsModule
{
    public static IServiceCollection AddServerGuardAttackPaths(this IServiceCollection services)
    {
        services.AddSingleton<IAdCollector, LdapAdCollector>();
        services.AddSingleton<AttackPathService>();
        services.AddHostedService<AttackPathScheduler>();
        return services;
    }

    public static IEndpointRouteBuilder MapServerGuardAttackPaths(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/attack-paths").RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/", (AttackPathService s) => Results.Ok(s.Overview()));
        g.MapPost("/scan", async (HttpContext ctx, AttackPathService s, IAuditLog audit, CancellationToken ct) =>
        {
            var r = await s.ScanAsync(ct);
            await audit.AppendAsync(new AuditEvent(ctx.User.Identity?.Name ?? "?", "attackpaths.scan", r.Domain,
                r.Error ?? $"exposed={r.ExposedCount}; broad={r.BroadCount}; findings={r.Findings.Count}", r.Error is null,
                ctx.Connection.RemoteIpAddress?.ToString()), ct);
            return Results.Ok(r);
        });
        return app;
    }
}
