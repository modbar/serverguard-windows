using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;

namespace ServerGuard.TimeSync;

public sealed record ResyncRequest(IReadOnlyList<Guid>? Ids);

/// <summary>Plug-in entry points: the API host calls AddServerGuardTimeSync and MapServerGuardTimeSync.</summary>
[SupportedOSPlatform("windows")]
public static class TimeSyncModule
{
    public static IServiceCollection AddServerGuardTimeSync(this IServiceCollection services)
    {
        services.AddSingleton<TimeSyncService>();
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";

    private static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (Exception ex) when (ex is InvalidOperationException or PowerShellExecutionException or System.ComponentModel.Win32Exception or IOException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    public static IEndpointRouteBuilder MapServerGuardTimeSync(this IEndpointRouteBuilder app)
    {
        // Created now, not on the first visit to the Time page: its constructor hands the saved time zone to the agent
        // registry, so computers get it right after the service starts.
        app.ServiceProvider.GetRequiredService<TimeSyncService>();

        app.MapGet("/api/timesync", (TimeSyncService s, CancellationToken ct) => Guarded(async () => Results.Ok(await s.OverviewAsync(ct))))
            .RequireAuthorization(Policies.ManageDomain);

        // Domain-wide changes live under /api/gpo so the "Group Policy changes" approval rule covers them.
        var g = app.MapGroup("/api/gpo/timesync").RequireAuthorization(Policies.ManageDomain);
        g.MapPut("/", (TimeSyncSettings req, HttpContext ctx, TimeSyncService s, IAuditLog audit) => Guarded(async () =>
        {
            var saved = s.SaveSettings(req);
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "timesync.settings", saved.NtpServers,
                $"zone={saved.TimeZoneId ?? "-"} max={saved.MaxOffsetSeconds}s", true, Ip(ctx)));
            return Results.Ok(saved);
        }));
        g.MapPost("/pdc", (HttpContext ctx, TimeSyncService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            try
            {
                var source = await s.ApplyPdcAsync(ct);
                await audit.AppendAsync(new AuditEvent(Actor(ctx), "timesync.pdc", source, null, true, Ip(ctx)));
                return Results.Ok(new { source });
            }
            catch (Exception ex)
            {
                await audit.AppendAsync(new AuditEvent(Actor(ctx), "timesync.pdc", null, ex.Message.Length > 500 ? ex.Message[..500] : ex.Message, false, Ip(ctx)));
                throw;
            }
        }));

        // Like other agent commands: needs device management, not domain admin.
        app.MapPost("/api/timesync/resync", async (ResyncRequest req, HttpContext ctx, TimeSyncService s, IAuditLog audit) =>
        {
            var n = s.Resync(req.Ids, Actor(ctx));
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "timesync.resync", req.Ids is { Count: > 0 } ? $"{req.Ids.Count} computer(s)" : "all online", $"{n} queued", true, Ip(ctx)));
            return Results.Ok(new { queued = n });
        }).RequireAuthorization(Policies.ManageDirectory);
        return app;
    }
}
