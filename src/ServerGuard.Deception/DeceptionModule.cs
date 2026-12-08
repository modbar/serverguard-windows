using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;

namespace ServerGuard.Deception;

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class DeceptionModule
{
    public static IServiceCollection AddServerGuardDeception(this IServiceCollection services)
    {
        services.AddSingleton<ISecurityLogReader, WindowsSecurityLogReader>();
        services.AddSingleton<HoneyAccountService>();
        services.AddHostedService<HoneyMonitor>();
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";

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

    private static Task Audit(IAuditLog audit, HttpContext ctx, string action, string target, string? detail = null) =>
        audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, detail, true, Ip(ctx)));

    public static IEndpointRouteBuilder MapServerGuardDeception(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/honey").RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/", async (HoneyAccountService s, CancellationToken ct) => Results.Ok(await s.OverviewAsync(ct)));
        g.MapPost("/accounts", (HoneyCreateRequest req, HttpContext ctx, HoneyAccountService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var a = await s.CreateAsync(req, Actor(ctx), ct);
            await Audit(audit, ctx, "honey.create", a.Sam, $"spn={a.Spn ?? "-"}; asrep={a.AsRep}; adminCount={a.LooksAdmin}");
            return Results.Ok(a);
        }));
        g.MapDelete("/accounts/{id:guid}", (Guid id, bool? removeFromAd, HttpContext ctx, HoneyAccountService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            if (await s.DeleteAsync(id, removeFromAd != false, ct) is not { } a) return Results.NotFound();
            await Audit(audit, ctx, "honey.delete", a.Sam, removeFromAd != false ? "deleted from AD" : "watch stopped, account kept");
            return Results.NoContent();
        }));
        g.MapPut("/settings", (HoneySettings req, HttpContext ctx, HoneyAccountService s, IAuditLog audit) => Guarded(async () =>
        {
            var r = s.SaveSettings(req);
            await Audit(audit, ctx, "honey.settings", "settings", $"blockSource={r.BlockSource}; disableRequester={r.DisableRequester}");
            return Results.Ok(r);
        }));
        g.MapPost("/auditing", (HttpContext ctx, HoneyAccountService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.EnableAuditingAsync(ct);
            await Audit(audit, ctx, "honey.auditing", Environment.MachineName, "Kerberos + credential validation + logon auditing turned on");
            return Results.Ok(await s.OverviewAsync(ct));
        }));
        g.MapPost("/check", (HoneyAccountService s, CancellationToken ct) => Guarded(async () => Results.Ok(await s.PollAsync(ct))));
        g.MapDelete("/hits", (HttpContext ctx, HoneyAccountService s, IAuditLog audit) => Guarded(async () =>
        {
            s.ClearHits();
            await Audit(audit, ctx, "honey.hits.clear", "hits");
            return Results.NoContent();
        }));
        return app;
    }
}
