using System.Runtime.Versioning;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Core.Telemetry;
using ServerGuard.Infrastructure.Agents;

namespace ServerGuard.Telemetry;

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class TelemetryModule
{
    public static IServiceCollection AddServerGuardTelemetry(this IServiceCollection services)
    {
        services.AddSingleton<ISignatureChecker, WinTrustChecker>();
        services.AddSingleton<SysmonBinaryStore>();
        services.AddSingleton<TelemetryService>();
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
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or HttpRequestException or TaskCanceledException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static Task Audit(IAuditLog audit, HttpContext ctx, string action, string target, string? detail = null, bool ok = true) =>
        audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, detail, ok, Ip(ctx)));

    public static IEndpointRouteBuilder MapServerGuardTelemetry(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/sysmon").RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/", (TelemetryService s) => Results.Ok(s.Overview()));
        g.MapGet("/baseline", () => Results.Text(SysmonConfigs.Baseline, "application/xml", Encoding.UTF8));
        g.MapPut("/settings", (SysmonSettings req, HttpContext ctx, TelemetryService s, IAuditLog audit) => Guarded(async () =>
        {
            var r = s.SaveSettings(req);
            await Audit(audit, ctx, "sysmon.settings", r.Enabled ? "on" : "off",
                $"pilot={r.Pilot.Count}; excluded={r.Skip.Count}; servers={r.IncludeServers}; takeOver={r.TakeOver}; wazuh={r.ForwardToWazuh}; detect={r.Detect}; " +
                $"config={(r.CustomConfig is null ? "baseline" : "custom " + SysmonConfigs.Sha256(r.CustomConfig)[..12])}; muted={string.Join(',', r.Muted)}; allowLsass={r.Allow.Count}");
            return Results.Ok(r);
        }));
        // Raw body: Sysmon64.exe or Sysmon.zip. Only a file validly signed by Microsoft is kept.
        g.MapPut("/binary", (string? fileName, HttpContext ctx, SysmonBinaryStore store, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit) limit.MaxRequestBodySize = SysmonBinaryStore.MaxBytes + 1024;
            var b = await store.StoreAsync(ctx.Request.Body, fileName ?? "Sysmon64.exe", Actor(ctx), "upload", ct);
            await Audit(audit, ctx, "sysmon.binary.upload", "Sysmon64.exe " + b.Version, $"SHA-256 {b.Sha256}; {b.Signer}");
            return Results.Ok(b);
        }));
        g.MapPost("/binary/download", (HttpContext ctx, SysmonBinaryStore store, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var b = await store.DownloadAsync(Actor(ctx), ct);
            await Audit(audit, ctx, "sysmon.binary.download", "Sysmon64.exe " + b.Version, $"{SysmonBinaryStore.MicrosoftZip}; SHA-256 {b.Sha256}");
            return Results.Ok(b);
        }));
        g.MapDelete("/hits", async (HttpContext ctx, TelemetryService s, IAuditLog audit) =>
        {
            s.ClearHits();
            await Audit(audit, ctx, "sysmon.hits.clear", "sysmon");
            return Results.NoContent();
        });

        var agent = app.MapGroup("/api/agent/sysmon").AllowAnonymous();
        agent.MapGet("/", (HttpContext ctx, AgentRegistry reg, TelemetryService s) =>
            AgentOf(ctx, reg) is { } a ? Results.Ok(s.Orders(a.MachineName, a.Last?.Os)) : Results.Unauthorized());
        agent.MapGet("/config", (HttpContext ctx, AgentRegistry reg, TelemetryService s) =>
            AgentOf(ctx, reg) is null ? Results.Unauthorized() : Results.Text(s.Config(), "application/xml", Encoding.UTF8));
        agent.MapGet("/binary", (HttpContext ctx, AgentRegistry reg, SysmonBinaryStore store) =>
            AgentOf(ctx, reg) is null ? Results.Unauthorized()
            : store.Current is null ? Results.NotFound()
            : Results.Stream(store.Open(), "application/octet-stream", "Sysmon64.exe"));
        agent.MapPost("/", (AgentSysmonReport report, HttpContext ctx, AgentRegistry reg, TelemetryService s) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            s.Accept(a.MachineName, report);
            return Results.Ok();
        });
        return app;
    }
}
