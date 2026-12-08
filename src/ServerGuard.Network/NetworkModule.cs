using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Network.Certificates;
using ServerGuard.Network.Printers;
using ServerGuard.Network.Snmp;
using ServerGuard.Network.Sophos;

namespace ServerGuard.Network;

/// <summary>Plug-in entry points: the API host calls AddServerGuardNetwork and MapServerGuardNetwork.</summary>
[SupportedOSPlatform("windows")]
public static class NetworkModule
{
    public static IServiceCollection AddServerGuardNetwork(this IServiceCollection services)
    {
        services.AddSingleton<NetworkMonitor>();
        services.AddHostedService<NetworkPoller>();
        services.AddSingleton<SophosService>();
        services.AddHostedService<SophosWorker>();
        services.AddSingleton<PrinterService>();
        services.AddSingleton<CertificateService>();
        services.AddHostedService<CertificateWatcher>();
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";
    private static Task Audit(IAuditLog audit, HttpContext ctx, string action, string target, string? detail = null, bool ok = true) =>
        audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, detail, ok, Ip(ctx)));

    private static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (Exception ex) when (ex is InvalidOperationException or PowerShellExecutionException or DirectoryValidationException or IOException or SnmpException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    public sealed record ServerBody(string? Server);
    public sealed record DeployPrintersBody(bool AllowServerDrivers);
    public sealed record CaBody(string Name);

    public static IEndpointRouteBuilder MapServerGuardNetwork(this IEndpointRouteBuilder app)
    {
        // ---------- SNMP devices ----------
        var net = app.MapGroup("/api/network").RequireAuthorization(Policies.ViewDashboard);
        net.MapGet("/", (NetworkMonitor m) => Results.Ok(m.Overview()));
        var netManage = net.MapGroup("").RequireAuthorization(Policies.ManageSecurity);
        netManage.MapPost("/devices", (NetworkDeviceRequest req, HttpContext ctx, NetworkMonitor m, IAuditLog audit) => Guarded(async () =>
        {
            var d = m.Save(null, req);
            await Audit(audit, ctx, "network.device.add", d.Name, $"{d.Kind} {d.Host}");
            _ = m.PollOneAsync(d.Id, CancellationToken.None);
            return Results.Ok(d);
        }));
        netManage.MapPut("/devices/{id:guid}", (Guid id, NetworkDeviceRequest req, HttpContext ctx, NetworkMonitor m, IAuditLog audit) => Guarded(async () =>
        {
            var d = m.Save(id, req);
            await Audit(audit, ctx, "network.device.update", d.Name, $"{d.Kind} {d.Host}");
            return Results.Ok(d);
        }));
        netManage.MapDelete("/devices/{id:guid}", async (Guid id, HttpContext ctx, NetworkMonitor m, IAuditLog audit) =>
        {
            if (!m.Delete(id)) return Results.NotFound();
            await Audit(audit, ctx, "network.device.delete", id.ToString());
            return Results.Ok();
        });
        netManage.MapPost("/devices/{id:guid}/poll", (Guid id, NetworkMonitor m, CancellationToken ct) => Guarded(async () => Results.Ok(await m.PollOneAsync(id, ct))));

        // ---------- Sophos ----------
        var sophos = app.MapGroup("/api/sophos").RequireAuthorization(Policies.ManageSecurity);
        sophos.MapGet("/", (SophosService s) => Results.Ok(s.Status()));
        sophos.MapGet("/logs", (SophosService s, string? q) => Results.Ok(s.Logs(q)));
        sophos.MapPut("/settings", (SophosSettings req, HttpContext ctx, SophosService s, IAuditLog audit) => Guarded(async () =>
        {
            var r = s.Save(req);
            await Audit(audit, ctx, "sophos.settings", r.Host ?? "-", $"enabled={r.Enabled}; sync={r.SyncBlocklist}; syslog={r.ReceiveSyslog}:{r.SyslogPort}");
            return Results.Ok(r);
        })).RequireAuthorization(Policies.ManageDomain);
        sophos.MapPost("/test", (SophosService s, CancellationToken ct) => Guarded(async () => Results.Ok(new { result = await s.TestAsync(ct) })));
        sophos.MapPost("/sync", (HttpContext ctx, SophosService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var n = await s.SyncAsync(ct);
            await Audit(audit, ctx, "sophos.sync", $"{n} change(s)");
            return Results.Ok(s.Status());
        }));

        // ---------- printers ----------
        var pr = app.MapGroup("/api/printers").RequireAuthorization(Policies.ManageDomain);
        pr.MapGet("/", (string? server, PrinterService s, CancellationToken ct) => Guarded(async () => Results.Ok(await s.OverviewAsync(server, ct))));
        pr.MapPost("/assignments", (PrinterAssignmentRequest req, HttpContext ctx, PrinterService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var a = await s.AddAsync(req, ct);
            await Audit(audit, ctx, "printers.assign", a.Unc, $"{a.Target} {a.TargetName}; default={a.Default}");
            return Results.Ok(a);
        }));
        pr.MapDelete("/assignments/{id:guid}", async (Guid id, HttpContext ctx, PrinterService s, IAuditLog audit) =>
        {
            if (!s.Remove(id)) return Results.NotFound();
            await Audit(audit, ctx, "printers.unassign", id.ToString());
            return Results.Ok();
        });
        pr.MapPost("/deploy", (DeployPrintersBody b, HttpContext ctx, PrinterService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.DeployAsync(b.AllowServerDrivers, ct);
            await Audit(audit, ctx, "printers.deploy", PrinterService.GpoName, $"{r.Assignments.Count} assignment(s); serverDrivers={b.AllowServerDrivers}");
            return Results.Ok(r);
        }));

        // ---------- certificates ----------
        var cert = app.MapGroup("/api/certificates").RequireAuthorization(Policies.ManageSecurity);
        cert.MapGet("/", (CertificateService s, CancellationToken ct) => Guarded(async () => Results.Ok(await s.OverviewAsync(ct))));
        cert.MapPost("/check", (CertificateService s, CancellationToken ct) => Guarded(async () => Results.Ok(await s.CheckAsync(ct))));
        cert.MapPut("/settings", (CertSettings req, HttpContext ctx, CertificateService s, IAuditLog audit) => Guarded(async () =>
        {
            var r = s.SaveSettings(req);
            await Audit(audit, ctx, "certificates.settings", $"{r.Endpoints?.Count ?? 0} endpoint(s)", $"warn={r.WarnDays}d");
            return Results.Ok(r);
        }));
        var certAdmin = cert.MapGroup("").RequireAuthorization(Policies.ManageDomain);
        certAdmin.MapPost("/ca", (CaBody b, HttpContext ctx, CertificateService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.InstallCaAsync(b.Name, ct);
            await Audit(audit, ctx, "certificates.ca.install", b.Name);
            return Results.Ok(await s.OverviewAsync(ct));
        }));
        certAdmin.MapPost("/autoenroll", (AutoEnrollRequest r, HttpContext ctx, CertificateService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.DeployAutoEnrollAsync(r, ct);
            await Audit(audit, ctx, "certificates.autoenroll", CertificateService.GpoName, $"computers={r.Computers}; users={r.Users}");
            return Results.Ok(await s.OverviewAsync(ct));
        }));
        certAdmin.MapPost("/wifi", (WifiProfile w, HttpContext ctx, CertificateService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.DeployWifiAsync(w, ct);
            await Audit(audit, ctx, "certificates.wifi", w.Ssid, $"{w.Method}; nps={w.NpsServerName}; wpa3={w.Wpa3}");
            return Results.Ok(await s.OverviewAsync(ct));
        }));
        cert.MapPost("/wifi/preview", (WifiProfile w) => Guarded(() => Task.FromResult(Results.Text(CertificateService.WlanProfileXml(w), "application/xml"))));
        return app;
    }
}
