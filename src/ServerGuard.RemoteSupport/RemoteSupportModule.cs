using System.Runtime.Versioning;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;

namespace ServerGuard.RemoteSupport;

/// <summary>Plug-in entry points: the API host calls AddServerGuardRemoteSupport and MapServerGuardRemoteSupport.</summary>
[SupportedOSPlatform("windows")]
public static class RemoteSupportModule
{
    public static IServiceCollection AddServerGuardRemoteSupport(this IServiceCollection services)
    {
        services.AddSingleton<RemoteSupportService>();
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";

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

    public static IEndpointRouteBuilder MapServerGuardRemoteSupport(this IEndpointRouteBuilder app)
    {
        // Under /api/gpo so the "Group Policy changes" approval rule covers it.
        var g = app.MapGroup("/api/gpo/remote-support").RequireAuthorization(Policies.ManageDomain);
        g.MapGet("/", (RemoteSupportService s) => Results.Ok(s.Overview()));
        g.MapPut("/", (RemoteSupportRequest req, HttpContext ctx, RemoteSupportService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            try
            {
                var r = await s.DeployAsync(req, ct);
                await audit.AppendAsync(new AuditEvent(Actor(ctx), "remote-support.deploy", RemoteSupportService.GpoName,
                    $"{r.GroupName}: rdp={r.AllowRdp} assistance={r.AllowAssistance}", true, Ip(ctx)));
                return Results.Ok(r);
            }
            catch (Exception ex)
            {
                await audit.AppendAsync(new AuditEvent(Actor(ctx), "remote-support.deploy", RemoteSupportService.GpoName,
                    ex.Message.Length > 500 ? ex.Message[..500] : ex.Message, false, Ip(ctx)));
                throw;
            }
        }));
        g.MapDelete("/", (HttpContext ctx, RemoteSupportService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.RemoveAsync(ct);
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "remote-support.remove", RemoteSupportService.GpoName, r.GroupName, true, Ip(ctx)));
            return Results.Ok(r);
        }));

        // Status for the device dialog (helpdesk staff may not manage the domain).
        app.MapGet("/api/remote-support/status", (RemoteSupportService s) =>
        {
            var o = s.Overview();
            return Results.Ok(new { o.Deployed, o.AllowRdp, o.AllowAssistance });
        }).RequireAuthorization(Policies.ManageDirectory);

        // A .rdp file for a device, from the Devices page.
        app.MapGet("/api/agents/{id:guid}/rdp", (Guid id, AgentRegistry reg) =>
        {
            if (reg.Get(id) is not { } a) return Results.NotFound();
            try { return Results.File(Encoding.UTF8.GetBytes(RemoteFiles.Rdp(a.MachineName)), "application/x-rdp", $"{a.MachineName}.rdp"); }
            catch (DirectoryValidationException ex) { return Results.BadRequest(new { error = ex.Message }); }
        }).RequireAuthorization(Policies.ManageDirectory);
        return app;
    }
}
