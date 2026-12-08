using System.Runtime.Versioning;
using ServerGuard.Api.Auth;
using ServerGuard.Api.Operations;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Files;

namespace ServerGuard.Api.Endpoints;

[SupportedOSPlatform("windows")]
public static class FileEndpoints
{
    public sealed record RevokeRequest(string Identity);

    public static RouteGroupBuilder MapFileEndpoints(this RouteGroupBuilder api)
    {
        var f = api.MapGroup("/files");
        var view = f.MapGroup("").RequireAuthorization(Policies.ViewDirectory);
        var manage = f.MapGroup("").RequireAuthorization(Policies.ManageDirectory);

        // ---- Shares + NTFS permissions
        view.MapGet("/shares", (FileServerService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetSharesAsync(ct)));
        manage.MapPost("/shares", (NewShareRequest req, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.share.create", req.Name, () => s.CreateShareAsync(req),
                $"{req.Path}; " + string.Join(", ", (req.Permissions ?? []).Select(p => $"{p.Identity}:{p.Level}"))));
        manage.MapPut("/share", (string name, UpdateShareRequest req, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.share.update", name, () => s.UpdateShareAsync(name, req)));
        manage.MapDelete("/share", (string name, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.share.remove", name, () => s.RemoveShareAsync(name), "folder kept"));
        view.MapGet("/share/permissions", (string name, FileServerService s, CancellationToken ct) =>
            EndpointHelpers.Query(() => s.GetPermissionsAsync(name, ct)));
        manage.MapPost("/share/permissions", (string name, SharePermission req, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.permission.grant", name, () => s.GrantAsync(name, req), $"{req.Identity}:{req.Level}"));
        manage.MapPost("/share/permissions/revoke", (string name, RevokeRequest req, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.permission.revoke", name, () => s.RevokeAsync(name, req.Identity), req.Identity));

        // ---- Who is connected
        view.MapGet("/sessions", (FileServerService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetSessionsAsync(ct)));
        view.MapGet("/open-files", (FileServerService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetOpenFilesAsync(ct)));
        manage.MapPost("/open-files/close", (string id, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.openfile.close", id, () => s.CloseFileAsync(id)));
        manage.MapPost("/sessions/close", (string id, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.session.close", id, () => s.CloseSessionAsync(id)));

        // ---- FSRM quotas + file screening
        view.MapGet("/fsrm", (FileServerService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetFsrmStatusAsync(ct)));
        manage.MapPost("/fsrm/install", (HttpContext ctx, FileServerService s, OperationTracker ops) =>
        {
            try
            {
                var op = ops.Start("files.fsrm.install", ctx.User.UserName(), AuthEndpoints.Ip(ctx), "FS-Resource-Manager", async (op, ct) =>
                {
                    op.Log("Installing File Server Resource Manager...");
                    var r = await s.InstallFsrmAsync(ct);
                    foreach (var e in r.Errors) op.Log("ERROR: " + e);
                    return r.Success;
                });
                return Results.Accepted($"/api/operations/{op.Id}", op.Snapshot());
            }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        });
        view.MapGet("/quotas", (FileServerService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetQuotasAsync(ct)));
        manage.MapPost("/quotas", (NewQuotaRequest req, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.quota.set", req.Path, () => s.SetQuotaAsync(req), $"{req.LimitBytes / 1048576} MB soft={req.SoftLimit}"));
        manage.MapDelete("/quotas", (string path, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.quota.remove", path, () => s.RemoveQuotaAsync(path)));
        view.MapGet("/screens", (FileServerService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetScreensAsync(ct)));
        manage.MapPost("/screens", (NewScreenRequest req, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.screen.add", req.Path, () => s.AddScreenAsync(req),
                $"ransomware={req.BlockRansomware} executables={req.BlockExecutables}"));
        manage.MapDelete("/screens", (string path, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.screen.remove", path, () => s.RemoveScreenAsync(path)));
        return api;
    }
}
