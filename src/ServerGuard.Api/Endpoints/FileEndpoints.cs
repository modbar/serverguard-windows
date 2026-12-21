using System.Runtime.Versioning;
using ServerGuard.Api.Auth;
using ServerGuard.Api.Operations;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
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
        // "path" is a folder inside the share, relative to its root; empty or missing = the share's own folder.
        view.MapGet("/share/folders", (string name, string? path, FileServerService s, CancellationToken ct) =>
            EndpointHelpers.Query(() => s.GetFoldersAsync(name, path, ct)));
        view.MapGet("/share/permissions", (string name, string? path, FileServerService s, CancellationToken ct) =>
            EndpointHelpers.Query(() => s.GetPermissionsAsync(name, path, ct)));
        manage.MapPost("/share/permissions", (string name, string? path, SharePermission req, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.permission.grant", FileServerService.AuditTarget(name, path),
                () => s.GrantAsync(name, path, req), $"{req.Identity}:{req.Level}"));
        manage.MapPost("/share/permissions/revoke", (string name, string? path, RevokeRequest req, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.permission.revoke", FileServerService.AuditTarget(name, path),
                () => s.RevokeAsync(name, path, req.Identity), req.Identity));
        manage.MapPost("/share/permissions/revoke-path", (string name, string? path, RevokeRequest req, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.permission.revoke-path", FileServerService.AuditTarget(name, path),
                () => s.RevokePathAsync(name, path, req.Identity), req.Identity));
        manage.MapPost("/share/inheritance", (string name, string? path, InheritanceRequest req, HttpContext ctx, FileServerService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.inheritance.set", FileServerService.AuditTarget(name, path),
                () => s.SetInheritanceAsync(name, path, req.Enabled), req.Enabled ? "inherit from parent" : "private (copied)"));

        // ---- Private home folders (Users$ share + AD HomeDirectory/HomeDrive)
        view.MapGet("/home-folders/settings", (HomeFolderService h) => Results.Ok(h.GetSettings()));
        manage.MapPut("/home-folders/settings", (HomeFolderSettings req, HttpContext ctx, HomeFolderService h, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.home.settings", req.Root, () => Task.FromResult<object?>(h.SaveSettings(req)),
                $"share={req.ShareName} drive={req.DriveLetter} auto={req.AutoCreate}"));
        manage.MapPost("/home-folders/setup", (HttpContext ctx, HomeFolderService h, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.home.setup", h.GetSettings().Root, async () => (object?)await h.SetupAsync(ctx.RequestAborted)));
        view.MapGet("/home-folders", (HomeFolderService h, CancellationToken ct) => EndpointHelpers.Query(() => h.ListAsync(ct)));
        manage.MapPost("/home-folders/user", (string sam, bool? repair, HttpContext ctx, HomeFolderService h, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.home.provision", sam, async () =>
            {
                var r = await h.ProvisionAsync(sam, repair == true, ctx.RequestAborted);
                return r.Success ? r : throw new DirectoryValidationException(r.Message);
            }, repair == true ? "repair" : null));
        manage.MapPost("/home-folders/remove", (string sam, HttpContext ctx, HomeFolderService h, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "files.home.remove", sam, () => h.RemoveAsync(sam, ctx.RequestAborted), "folder kept"));
        manage.MapPost("/home-folders/provision", async (ProvisionRequest req, HttpContext ctx, HomeFolderService h, IAuditLog a, OperationTracker ops) =>
        {
            IReadOnlyList<string> sams;
            try { sams = await h.TargetsAsync(req, ctx.RequestAborted); }
            catch (Exception ex) when (ex is DirectoryValidationException or PowerShellExecutionException) { return Results.BadRequest(new { error = ex.Message }); }
            try
            {
                var user = ctx.User.UserName();
                var ip = AuthEndpoints.Ip(ctx);
                var target = req.Group is { Length: > 0 } g ? $"group {g}" : $"{sams.Count} users";
                var op = ops.Start("files.home.provision.bulk", user, ip, target, async (op, ct) =>
                {
                    op.Log($"Creating private folders for {sams.Count} user(s)...");
                    var results = await h.ProvisionManyAsync(sams, op.Log, ct);
                    var failed = results.Count(r => !r.Success);
                    await a.AppendAsync(new AuditEvent(user, "files.home.provision.bulk", target,
                        $"{results.Count - failed} ok, {failed} failed", failed == 0, ip));
                    return failed == 0;
                });
                return Results.Accepted($"/api/operations/{op.Id}", op.Snapshot());
            }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        });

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
