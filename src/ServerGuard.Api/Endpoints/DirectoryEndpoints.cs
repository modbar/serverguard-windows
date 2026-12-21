using Microsoft.AspNetCore.Mvc;
using ServerGuard.Api.Auth;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Security;

namespace ServerGuard.Api.Endpoints;

/// <summary>Departments (OUs), users, groups and computers. Objects are addressed with ?id= (sAMAccountName or DN).</summary>
public static class DirectoryEndpoints
{
    public sealed record MoveRequest(string Dn, string TargetDn);
    public sealed record MembersRequest(IReadOnlyList<string> Members);

    public static RouteGroupBuilder MapDirectoryEndpoints(this RouteGroupBuilder api)
    {
        var dir = api.MapGroup("/directory");
        var view = dir.MapGroup("").RequireAuthorization(Policies.ViewDirectory);
        var manage = dir.MapGroup("").RequireAuthorization(Policies.ManageDirectory);
        var helpdesk = dir.MapGroup("").RequireAuthorization(Policies.ResetPasswords);

        // ---- OUs (departments)
        view.MapGet("/ous", (DirectoryService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetOusAsync(ct)));
        manage.MapPost("/ous", (NewOuRequest req, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.ou.create", req.Name, async () => (object?)new { dn = await s.CreateOuAsync(req) }));
        manage.MapDelete("/ous", (string id, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.ou.delete", id, () => s.DeleteOuAsync(id)));

        // ---- Users
        view.MapGet("/users", (string? ou, DirectoryService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetUsersAsync(ou, ct)));
        view.MapGet("/user", (string id, DirectoryService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetUserAsync(id, ct)));
        manage.MapPost("/users", (NewUserRequest req, HttpContext ctx, DirectoryService s, IAuditLog a, [FromServices] IHomeFolderProvisioner? homes) =>
            EndpointHelpers.Audited(ctx, a, "directory.user.create", req.SamAccountName, async () =>
            {
                var created = await s.CreateUserAsync(req);
                var homeFolder = await AutoHomeFolderAsync(ctx, a, homes, created.SamAccountName);
                return (object?)new { created.SamAccountName, created.DistinguishedName, created.GeneratedPassword, homeFolder };
            }));
        manage.MapPut("/user", (string id, UpdateUserRequest req, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.user.update", id, () => s.UpdateUserAsync(id, req)));
        manage.MapDelete("/user", (string id, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.user.delete", id, () => s.DeleteUserAsync(id)));
        manage.MapPost("/users/import", async (List<NewUserRequest> rows, HttpContext ctx, DirectoryService s, IAuditLog a, [FromServices] IHomeFolderProvisioner? homes) =>
        {
            var results = await s.ImportUsersAsync(rows);
            await a.AppendAsync(new AuditEvent(ctx.User.Identity?.Name ?? "?", "directory.user.import", $"{rows.Count} rows",
                $"{results.Count(r => r.Success)} created, {results.Count(r => !r.Success)} failed", results.All(r => r.Success), AuthEndpoints.Ip(ctx)));
            var withHomes = new List<object>(results.Count);
            foreach (var r in results)
                withHomes.Add(new
                {
                    r.Row, r.SamAccountName, r.Success, r.Error, r.GeneratedPassword,
                    homeFolder = r.Success ? await AutoHomeFolderAsync(ctx, a, homes, r.SamAccountName) : null,
                });
            return Results.Ok(withHomes);
        });

        helpdesk.MapPost("/user/reset-password", (string id, ResetPasswordRequest req, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.user.reset-password", id, async () => (object?)new { generatedPassword = await s.ResetPasswordAsync(id, req) }));
        helpdesk.MapPost("/user/unlock", (string id, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.user.unlock", id, () => s.UnlockAsync(id)));
        manage.MapPost("/account/enable", (string id, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.account.enable", id, () => s.SetEnabledAsync(id, true)));
        manage.MapPost("/account/disable", (string id, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.account.disable", id, () => s.SetEnabledAsync(id, false)));
        manage.MapPost("/move", (MoveRequest req, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.object.move", req.Dn, () => s.MoveAsync(req.Dn, req.TargetDn), $"to {req.TargetDn}"));

        // ---- Groups
        view.MapGet("/groups", (DirectoryService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetGroupsAsync(ct)));
        manage.MapPost("/groups", (NewGroupRequest req, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.group.create", req.Name, async () => (object?)new { dn = await s.CreateGroupAsync(req) }));
        manage.MapDelete("/group", (string id, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.group.delete", id, () => s.DeleteGroupAsync(id)));
        view.MapGet("/group/members", (string id, DirectoryService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetGroupMembersAsync(id, ct)));
        manage.MapPost("/group/members", (string id, MembersRequest req, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.group.members.add", id, () => s.AddGroupMembersAsync(id, req.Members), string.Join(", ", req.Members)));
        manage.MapPost("/group/members/remove", (string id, MembersRequest req, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.group.members.remove", id, () => s.RemoveGroupMembersAsync(id, req.Members), string.Join(", ", req.Members)));

        // ---- Computers
        view.MapGet("/computers", (DirectoryService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetComputersAsync(ct)));
        manage.MapPost("/computers", (NewComputerRequest req, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.computer.create", req.Name, async () => (object?)new { dn = await s.CreateComputerAsync(req) }));
        manage.MapDelete("/computer", (string id, HttpContext ctx, DirectoryService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "directory.computer.delete", id, () => s.DeleteComputerAsync(id)));

        return api;
    }

    /// <summary>When IT turned on automatic home folders, creates one for a user just created. Never fails the user creation.</summary>
    private static async Task<string?> AutoHomeFolderAsync(HttpContext ctx, IAuditLog audit, IHomeFolderProvisioner? homes, string sam)
    {
        if (homes is null || await homes.ProvisionNewUserAsync(sam, CancellationToken.None) is not { } result) return null;
        await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "files.home.provision", sam, result,
            result.StartsWith("ok", StringComparison.Ordinal), AuthEndpoints.Ip(ctx)));
        return result;
    }
}
