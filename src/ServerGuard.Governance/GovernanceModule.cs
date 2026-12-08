using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Governance.Approvals;
using ServerGuard.Governance.Privileged;

namespace ServerGuard.Governance;

/// <summary>Plug-in entry points: the API host calls AddServerGuardGovernance, UseServerGuardApprovals and MapServerGuardGovernance.</summary>
[SupportedOSPlatform("windows")]
public static partial class GovernanceModule
{
    /// <summary>Same claim the API host adds for each ServerGuard role.</summary>
    public const string RoleClaim = "sg:role";

    public static IServiceCollection AddServerGuardGovernance(this IServiceCollection services)
    {
        services.AddSingleton<ApprovalService>();
        services.AddSingleton<PrivilegedAccessService>();
        services.AddHostedService<ElevationScheduler>();
        AddRequests(services);
        AddReviews(services);
        return services;
    }

    /// <summary>Four-eyes control. Call after UseAuthorization.</summary>
    public static IApplicationBuilder UseServerGuardApprovals(this IApplicationBuilder app) => app.UseMiddleware<ApprovalMiddleware>();

    public static IEndpointRouteBuilder MapServerGuardGovernance(this IEndpointRouteBuilder app)
    {
        MapApprovals(app);
        MapPrivileged(app);
        MapRequests(app);
        MapReviews(app);
        return app;
    }

    internal static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    internal static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";
    internal static string[] RolesOf(HttpContext c) => [.. c.User.FindAll(RoleClaim).Select(x => x.Value).Distinct()];
    internal static bool Has(HttpContext c, string policy) => Policies.Matrix[policy].Any(r => RolesOf(c).Contains(r));

    internal static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status403Forbidden); }
        catch (Exception ex) when (ex is InvalidOperationException or PowerShellExecutionException or DirectoryValidationException or IOException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    internal static Task Audit(IAuditLog audit, HttpContext ctx, string action, string target, string? detail = null, bool ok = true) =>
        audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, detail, ok, Ip(ctx)));

    // ---------------- approvals ----------------

    private static void MapApprovals(IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/approvals").RequireAuthorization(Policies.ViewDashboard);
        // Approvers see everything; everyone else sees their own requests.
        g.MapGet("/", (HttpContext ctx, ApprovalService s) =>
        {
            var settings = s.Settings();
            var approver = ApprovalService.CanApprove(RolesOf(ctx), settings);
            var list = s.List().Where(a => approver || ApprovalService.SameUser(a.RequestedBy, Actor(ctx))).Take(500).ToList();
            return Results.Ok(new { settings, canApprove = approver, kinds = ApprovalKinds.All, items = list });
        });
        g.MapPut("/settings", (ApprovalSettings req, HttpContext ctx, ApprovalService s, IAuditLog audit) => Guarded(async () =>
        {
            if (req.AdminsSkip != s.Settings().AdminsSkip && !RolesOf(ctx).Contains(Roles.SuperAdmin))
                throw new UnauthorizedAccessException("Only an administrator (SuperAdmin) can change whether administrators skip approvals.");
            var r = s.SaveSettings(req);
            await Audit(audit, ctx, "approval.settings", string.Join(", ", r.EnabledKinds), $"approvers={string.Join(",", r.Approvers)}; adminsSkip={r.AdminsSkip}");
            return Results.Ok(r);
        })).RequireAuthorization(Policies.ManageDomain);
        g.MapPost("/{id:guid}/decide", (Guid id, ApprovalDecision d, HttpContext ctx, ApprovalService s, PrivilegedAccessService p, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var a = s.Get(id);
            if (a.Kind == ApprovalKinds.Elevation)
            {
                var e = p.Elevations().FirstOrDefault(x => x.ApprovalId == id) ?? throw new KeyNotFoundException("Request not found.");
                var r = await p.DecideAsync(e.Id, d.Approve, Actor(ctx), RolesOf(ctx), d.Note, ct);
                await Audit(audit, ctx, d.Approve ? "jit.approve" : "jit.reject", $"{r.User} → {r.Group}", $"{r.Minutes} min; {r.Status}{(r.Error is null ? "" : "; " + r.Error)}", r.Status != ElevationStatus.Failed);
                return Results.Ok(s.Get(id));
            }
            var decided = s.Decide(id, d, Actor(ctx), RolesOf(ctx));
            await Audit(audit, ctx, d.Approve ? "approval.approve" : "approval.reject", a.Kind, $"{a.RequestedBy}: {a.Summary}{(d.Note is { Length: > 0 } n ? " — " + n : "")}");
            return Results.Ok(decided);
        }));
        g.MapPost("/{id:guid}/cancel", (Guid id, HttpContext ctx, ApprovalService s, PrivilegedAccessService p, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var a = s.Get(id);
            if (a.Kind == ApprovalKinds.Elevation && p.Elevations().FirstOrDefault(x => x.ApprovalId == id) is { } e) await p.CancelAsync(e.Id, Actor(ctx), ct);
            else s.Cancel(id, Actor(ctx));
            await Audit(audit, ctx, "approval.cancel", a.Kind, a.Summary);
            return Results.Ok(s.Get(id));
        }));
    }

    // ---------------- just-in-time admin rights, standing admins, Protected Users, tiering ----------------

    private static void MapPrivileged(IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/privileged");
        g.MapGet("/", (PrivilegedAccessService s, CancellationToken ct) => Guarded(async () => Results.Ok(await s.OverviewAsync(ct))))
            .RequireAuthorization(Policies.ManageSecurity);
        // Any ServerGuard user: their own requests + what can be requested.
        g.MapGet("/mine", async (HttpContext ctx, PrivilegedAccessService s, ApprovalService a, CancellationToken ct) =>
        {
            await s.SweepAsync(ct);
            var settings = s.Settings();
            var mine = s.Elevations().Where(e => ApprovalService.SameUser(e.RequestedBy, Actor(ctx)) || ApprovalService.SameUser(e.User, Actor(ctx))).Take(100).ToList();
            return Results.Ok(new { groups = settings.Groups, settings.MaxMinutes, settings.RequireApproval, canApprove = ApprovalService.CanApprove(RolesOf(ctx), a.Settings()), items = mine });
        }).RequireAuthorization(Policies.ViewDashboard);
        g.MapPost("/elevations", (ElevationRequest req, HttpContext ctx, PrivilegedAccessService s, ApprovalService a, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var superAdmin = RolesOf(ctx).Contains(Roles.SuperAdmin);
            var e = await s.RequestAsync(req, Actor(ctx), canRequestForOthers: Has(ctx, Policies.ManageDomain), canSelfApprove: superAdmin, ct,
                skipApproval: a.Settings().Skips(RolesOf(ctx)));
            await Audit(audit, ctx, "jit.request", $"{e.User} → {e.Group}", $"{e.Minutes} min: {e.Reason}; {e.Status}", e.Status != ElevationStatus.Failed);
            return Results.Ok(e);
        })).RequireAuthorization(Policies.ViewDashboard);
        g.MapPost("/elevations/{id:guid}/revoke", (Guid id, HttpContext ctx, PrivilegedAccessService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var e = s.Elevations().FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Request not found.");
            if (!Has(ctx, Policies.ManageSecurity) && !ApprovalService.SameUser(e.User, Actor(ctx)))
                throw new UnauthorizedAccessException("Only security admins or the user themself can end these rights early.");
            var r = await s.RevokeAsync(id, Actor(ctx), ct);
            await Audit(audit, ctx, "jit.revoke", $"{r.User} → {r.Group}", r.Error, r.Error is null);
            return Results.Ok(r);
        })).RequireAuthorization(Policies.ViewDashboard);

        var manage = g.MapGroup("").RequireAuthorization(Policies.ManageDomain);
        manage.MapPut("/settings", (PrivilegedSettings req, HttpContext ctx, PrivilegedAccessService s, IAuditLog audit) => Guarded(async () =>
        {
            var r = s.SaveSettings(req);
            await Audit(audit, ctx, "jit.settings", string.Join(", ", r.Groups), $"max={r.MaxMinutes}; approval={r.RequireApproval}");
            return Results.Ok(r);
        }));
        manage.MapPost("/pam", (HttpContext ctx, PrivilegedAccessService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.EnablePamAsync(ct);
            await Audit(audit, ctx, "ad.pam.enable", "Privileged Access Management Feature");
            return Results.Ok();
        }));
        manage.MapPost("/standing/remove", (MemberBody b, HttpContext ctx, PrivilegedAccessService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.RemoveStandingAsync(b, ct);
            await Audit(audit, ctx, "jit.standing.remove", b.Group, b.Member);
            return Results.Ok();
        }));
        manage.MapPost("/protected-users/add", (MemberBody b, HttpContext ctx, PrivilegedAccessService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.AddProtectedAsync(b.Member, ct);
            await Audit(audit, ctx, "ad.protected-users.add", b.Member);
            return Results.Ok();
        }));
        manage.MapPost("/protected-users/remove", (MemberBody b, HttpContext ctx, PrivilegedAccessService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.RemoveProtectedAsync(b.Member, ct);
            await Audit(audit, ctx, "ad.protected-users.remove", b.Member);
            return Results.Ok();
        }));
        manage.MapPost("/tiering", (TieringRequest req, HttpContext ctx, PrivilegedAccessService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.DeployTieringAsync(req, ct);
            await Audit(audit, ctx, "jit.tiering", PrivilegedAccessService.TieringGpoName, string.Join("; ", r.LinkedTo));
            return Results.Ok(r);
        }));
    }
}
