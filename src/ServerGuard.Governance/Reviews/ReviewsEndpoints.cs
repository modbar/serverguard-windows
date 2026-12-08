using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Governance.Approvals;
using ServerGuard.Governance.Reviews;

namespace ServerGuard.Governance;

public static partial class GovernanceModule
{
    private static void AddReviews(IServiceCollection services)
    {
        services.AddSingleton<AccessReviewService>();
        services.AddHostedService<AccessReviewWorker>();
    }

    private static void MapReviews(IEndpointRouteBuilder app)
    {
        // ---------- IT / auditors ----------
        var g = app.MapGroup("/api/access-reviews").RequireAuthorization(Policies.ViewAudit);
        var manage = g.MapGroup("").RequireAuthorization(Policies.ManageDirectory);

        g.MapGet("/", (HttpContext ctx, AccessReviewService s) =>
        {
            s.RememberPortalUrl($"{ctx.Request.Scheme}://{ctx.Request.Host}/portal");
            return Results.Ok(new
            {
                templates = s.Templates().Select(t => new { template = t, nextStart = AccessReviewService.NextStart(t) }),
                campaigns = s.Campaigns(),
            });
        });
        g.MapGet("/campaigns/{id:guid}", (Guid id, AccessReviewService s) => Guarded(() => Task.FromResult(Results.Ok(s.Campaign(id)))));
        g.MapGet("/campaigns/{id:guid}/export", (Guid id, AccessReviewService s) => Guarded(() =>
        {
            var c = s.Campaign(id);
            return Task.FromResult(Results.File(AccessReviewService.Csv(c), "text/csv; charset=utf-8", $"access-review-{c.StartedUtc:yyyyMMdd}.csv"));
        }));

        manage.MapPost("/templates", (ReviewTemplateRequest r, HttpContext ctx, AccessReviewService s, IAuditLog audit) => Guarded(async () =>
        {
            var t = s.SaveTemplate(null, r);
            await Audit(audit, ctx, "review.template.create", t.Name, $"{t.Groups.Count} group(s), {t.Frequency}, reviewer {t.Reviewer}");
            return Results.Ok(t);
        }));
        manage.MapPut("/templates/{id:guid}", (Guid id, ReviewTemplateRequest r, HttpContext ctx, AccessReviewService s, IAuditLog audit) => Guarded(async () =>
        {
            var t = s.SaveTemplate(id, r);
            await Audit(audit, ctx, "review.template.update", t.Name, $"{t.Groups.Count} group(s), {t.Frequency}, reviewer {t.Reviewer}, auto-remove {t.AutoRemove}");
            return Results.Ok(t);
        }));
        manage.MapDelete("/templates/{id:guid}", (Guid id, HttpContext ctx, AccessReviewService s, IAuditLog audit) => Guarded(async () =>
        {
            s.DeleteTemplate(id);
            await Audit(audit, ctx, "review.template.delete", id.ToString());
            return Results.Ok();
        }));
        manage.MapPost("/templates/{id:guid}/start", (Guid id, HttpContext ctx, AccessReviewService s, CancellationToken ct) => Guarded(async () =>
        {
            s.RememberPortalUrl($"{ctx.Request.Scheme}://{ctx.Request.Host}/portal");
            return Results.Ok(AccessReviewService.Summarize(await s.StartAsync(id, Actor(ctx), ct)));
        }));
        manage.MapPost("/campaigns/{id:guid}/items/{itemId:guid}/decide", (Guid id, Guid itemId, ReviewDecision d, HttpContext ctx, AccessReviewService s, CancellationToken ct) =>
            Guarded(async () => Results.Ok(await s.DecideAsync(id, itemId, d, Actor(ctx), isIt: true, ct))));
        manage.MapPost("/campaigns/{id:guid}/items/{itemId:guid}/apply", (Guid id, Guid itemId, HttpContext ctx, AccessReviewService s, CancellationToken ct) =>
            Guarded(async () => Results.Ok(await s.ApplyAsync(id, itemId, Actor(ctx), ct))));
        manage.MapPost("/campaigns/{id:guid}/close", (Guid id, HttpContext ctx, AccessReviewService s, CancellationToken ct) =>
            Guarded(async () => Results.Ok(AccessReviewService.Summarize(await s.CloseAsync(id, Actor(ctx), ct)))));

        // ---------- reviewers in the employee portal ----------
        var me = app.MapGroup("/api/portal/reviews").RequireAuthorization(EmployeePolicy);
        me.MapGet("/", (HttpContext ctx, AccessReviewService s) => Results.Ok(s.AssignedTo(Actor(ctx)).Select(x => new
        {
            campaignId = x.Campaign.Id, campaign = x.Campaign.Name, dueUtc = x.Campaign.DueUtc,
            item = new { x.Item.Id, x.Item.GroupName, x.Item.MemberName, x.Item.MemberSam, x.Item.Decision, x.Item.Note, x.Item.Privileged },
        })));
        me.MapPost("/{campaignId:guid}/{itemId:guid}", (Guid campaignId, Guid itemId, ReviewDecision d, HttpContext ctx, AccessReviewService s, CancellationToken ct) =>
            Guarded(async () =>
            {
                var i = await s.DecideAsync(campaignId, itemId, d, Actor(ctx), isIt: false, ct);
                return Results.Ok(new { i.Id, i.Decision, i.Applied });
            }));
    }
}
