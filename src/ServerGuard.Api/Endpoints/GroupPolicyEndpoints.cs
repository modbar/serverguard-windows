using ServerGuard.Core.Auditing;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Core.Security;

namespace ServerGuard.Api.Endpoints;

public static class GroupPolicyEndpoints
{
    public static RouteGroupBuilder MapGroupPolicyEndpoints(this RouteGroupBuilder api)
    {
        var gpo = api.MapGroup("/gpo");
        var view = gpo.MapGroup("").RequireAuthorization(Policies.ViewDirectory);
        var manage = gpo.MapGroup("").RequireAuthorization(Policies.ManageDomain);

        view.MapGet("/", (GpoService s, CancellationToken ct) => EndpointHelpers.Query(() => s.ListAsync(ct)));
        view.MapGet("/templates", () => Results.Ok(GpoTemplates.All.Select(t => new
        {
            t.Id, t.Category, t.Scope, t.Parameters,
            settings = t.Build(t.Parameters.ToDictionary(p => p.Key, p => p.Default.ToString() ?? "")),
        })));
        view.MapGet("/{id:guid}/report", async (Guid id, GpoService s, CancellationToken ct) =>
        {
            try
            {
                // Rendered inside a sandboxed iframe (no scripts) by the dashboard.
                return Results.Content(await s.ReportHtmlAsync(id, ct), "text/html; charset=utf-8");
            }
            catch (Core.Execution.PowerShellExecutionException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
        });
        view.MapGet("/password-policy", (GpoService s, CancellationToken ct) => EndpointHelpers.Query(() => s.GetPasswordPolicyAsync(ct)));

        manage.MapPost("/", (NewGpoRequest req, HttpContext ctx, GpoService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "gpo.create", req.Name, async () => (object?)new { id = await s.CreateAsync(req) },
                req.LinkTargetDn is null ? null : $"linked to {req.LinkTargetDn}"));
        manage.MapDelete("/{id:guid}", (Guid id, HttpContext ctx, GpoService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "gpo.delete", id.ToString(), () => s.DeleteAsync(id)));
        manage.MapPost("/{id:guid}/links", (Guid id, LinkRequest req, HttpContext ctx, GpoService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "gpo.link", id.ToString(), () => s.LinkAsync(id, req), req.TargetDn));
        manage.MapPut("/{id:guid}/links", (Guid id, LinkRequest req, HttpContext ctx, GpoService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "gpo.link.update", id.ToString(), () => s.SetLinkAsync(id, req),
                $"{req.TargetDn} enabled={req.Enabled} enforced={req.Enforced}"));
        manage.MapDelete("/{id:guid}/links", (Guid id, string target, HttpContext ctx, GpoService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "gpo.unlink", id.ToString(), () => s.UnlinkAsync(id, target), target));
        manage.MapPost("/templates/apply", (ApplyTemplateRequest req, HttpContext ctx, GpoService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "gpo.template.apply", req.TemplateId, async () => (object?)await s.ApplyTemplateAsync(req),
                $"{req.GpoName ?? req.ExistingGpoId?.ToString()} -> {req.LinkTargetDn ?? "(not linked)"}"));
        manage.MapPut("/password-policy", (PasswordPolicy p, HttpContext ctx, GpoService s, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "gpo.password-policy.update", "Default Domain Policy", () => s.SetPasswordPolicyAsync(p),
                $"min={p.MinPasswordLength} complex={p.ComplexityEnabled} lockout={p.LockoutThreshold}"));
        return api;
    }
}
