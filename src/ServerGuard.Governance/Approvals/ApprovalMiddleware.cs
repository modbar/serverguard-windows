using Microsoft.AspNetCore.Http;
using ServerGuard.Core.Auditing;

namespace ServerGuard.Governance.Approvals;

/// <summary>
/// Runs after authentication and authorization (so only callers allowed to do the action get here) and before the
/// endpoint. A protected call without a valid approval is held and answered with 202.
/// </summary>
public sealed class ApprovalMiddleware(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext ctx, ApprovalService approvals, IAuditLog audit)
    {
        var method = ctx.Request.Method;
        var path = ctx.Request.Path.Value ?? "";
        if (HttpMethods.IsGet(method) || HttpMethods.IsHead(method) || HttpMethods.IsOptions(method)
            || !path.StartsWith("/api/", StringComparison.OrdinalIgnoreCase) || path.StartsWith("/api/agent/", StringComparison.OrdinalIgnoreCase)
            || ctx.User.Identity is not { IsAuthenticated: true } || !approvals.MayNeedApproval(method, path))
        {
            await next(ctx);
            return;
        }

        ctx.Request.EnableBuffering();
        string body;
        using (var reader = new StreamReader(ctx.Request.Body, leaveOpen: true)) body = await reader.ReadToEndAsync(ctx.RequestAborted);
        ctx.Request.Body.Position = 0;

        var rule = approvals.RuleFor(method, path, body);
        if (rule is null)
        {
            await next(ctx);
            return;
        }

        var user = ctx.User.Identity.Name ?? "?";
        var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "?";
        var query = ctx.Request.QueryString.Value;
        if (approvals.Settings().Skips(ctx.User.FindAll("sg:role" /* GovernanceModule.RoleClaim */).Select(c => c.Value)))
        {
            // Administrators have full control when the switch is on: no hold, but every such action is still on record.
            await audit.AppendAsync(new AuditEvent(user, "approval.skip", rule.Kind, ApprovalService.Summarize(rule.Kind, path, body), true, ip));
            await next(ctx);
            return;
        }
        if (Guid.TryParse(ctx.Request.Headers[ApprovalService.Header], out var id))
        {
            var error = approvals.Consume(id, rule.Kind, method, path, query, body, user);
            await audit.AppendAsync(new AuditEvent(user, "approval.use", rule.Kind, error ?? $"approval {id}", error is null, ip));
            if (error is not null)
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                await ctx.Response.WriteAsJsonAsync(new { error });
                return;
            }
            await next(ctx);
            return;
        }

        var reason = ctx.Request.Headers["X-Approval-Reason"].ToString();
        var a = approvals.Create(rule.Kind, method, path, query, body, user, null, reason.Length > 0 ? Uri.UnescapeDataString(reason) : null);
        await audit.AppendAsync(new AuditEvent(user, "approval.request", rule.Kind, a.Summary, true, ip));
        ctx.Response.StatusCode = StatusCodes.Status202Accepted;
        await ctx.Response.WriteAsJsonAsync(new { approvalRequired = true, approvalId = a.Id, kind = a.Kind });
    }
}
