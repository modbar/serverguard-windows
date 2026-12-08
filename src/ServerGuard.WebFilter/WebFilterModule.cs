using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Core.WebFilter;
using ServerGuard.Infrastructure.Agents;

namespace ServerGuard.WebFilter;

public sealed record DomainsBody(IReadOnlyList<string> Domains);
public sealed record ModeBody(string Mode);
public sealed record UserRuleBody(string User, IReadOnlyList<string> Domains, int? Hours);
public sealed record ExceptionBody(string User, int Hours, string Reason);
public sealed record MyRequestBody(string Url, string Reason);

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
public static class WebFilterModule
{
    public const string EmployeePolicy = "WebFilterEmployee";

    public static IServiceCollection AddServerGuardWebFilter(this IServiceCollection services)
    {
        services.AddSingleton<WebFilterService>();
        // Employees use the request page with their normal Windows sign-in (no ServerGuard role, no MFA).
        services.AddAuthorization(o => o.AddPolicy(EmployeePolicy, p => p.RequireAuthenticatedUser()));
        return services;
    }

    public static IEndpointRouteBuilder MapServerGuardWebFilter(this IEndpointRouteBuilder app)
    {
        static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
        static string? Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString();
        static async Task<IResult> Audited(HttpContext ctx, IAuditLog audit, string action, string? target, Func<IResult> work, string? details = null)
        {
            try
            {
                var r = work();
                await audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, details, true, Ip(ctx)));
                return r;
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        }

        // ---- administrators (SuperAdmin)
        var g = app.MapGroup("/api/webfilter").RequireAuthorization(Policies.ManageDomain);
        g.MapGet("/", (WebFilterService s) =>
        {
            var settings = s.Settings();
            return Results.Ok(new { settings, serverHosts = WebFilterService.ServerHosts(), pending = s.Requests().Count(r => r.Status == "pending") });
        });
        g.MapPut("/mode", (ModeBody b, HttpContext ctx, WebFilterService s, IAuditLog audit) =>
            Audited(ctx, audit, "webfilter.mode", b.Mode, () => { s.SetMode(b.Mode); return Results.Ok(); }));
        g.MapPut("/all", (DomainsBody b, HttpContext ctx, WebFilterService s, IAuditLog audit) =>
            Audited(ctx, audit, "webfilter.allow-all.set", null, () => { s.SetAllowAll(b.Domains); return Results.Ok(s.Settings().AllowAll); },
                $"{b.Domains.Count} domains"));
        g.MapPost("/all/add", (DomainsBody b, HttpContext ctx, WebFilterService s, IAuditLog audit) =>
            Audited(ctx, audit, "webfilter.allow-all.add", null, () => Results.Ok(new { added = s.AddAllowAll(b.Domains) }), string.Join(", ", b.Domains.Take(20))));
        g.MapPut("/groups", (List<GroupRule> b, HttpContext ctx, WebFilterService s, IAuditLog audit) =>
            Audited(ctx, audit, "webfilter.groups.set", null, () => { s.SetGroups(b); return Results.Ok(s.Settings().Groups); }, $"{b.Count} groups"));
        g.MapPost("/users", (UserRuleBody b, HttpContext ctx, WebFilterService s, IAuditLog audit) =>
            Audited(ctx, audit, "webfilter.user.allow", b.User, () => { s.AllowForUser(b.User, b.Domains, b.Hours, Actor(ctx)); return Results.Ok(); },
                string.Join(", ", b.Domains) + (b.Hours > 0 ? $" for {b.Hours} h" : "")));
        g.MapDelete("/users", (string user, string domain, HttpContext ctx, WebFilterService s, IAuditLog audit) =>
            Audited(ctx, audit, "webfilter.user.remove", user, () => s.RemoveUserRule(user, domain) ? Results.Ok() : Results.NotFound(), domain));
        g.MapPost("/exceptions", (ExceptionBody b, HttpContext ctx, WebFilterService s, IAuditLog audit) =>
            Audited(ctx, audit, "webfilter.exception.add", b.User, () => { s.SetUnrestricted(b.User, b.Hours, b.Reason, Actor(ctx)); return Results.Ok(); },
                $"{b.Hours} h: {b.Reason}"));
        g.MapDelete("/exceptions", (string user, HttpContext ctx, WebFilterService s, IAuditLog audit) =>
            Audited(ctx, audit, "webfilter.exception.remove", user, () => s.RemoveUnrestricted(user) ? Results.Ok() : Results.NotFound()));
        g.MapGet("/requests", (WebFilterService s, string? status) =>
            Results.Ok(s.Requests().Where(r => status is null || r.Status == status).Take(500)));
        g.MapPost("/requests/{id:guid}/decide", async (Guid id, Decision d, HttpContext ctx, WebFilterService s, IAuditLog audit, CancellationToken ct) =>
        {
            try
            {
                var r = await s.DecideAsync(id, d, Actor(ctx), ct);
                await audit.AppendAsync(new AuditEvent(Actor(ctx), d.Approve ? "webfilter.request.approve" : "webfilter.request.deny", r.User,
                    $"{r.Domain} scope={r.Scope} hours={d.Hours} {d.Note}", true, Ip(ctx)), ct);
                return Results.Ok(r);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        });
        g.MapGet("/would-block", async (WebFilterService s, int? days, CancellationToken ct) => Results.Ok(await s.WouldBlockAsync(days ?? 7, ct)));
        g.MapGet("/effective", async (string user, WebFilterService s, CancellationToken ct) => Results.Ok(await s.EffectiveAsync(user, ct)));

        // ---- agents: the policy for the users signed in on that computer
        app.MapGet("/api/agent/webpolicy", async (HttpContext ctx, AgentRegistry reg, WebFilterService s, string? users, CancellationToken ct) =>
        {
            var id = Guid.TryParse(ctx.Request.Headers["X-Agent-Id"], out var gid) ? gid : Guid.Empty;
            var auth = ctx.Request.Headers.Authorization.ToString();
            if (reg.Authenticate(id, auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : null) is null) return Results.Unauthorized();
            return Results.Ok(await s.AgentPolicyAsync((users ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), ct));
        }).AllowAnonymous();

        // ---- employees: request page (Windows sign-in only)
        var me = app.MapGroup("/api/webfilter/me").RequireAuthorization(EmployeePolicy);
        me.MapGet("/", (HttpContext ctx, WebFilterService s) =>
        {
            var key = WebFilterService.UserKey(Actor(ctx));
            return Results.Ok(new { user = Actor(ctx), mode = s.Settings().Mode, requests = s.Requests().Where(r => r.User == key).Take(50) });
        });
        me.MapPost("/requests", async (MyRequestBody b, HttpContext ctx, WebFilterService s, IAuditLog audit) =>
        {
            try
            {
                var r = s.Request(Actor(ctx), Ip(ctx), b.Url, b.Reason);
                await audit.AppendAsync(new AuditEvent(Actor(ctx), "webfilter.request", r.Domain, r.Reason, true, Ip(ctx)));
                return Results.Ok(r);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });
        app.MapGet("/request", () => Results.Content(RequestPage.Html, "text/html; charset=utf-8")).RequireAuthorization(EmployeePolicy);
        app.MapGet("/request.js", () => Results.Content(RequestPage.Script, "text/javascript; charset=utf-8")).AllowAnonymous();
        return app;
    }
}
