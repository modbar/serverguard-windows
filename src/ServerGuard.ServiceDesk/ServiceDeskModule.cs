using System.Collections.Concurrent;
using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Governance;
using ServerGuard.Governance.Requests;

namespace ServerGuard.ServiceDesk;

/// <summary>What an employee sees of an article.</summary>
public sealed record EmployeeArticle(Guid Id, int Number, string Title, string Category, string Snippet, DateTimeOffset UpdatedUtc, string? Body = null);

public sealed record ArticleFeedback(bool Helpful, bool Solved);

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class ServiceDeskModule
{
    public static IServiceCollection AddServerGuardServiceDesk(this IServiceCollection services)
    {
        services.AddSingleton<SlaService>();
        services.AddSingleton<KnowledgeBaseService>();
        services.AddHostedService<SlaWorker>();
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";

    private static Task Audit(IAuditLog audit, HttpContext ctx, string action, string target, string? detail = null) =>
        audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, detail, true, Ip(ctx)));

    private static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status403Forbidden); }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { return Results.BadRequest(new { error = ex.Message }); }
    }

    public static string Snippet(string body, int max = 220)
    {
        var flat = string.Join(' ', body.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        return flat.Length <= max ? flat : flat[..max].TrimEnd() + "…";
    }

    private static EmployeeArticle ForEmployee(Article a, bool body = false) =>
        new(a.Id, a.Number, a.Title, a.Category, Snippet(a.Body), a.UpdatedUtc, body ? a.Body : null);

    /// <summary>One vote per employee and article while the service runs (stops a button being clicked many times).</summary>
    private static readonly ConcurrentDictionary<string, byte> Voted = new(StringComparer.OrdinalIgnoreCase);

    public static IEndpointRouteBuilder MapServerGuardServiceDesk(this IEndpointRouteBuilder app)
    {
        // ---------- SLA ----------
        var sla = app.MapGroup("/api/servicedesk/sla").RequireAuthorization(Policies.ResetPasswords);
        sla.MapGet("/", (int? days, SlaService s) => Results.Ok(s.Overview(days ?? 30)));
        sla.MapPut("/settings", (SlaSettings req, HttpContext ctx, SlaService s, IAuditLog audit) => Guarded(async () =>
        {
            var v = s.Save(req);
            await Audit(audit, ctx, "sla.settings", v.Enabled ? "on" : "off",
                string.Join("; ", v.Targets.Select(t => $"{t.Key}={t.Value.ResponseMinutes}/{t.Value.ResolveMinutes}{(t.Value.AroundTheClock ? " 24x7" : "")}")) +
                $"; hours={string.Join(',', v.Hours.Days.Select(d => (int)d))} {v.Hours.Start}-{v.Hours.End}; holidays={v.Hours.Holidays?.Count ?? 0}; warn={v.WarnPercent}%; escalate={v.EscalateTo}");
            return Results.Ok(v);
        })).RequireAuthorization(Policies.ManageDirectory);

        // ---------- knowledge base (IT) ----------
        var kb = app.MapGroup("/api/kb").RequireAuthorization(Policies.ResetPasswords);
        kb.MapGet("/", (string? q, KnowledgeBaseService k) => Results.Ok(string.IsNullOrWhiteSpace(q)
            ? k.All().Select(a => new ArticleHit(a, 0)).ToList()
            : k.Search(q, employee: false, max: 200)));
        kb.MapGet("/{id:guid}", (Guid id, KnowledgeBaseService k) => Guarded(() => Task.FromResult(Results.Ok(k.Get(id)))));
        kb.MapPost("/", (ArticleRequest req, HttpContext ctx, KnowledgeBaseService k, IAuditLog audit) => Guarded(async () =>
        {
            var a = k.Save(null, req, Actor(ctx));
            await Audit(audit, ctx, "kb.create", $"#{a.Number} {a.Title}", $"{a.Audience}; published={a.Published}{(a.FromTicket is { } n ? $"; from ticket #{n}" : "")}");
            return Results.Ok(a);
        }));
        kb.MapPut("/{id:guid}", (Guid id, ArticleRequest req, HttpContext ctx, KnowledgeBaseService k, IAuditLog audit) => Guarded(async () =>
        {
            var a = k.Save(id, req, Actor(ctx));
            await Audit(audit, ctx, "kb.update", $"#{a.Number} {a.Title}", $"{a.Audience}; published={a.Published}");
            return Results.Ok(a);
        }));
        kb.MapDelete("/{id:guid}", (Guid id, HttpContext ctx, KnowledgeBaseService k, IAuditLog audit) => Guarded(async () =>
        {
            var a = k.Get(id);
            k.Delete(id);
            await Audit(audit, ctx, "kb.delete", $"#{a.Number} {a.Title}");
            return Results.Ok();
        }));
        kb.MapGet("/suggest/{ticket:guid}", (Guid ticket, KnowledgeBaseService k, HelpdeskService h) =>
            Guarded(() => Task.FromResult(Results.Ok(k.SuggestFor(h.Get(ticket))))));
        kb.MapGet("/recurring", (int? days, KnowledgeBaseService k, HelpdeskService h) => Results.Ok(k.Recurring(h.All(), Math.Clamp(days ?? 60, 7, 365))));
        // Answers the employee with the article (a normal reply on the ticket; the ticket then waits on the employee).
        kb.MapPost("/{id:guid}/send/{ticket:guid}", (Guid id, Guid ticket, HttpContext ctx, KnowledgeBaseService k, HelpdeskService h, IAuditLog audit) => Guarded(async () =>
        {
            var a = k.Get(id);
            if (!KnowledgeBaseService.ForEmployees(a)) throw new InvalidOperationException("Only published articles for everyone can be sent to an employee.");
            var t = h.Update(ticket, new TicketUpdate(TicketStatus.Waiting, null, null, $"{a.Title}\n\n{a.Body}\n\n(#{a.Number})"), Actor(ctx), isIt: true);
            k.Sent(id);
            await Audit(audit, ctx, "kb.send", $"#{a.Number} {a.Title}", $"ticket #{t.Number}");
            return Results.Ok(t);
        }));

        // ---------- knowledge base (employee portal) ----------
        var portal = app.MapGroup("/api/portal/kb").RequireAuthorization(GovernanceModule.EmployeePolicy);
        portal.MapGet("/", (string? q, KnowledgeBaseService k) =>
            Results.Ok(k.Search(q, employee: true, max: string.IsNullOrWhiteSpace(q) ? 30 : 10).Select(h => ForEmployee(h.Article))));
        portal.MapGet("/{id:guid}", (Guid id, KnowledgeBaseService k) => Guarded(() =>
        {
            var a = k.Get(id);
            if (!KnowledgeBaseService.ForEmployees(a)) throw new KeyNotFoundException("Article not found.");
            return Task.FromResult(Results.Ok(ForEmployee(k.Viewed(id), body: true)));
        }));
        portal.MapPost("/{id:guid}/feedback", (Guid id, ArticleFeedback f, HttpContext ctx, KnowledgeBaseService k) => Guarded(() =>
        {
            if (!KnowledgeBaseService.ForEmployees(k.Get(id))) throw new KeyNotFoundException("Article not found.");
            if (Voted.TryAdd($"{Actor(ctx)}|{id}", 0)) k.Feedback(id, f.Helpful || f.Solved, f.Solved);
            return Task.FromResult(Results.Ok());
        }));
        return app;
    }
}
