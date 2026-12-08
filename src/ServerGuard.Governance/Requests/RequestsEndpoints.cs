using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Governance.Approvals;
using ServerGuard.Governance.Requests;
using ServerGuard.Infrastructure.Agents;

namespace ServerGuard.Governance;

public static partial class GovernanceModule
{
    /// <summary>Any signed-in domain user (the employee portal).</summary>
    public const string EmployeePolicy = "GovernanceEmployee";

    private static void AddRequests(IServiceCollection services)
    {
        services.AddSingleton<RequestService>();
        services.AddSingleton<HelpdeskService>();
        services.AddAuthorization(o => o.AddPolicy(EmployeePolicy, p => p.RequireAuthenticatedUser()));
    }

    private sealed record TicketMessage(string Text);

    private static void MapRequests(IEndpointRouteBuilder app)
    {
        // ---------- employee portal ----------
        app.MapGet("/portal", () => Results.Content(PortalPage.Html, "text/html; charset=utf-8")).RequireAuthorization(EmployeePolicy);
        app.MapGet("/portal.js", () => Results.Content(PortalPage.Script, "text/javascript; charset=utf-8")).AllowAnonymous();

        var me = app.MapGroup("/api/portal").RequireAuthorization(EmployeePolicy);
        me.MapGet("/me", (HttpContext ctx, RequestService r, HelpdeskService h, Reviews.AccessReviewService reviews) =>
        {
            var user = ApprovalService.Bare(Actor(ctx));
            var isManager = r.All().Any(x => x.Manager is not null && ApprovalService.SameUser(x.Manager, user));
            return Results.Ok(new { user = Actor(ctx), computer = h.GuessComputer(user, ctx.Connection.RemoteIpAddress), computers = r.ComputersOf(user), isManager,
                reviews = reviews.AssignedTo(user).Count(x => x.Item.Decision == Reviews.ReviewDecisions.Pending) });
        });
        me.MapGet("/catalog", (RequestService r) => Results.Ok(r.Items().Where(i => i.Enabled)
            .Select(i => new { i.Id, i.Kind, i.Name, i.Description, i.Category }).OrderBy(i => i.Category).ThenBy(i => i.Name)));
        me.MapPost("/requests", (NewEmployeeRequest req, HttpContext ctx, RequestService r, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var x = await r.CreateAsync(req, Actor(ctx), ct);
            await Audit(audit, ctx, "request.create", $"#{x.Number} {x.Title}", $"{x.Status}{(x.Computer is null ? "" : "; " + x.Computer)}");
            return Results.Ok(x);
        }));
        me.MapPost("/requests/{id:guid}/cancel", (Guid id, HttpContext ctx, RequestService r, CancellationToken ct) => Guarded(async () => Results.Ok(await r.CancelAsync(id, Actor(ctx), ct))));
        me.MapGet("/mine", (HttpContext ctx, RequestService r, HelpdeskService h) =>
        {
            var user = Actor(ctx);
            return Results.Ok(new
            {
                requests = r.All().Where(x => ApprovalService.SameUser(x.User, user)).Take(100),
                tickets = h.All().Where(t => ApprovalService.SameUser(t.User, user)).Take(100).Select(HelpdeskService.ForEmployee),
            });
        });
        me.MapPost("/tickets", (NewTicket req, HttpContext ctx, HelpdeskService h, IAuditLog audit) => Guarded(async () =>
        {
            var t = h.Create(req, Actor(ctx), ctx.Connection.RemoteIpAddress);
            await Audit(audit, ctx, "ticket.create", $"#{t.Number} {t.Subject}", t.Computer);
            return Results.Ok(HelpdeskService.ForEmployee(t));
        })).WithMetadata(new RequestSizeLimitAttributeShim(5 * 1024 * 1024));
        me.MapPost("/tickets/{id:guid}", (Guid id, TicketUpdate u, HttpContext ctx, HelpdeskService h) =>
            Guarded(() => Task.FromResult(Results.Ok(HelpdeskService.ForEmployee(h.Update(id, u with { Internal = false }, Actor(ctx), isIt: false))))));
        // Manager approvals (the manager is read from the employee's AD "manager" attribute).
        me.MapGet("/approvals", (HttpContext ctx, RequestService r) => Results.Ok(r.All()
            .Where(x => x.Status == RequestStatus.PendingManager && x.Manager is not null && ApprovalService.SameUser(x.Manager, Actor(ctx)))));
        me.MapPost("/approvals/{id:guid}", (Guid id, RequestDecision d, HttpContext ctx, RequestService r, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var x = await r.DecideAsync(id, d, Actor(ctx), isIt: false, ct);
            await Audit(audit, ctx, d.Approve ? "request.approve" : "request.reject", $"#{x.Number} {x.Title}", $"manager; {x.Status}");
            return Results.Ok(x);
        }));

        // ---------- IT side: requests ----------
        var rq = app.MapGroup("/api/requests").RequireAuthorization(Policies.ResetPasswords);
        rq.MapGet("/", (RequestService r) => Results.Ok(new { items = r.Items(), requests = r.All().Take(1000) }));
        var rqManage = rq.MapGroup("").RequireAuthorization(Policies.ManageDirectory);
        rqManage.MapPost("/items", (NewRequestItem req, HttpContext ctx, RequestService r, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var i = await r.SaveItemAsync(null, req, ct);
            await Audit(audit, ctx, "request.item.add", i.Name, $"{i.Kind}; {i.Approval}; {i.GroupDn ?? i.PackageId?.ToString()}");
            return Results.Ok(i);
        }));
        rqManage.MapPut("/items/{id:guid}", (Guid id, NewRequestItem req, HttpContext ctx, RequestService r, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var i = await r.SaveItemAsync(id, req, ct);
            await Audit(audit, ctx, "request.item.update", i.Name, $"{i.Kind}; {i.Approval}; enabled={i.Enabled}");
            return Results.Ok(i);
        }));
        rqManage.MapDelete("/items/{id:guid}", async (Guid id, HttpContext ctx, RequestService r, IAuditLog audit, CancellationToken ct) =>
        {
            if (!await r.DeleteItemAsync(id, ct)) return Results.NotFound();
            await Audit(audit, ctx, "request.item.delete", id.ToString());
            return Results.Ok();
        });
        rqManage.MapPost("/{id:guid}/decide", (Guid id, RequestDecision d, HttpContext ctx, RequestService r, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var x = await r.DecideAsync(id, d, Actor(ctx), isIt: true, ct);
            await Audit(audit, ctx, d.Approve ? "request.approve" : "request.reject", $"#{x.Number} {x.Title}", $"IT; {x.Status}; {x.Result}", x.Status != RequestStatus.Failed);
            return Results.Ok(x);
        }));
        rqManage.MapPost("/{id:guid}/complete", (Guid id, RequestDecision d, HttpContext ctx, RequestService r, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var x = await r.CompleteAsync(id, Actor(ctx), d.Note, ct);
            await Audit(audit, ctx, "request.complete", $"#{x.Number} {x.Title}", x.Result, x.Status == RequestStatus.Done);
            return Results.Ok(x);
        }));

        // ---------- IT side: helpdesk ----------
        var hd = app.MapGroup("/api/helpdesk").RequireAuthorization(Policies.ResetPasswords);
        hd.MapGet("/", (HelpdeskService h) => Results.Ok(h.All().Take(2000)));
        hd.MapPost("/{id:guid}", (Guid id, TicketUpdate u, HttpContext ctx, HelpdeskService h, IAuditLog audit) => Guarded(async () =>
        {
            var t = h.Update(id, u, Actor(ctx), isIt: true);
            await Audit(audit, ctx, "ticket.update", $"#{t.Number}", $"status={t.Status}; priority={t.Priority}; assigned={t.AssignedTo}{(u.Comment is { Length: > 0 } ? "; reply" : "")}");
            return Results.Ok(t);
        }));
        hd.MapGet("/{id:guid}/screenshot", (Guid id, HelpdeskService h) =>
            h.Screenshot(id) is { } s ? Results.File(s.Bytes, s.Type) : Results.NotFound());
        hd.MapGet("/{id:guid}/rdp", (Guid id, HelpdeskService h) => Guarded(() =>
        {
            var t = h.Get(id);
            if (t.Computer is null) throw new ArgumentException("This ticket has no computer.");
            return Task.FromResult(Results.File(System.Text.Encoding.UTF8.GetBytes(HelpdeskService.RdpFile(t.Computer)), "application/x-rdp", $"{t.Computer}.rdp"));
        }));
        // Pops up a message on the employee's PC (through its agent), e.g. "IT is connecting now, accept the Quick Assist request".
        hd.MapPost("/{id:guid}/message", (Guid id, TicketMessage m, HttpContext ctx, HelpdeskService h, AgentRegistry agents, IAuditLog audit) => Guarded(async () =>
        {
            var t = h.Get(id);
            var text = m.Text?.Trim() ?? "";
            if (text.Length is < 1 or > 500) throw new ArgumentException("Write the message (up to 500 characters).");
            var a = agents.List().FirstOrDefault(x => x.MachineName.Equals(t.Computer, StringComparison.OrdinalIgnoreCase))
                    ?? throw new InvalidOperationException("The ticket's computer has no ServerGuard agent.");
            agents.Queue(a.Id, AgentCommandTypes.Message, text, Actor(ctx));
            await Audit(audit, ctx, "ticket.message", $"#{t.Number} {t.Computer}", text);
            return Results.Ok(new { online = a.Online });
        }));
    }

    /// <summary>Raises the body size limit for the screenshot upload.</summary>
    private sealed class RequestSizeLimitAttributeShim(long bytes) : Microsoft.AspNetCore.Http.Metadata.IRequestSizeLimitMetadata
    {
        public long? MaxRequestBodySize => bytes;
    }
}
