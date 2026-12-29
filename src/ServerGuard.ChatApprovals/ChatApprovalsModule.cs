using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Core.Software;
using ServerGuard.Governance;
using ServerGuard.Governance.Approvals;
using ServerGuard.Governance.Privileged;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.ChatApprovals;

public sealed record ChatSettingsView(ChatApprovalSettings Settings, bool BotConfigured, IReadOnlyList<ChatLinkView> Links);

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class ChatApprovalsModule
{
    public static IServiceCollection AddServerGuardChatApprovals(this IServiceCollection services)
    {
        services.AddSingleton<ITelegramApi, TelegramApi>();
        services.AddSingleton<ITeamsApi, TeamsApi>();
        services.AddSingleton<IThreatActions, ThreatChatActions>();
        services.AddSingleton(sp => new ChatApprovalService(
            sp.GetRequiredService<ApprovalService>(), sp.GetRequiredService<Notifier>(), sp.GetRequiredService<SecretBox>(),
            sp.GetRequiredService<IMfaStore>(), sp.GetRequiredService<IAuditLog>(), sp.GetRequiredService<ITelegramApi>(),
            sp.GetRequiredService<ITeamsApi>(), sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<ChatApprovalService>>(),
            async (a, approve, user, roles, note, ct) =>
            {
                // Just-in-time admin rights are carried out by the privileged-access service itself.
                var p = sp.GetRequiredService<PrivilegedAccessService>();
                var e = p.Elevations().FirstOrDefault(x => x.ApprovalId == a.Id) ?? throw new KeyNotFoundException("Request not found.");
                await p.DecideAsync(e.Id, approve, user, roles, note, ct);
            },
            sp.GetRequiredService<AlertService>(), sp.GetRequiredService<IThreatActions>(),
            () => sp.GetService<IInstallCodeChat>()));
        services.AddSingleton<IChatMessenger>(sp => sp.GetRequiredService<ChatApprovalService>());
        services.AddHostedService<ChatApprovalWorker>();
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";
    private static string[] Roles(HttpContext c) => [.. c.User.FindAll(GovernanceModule.RoleClaim).Select(x => x.Value).Distinct()];

    private static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { return Results.BadRequest(new { error = ex.Message }); }
    }

    public static IEndpointRouteBuilder MapServerGuardChatApprovals(this IEndpointRouteBuilder app)
    {
        // Every ServerGuard user: their own Telegram link (approvers get requests, requesters get the answer).
        var me = app.MapGroup("/api/chat-approvals/me").RequireAuthorization(Policies.ViewDashboard);
        me.MapGet("/", (HttpContext ctx, ChatApprovalService s, CancellationToken ct) => Guarded(async () =>
            Results.Ok(await s.MineAsync(Actor(ctx), Roles(ctx), ct))));
        me.MapPost("/link", (HttpContext ctx, ChatApprovalService s, CancellationToken ct) => Guarded(async () =>
            Results.Ok(await s.NewCodeAsync(Actor(ctx), Roles(ctx), ct))));
        me.MapDelete("/link", (HttpContext ctx, ChatApprovalService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            if (await s.UnlinkAsync(Actor(ctx), ct)) await audit.AppendAsync(new AuditEvent(Actor(ctx), "approval.telegram.unlink", Actor(ctx), null, true, Ip(ctx)));
            return Results.NoContent();
        }));

        var admin = app.MapGroup("/api/chat-approvals").RequireAuthorization(Policies.ManageDomain);
        admin.MapGet("/settings", (ChatApprovalService s, Notifier n) =>
            Results.Ok(new ChatSettingsView(s.MaskedSettings(), !string.IsNullOrWhiteSpace(n.Load().Telegram?.BotToken), s.AllLinks())));
        admin.MapPut("/settings", (ChatApprovalSettings req, HttpContext ctx, ChatApprovalService s, IAuditLog audit) => Guarded(async () =>
        {
            var v = s.SaveSettings(req);
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "approval.chat.settings", $"telegram={v.Telegram}; teams={v.Teams}",
                $"code={v.RequireCode}; linkDays={v.LinkDays}; url={v.PublicUrl}; notifyRequester={v.NotifyRequester}", true, Ip(ctx)));
            return Results.Ok(v);
        }));
        admin.MapDelete("/links", (string user, HttpContext ctx, ChatApprovalService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            if (!await s.UnlinkAsync(user, ct)) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "approval.telegram.unlink", user, "by an administrator", true, Ip(ctx)));
            return Results.NoContent();
        }));
        admin.MapPost("/test", (HttpContext ctx, ChatApprovalService s, CancellationToken ct) => Guarded(async () => Results.Ok(await s.TestAsync(Actor(ctx), ct))));
        return app;
    }
}
