using System.Runtime.Versioning;
using ServerGuard.Api.Activity;
using ServerGuard.Api.Auth;
using ServerGuard.Core.Activity;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Activity;

namespace ServerGuard.Api.Endpoints;

/// <summary>Employee activity: SuperAdmin only, and every search is written to the audit log (who looked at whom).</summary>
public static class ActivityEndpoints
{
    public static RouteGroupBuilder MapActivityEndpoints(this RouteGroupBuilder api)
    {
        var g = api.MapGroup("/activity").RequireAuthorization(Policies.ViewActivity);

        g.MapGet("/", async (HttpContext ctx, ActivityStore store, IAuditLog audit,
            DateTimeOffset? from, DateTimeOffset? to, string? kind, string? machine, string? user, string? q, int? limit) =>
        {
            var now = DateTimeOffset.UtcNow;
            var query = new ActivityQuery(from ?? now.AddDays(-1), to ?? now, string.IsNullOrWhiteSpace(kind) ? null : kind,
                Clean(machine), Clean(user), Clean(q), limit ?? 500);
            if (query.Kind is not null && !ActivityKinds.All.Contains(query.Kind)) return Results.BadRequest(new { error = "Unknown kind." });
            var items = store.Query(query);
            var filter = string.Join(", ", new[] { $"from {query.From:u}", $"to {query.To:u}", P("kind", query.Kind), P("machine", query.Machine), P("user", query.User), P("text", query.Text) }
                .Where(x => x is not null));
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "activity.view", query.User ?? query.Machine, filter, true, AuthEndpoints.Ip(ctx)));
            return Results.Ok(items);
        });

        g.MapGet("/status", (ActivityStore store, IServiceProvider sp) =>
        {
            var (days, bytes, oldest) = store.Usage();
            object? server = null;
            string? monitorError = null;
            DateTimeOffset? lastPoll = null;
            if (OperatingSystem.IsWindows()) (server, monitorError, lastPoll) = ServerStatus(sp);
            return Results.Ok(new { settings = store.Settings(), usage = new { days, bytes, oldest }, server, monitorError, lastPoll });
        });

        g.MapPut("/settings", async (ActivitySettings s, HttpContext ctx, ActivityStore store, IAuditLog audit) =>
        {
            var before = store.Settings();
            try { store.Save(s); }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            var detail = $"enabled={s.Enabled} web={s.Web} downloads={s.Downloads} recent={s.RecentFiles} folders={s.FolderChanges} dns={s.Dns} shares={s.ShareAccess} retention={s.RetentionDays}d";
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), before.Enabled != s.Enabled ? (s.Enabled ? "activity.enable" : "activity.disable") : "activity.settings",
                null, detail, true, AuthEndpoints.Ip(ctx)));
            return Results.Ok(s);
        });

        g.MapPost("/setup/{source}", async (string source, bool? enable, HttpContext ctx, IServiceProvider sp, IAuditLog audit, CancellationToken ct) =>
        {
            if (!OperatingSystem.IsWindows()) return Results.BadRequest(new { error = "Windows only." });
            var on = enable ?? true;
            try
            {
                var output = await Setup(sp, source, on, ct);
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), $"activity.setup.{source}", on ? "enable" : "disable", output, true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(new { output });
            }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or UnauthorizedAccessException
                                         or System.Diagnostics.Eventing.Reader.EventLogException or System.ComponentModel.Win32Exception)
            {
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), $"activity.setup.{source}", on ? "enable" : "disable", ex.Message, false, AuthEndpoints.Ip(ctx)), ct);
                return Results.BadRequest(new { error = ex.Message });
            }
        });

        return api;
    }

    [SupportedOSPlatform("windows")]
    private static (object Server, string? Error, DateTimeOffset? LastPoll) ServerStatus(IServiceProvider sp)
    {
        var collectors = sp.GetRequiredService<ServerActivityCollectors>();
        var monitor = sp.GetService<ActivityMonitor>();
        return (collectors.Status(), monitor?.LastError, monitor?.LastPoll);
    }

    [SupportedOSPlatform("windows")]
    private static async Task<string> Setup(IServiceProvider sp, string source, bool on, CancellationToken ct)
    {
        var c = sp.GetRequiredService<ServerActivityCollectors>();
        switch (source)
        {
            case "shares":
                if (!on && sp.GetRequiredService<ServerGuard.Infrastructure.Security.CanaryService>().List().Count > 0)
                    throw new ArgumentException("The ransomware decoy files need share auditing to show who opened them. Remove the decoys first (Security > Ransomware).");
                return on ? await c.EnableShareAuditAsync(ct) : await c.DisableShareAuditAsync(ct);
            case "dns":
                var r = on ? await c.EnableDnsLoggingAsync(ct) : await c.DisableDnsLoggingAsync(ct);
                if (!r.Success) throw new InvalidOperationException(string.Join("; ", r.Errors));
                return on ? $"DNS query logging to {c.DnsLogPath}" : "DNS query logging disabled";
            default:
                throw new ArgumentException($"Unknown source '{source}'.");
        }
    }

    private static string? Clean(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim()[..Math.Min(200, s.Trim().Length)];
    private static string? P(string name, string? v) => v is null ? null : $"{name}={v}";
}
