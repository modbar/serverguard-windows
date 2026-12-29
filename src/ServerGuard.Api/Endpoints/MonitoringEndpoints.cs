using System.Threading.RateLimiting;
using ServerGuard.Api.Auth;
using ServerGuard.Api.Hosting;
using ServerGuard.Api.Monitoring;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Activity;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Api.Endpoints;

public static class MonitoringEndpoints
{
    public sealed record CommandRequest(string Type, string? Argument);

    public static IServiceCollection AddAgentRateLimits(this IServiceCollection services) =>
        services.Configure<Microsoft.AspNetCore.RateLimiting.RateLimiterOptions>(o =>
            o.AddPolicy("enroll", ctx => RateLimitPartition.GetFixedWindowLimiter(ctx.Connection.RemoteIpAddress?.ToString() ?? "?",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(10) })));

    public static WebApplication MapAgentEndpoints(this WebApplication app)
    {
        // ---- Called by agents (not Windows-authenticated; protected by enrollment key / per-agent secret)
        var agentApi = app.MapGroup("/api/agent").AllowAnonymous();
        agentApi.MapPost("/enroll", async (EnrollRequest req, HttpContext ctx, AgentRegistry reg, IAuditLog audit) =>
        {
            var ip = ctx.Connection.RemoteIpAddress?.ToString();
            var res = reg.Enroll(req, ip);
            await audit.AppendAsync(new AuditEvent($"agent:{req.MachineName}", "agent.enroll", req.MachineName, res is null ? "invalid enrollment key" : null, res is not null, ip));
            return res is null ? Results.Json(new { error = "Invalid enrollment key." }, statusCode: 403) : Results.Ok(res);
        }).RequireRateLimiting("enroll");

        agentApi.MapPost("/report", (AgentReport report, HttpContext ctx, AgentRegistry reg, ActivityStore activity, ILoggerFactory logs) =>
        {
            var id = Guid.TryParse(ctx.Request.Headers["X-Agent-Id"], out var g) ? g : Guid.Empty;
            var auth = ctx.Request.Headers.Authorization.ToString();
            var agent = reg.Authenticate(id, auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : null);
            if (agent is null) return Results.Unauthorized();
            var ip = ctx.Connection.RemoteIpAddress?.ToString();
            var response = reg.Accept(agent, report, ip);
            var settings = activity.Settings();
            // Activity is stored only while collection is enabled (an agent may still hold a queue from before it was turned off).
            if (settings.Enabled && report.Activity is { Count: > 0 } events)
                activity.Append(events.Take(5000).Select(e => e with { Machine = agent.MachineName, Ip = ip }));
            if (report.ActivityDropped > 0)
                logs.CreateLogger("ServerGuard.Activity").LogWarning("{Machine} dropped {Count} activity records (queue overflow)", agent.MachineName, report.ActivityDropped);
            return Results.Ok(response with { Activity = settings.AgentPolicy() });
        });

        // Results sent by the agent right after it ran a command (older agents only send them with the next report).
        agentApi.MapPost("/results", (List<CommandResult> results, HttpContext ctx, AgentRegistry reg) =>
        {
            var id = Guid.TryParse(ctx.Request.Headers["X-Agent-Id"], out var g) ? g : Guid.Empty;
            var auth = ctx.Request.Headers.Authorization.ToString();
            var agent = reg.Authenticate(id, auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : null);
            if (agent is null) return Results.Unauthorized();
            return Results.Ok(new { accepted = reg.AcceptResults(agent, results) });
        });

        // The agent's last message when its service stops (agent 1.23+): tells a shutdown from someone stopping it.
        agentApi.MapPost("/goodbye", (AgentGoodbye req, HttpContext ctx, AgentRegistry reg) =>
        {
            var id = Guid.TryParse(ctx.Request.Headers["X-Agent-Id"], out var g) ? g : Guid.Empty;
            var auth = ctx.Request.Headers.Authorization.ToString();
            var agent = reg.Authenticate(id, auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : null);
            if (agent is null) return Results.Unauthorized();
            if (!GoodbyeReasons.Valid(req.Reason)) return Results.BadRequest();
            reg.Goodbye(agent, req.Reason);
            return Results.Ok();
        });

        // The agent EXE is public (it contains no secret); computers can fetch it from a GPO startup script.
        app.MapGet("/agent/ServerGuard.Agent.exe", () =>
        {
            var path = Path.Combine(AppPaths.InstallDirectory, "agent", "ServerGuard.Agent.exe");
            return File.Exists(path) ? Results.File(path, "application/octet-stream", "ServerGuard.Agent.exe") : Results.NotFound();
        }).AllowAnonymous();
        return app;
    }

    public static RouteGroupBuilder MapMonitoringEndpoints(this RouteGroupBuilder api)
    {
        // ---- Devices (agents)
        var agents = api.MapGroup("/agents");
        agents.MapGet("/", (AgentRegistry reg) => Results.Ok(reg.List())).RequireAuthorization(Policies.ViewDashboard);
        agents.MapGet("/{id:guid}", (Guid id, AgentRegistry reg) => reg.Get(id) is { } a
            ? Results.Ok(new { summary = reg.Summarize(a), report = a.Last, software = a.Software, a.SoftwareUpdatedUtc, history = reg.History(id), commands = reg.Commands(a), a.EnrolledUtc,
                actions = reg.Actions(a) })
            : Results.NotFound()).RequireAuthorization(Policies.ViewDashboard);
        // What agents may do on their own about slow computers.
        agents.MapGet("/performance-settings", (AgentRegistry reg) => Results.Ok(reg.Performance())).RequireAuthorization(Policies.ViewDashboard);
        agents.MapPut("/performance-settings", async (PerformancePolicy req, HttpContext ctx, AgentRegistry reg, IAuditLog audit) =>
        {
            var saved = reg.SavePerformance(req);
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "agent.performance.settings", null,
                $"lower={saved.LowerPriority} cpu={saved.CpuPercent}% {saved.Minutes}min mem={saved.MemoryPercent}% clean={saved.CleanTemp} free<{saved.FreePercent}% age={saved.TempAgeDays}d nevertouch={saved.NeverTouch?.Count ?? 0}",
                true, AuthEndpoints.Ip(ctx)));
            return Results.Ok(saved);
        }).RequireAuthorization(Policies.ManageDirectory);
        agents.MapPost("/{id:guid}/commands", async (Guid id, CommandRequest req, HttpContext ctx, AgentRegistry reg, IAuditLog audit) =>
        {
            var user = ctx.User.UserName();
            if (req.Type == AgentCommandTypes.Isolate) return Results.BadRequest(new { error = "Use the Isolate device button (POST /isolate)." });
            if (!Core.Join.ResetJoinRules.AllowedOnGenericEndpoint(req.Type)) return Results.BadRequest(new { error = "Use Reset and join on the device page." });
            try
            {
                var cmd = reg.Queue(id, req.Type, req.Argument, user);
                await audit.AppendAsync(new AuditEvent(user, $"agent.command.{req.Type}", reg.Get(id)?.MachineName, req.Argument, true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(cmd);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        }).RequireAuthorization(Policies.ManageDirectory);
        // Isolation: the device keeps only the ServerGuard servers (this one on every address, and the standbys); the agent adds its DNS/DHCP.
        agents.MapPost("/{id:guid}/isolate", async (Guid id, HttpContext ctx, AgentRegistry reg, IAuditLog audit, CancellationToken ct) =>
        {
            var user = ctx.User.UserName();
            try
            {
                var (cmd, allowed) = await Isolation.QueueAsync(reg, id, user, ct);
                await audit.AppendAsync(new AuditEvent(user, "agent.isolate", reg.Get(id)?.MachineName, string.Join(", ", allowed), true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(cmd);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        }).RequireAuthorization(Policies.ManageDirectory);
        agents.MapPost("/{id:guid}/unisolate", async (Guid id, HttpContext ctx, AgentRegistry reg, IAuditLog audit, CancellationToken ct) =>
        {
            var user = ctx.User.UserName();
            try
            {
                var cmd = reg.Queue(id, AgentCommandTypes.Unisolate, null, user);
                await audit.AppendAsync(new AuditEvent(user, "agent.unisolate", reg.Get(id)?.MachineName, null, true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(cmd);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        }).RequireAuthorization(Policies.ManageDirectory);
        // Pause this device's alerts while an admin works on it (stopping or reinstalling the agent).
        agents.MapPost("/{id:guid}/quiet", async (Guid id, QuietRequest req, HttpContext ctx, AgentRegistry reg, IAuditLog audit, CancellationToken ct) =>
        {
            var user = ctx.User.UserName();
            try
            {
                if (!reg.SetQuiet(id, req.Minutes, user)) return Results.NotFound();
                await audit.AppendAsync(new AuditEvent(user, "agent.quiet", reg.Get(id)?.MachineName,
                    req.Minutes == 0 ? "alerts resumed" : $"alerts paused for {req.Minutes} min", true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(reg.Get(id) is { } a ? reg.Summarize(a) : null);
            }
            catch (ArgumentOutOfRangeException ex) { return Results.BadRequest(new { error = ex.Message.Split(" (")[0] }); }
        }).RequireAuthorization(Policies.ManageDirectory);
        agents.MapDelete("/{id:guid}", async (Guid id, HttpContext ctx, AgentRegistry reg, IAuditLog audit) =>
        {
            var name = reg.Get(id)?.MachineName;
            if (!reg.Remove(id)) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "agent.remove", name, null, true, AuthEndpoints.Ip(ctx)));
            return Results.Ok();
        }).RequireAuthorization(Policies.ManageDirectory);

        agents.MapGet("/enrollment", (HttpContext ctx, AgentRegistry reg, IConfiguration config) =>
        {
            var server = PublicUrl.Server(ctx);
            var thumb = config["ServerGuard:Https:Thumbprint"];
            var key = reg.EnrollmentKey();
            var pin = string.IsNullOrWhiteSpace(thumb) ? "" : $" --thumbprint {thumb}";
            return Results.Ok(new
            {
                key, server, thumbprint = thumb,
                command = $"ServerGuard.Agent.exe install --server {server} --key {key}{pin}",
                download = $"{server}/agent/ServerGuard.Agent.exe",
            });
        }).RequireAuthorization(Policies.ManageDomain);
        agents.MapPost("/enrollment/rotate", async (HttpContext ctx, AgentRegistry reg, IAuditLog audit) =>
        {
            reg.RotateEnrollmentKey();
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "agent.enrollment.rotate", null, "existing agents keep working", true, AuthEndpoints.Ip(ctx)));
            return Results.Ok();
        }).RequireAuthorization(Policies.ManageDomain);

        // ---- Alerts
        api.MapGet("/alerts", (AlertService a, bool? all) => Results.Ok(a.List(openOnly: all != true))).RequireAuthorization(Policies.ViewDashboard);
        api.MapPost("/alerts/ack", (string key, HttpContext ctx, AlertService a) =>
            a.Acknowledge(key, ctx.User.UserName()) ? Results.Ok() : Results.NotFound()).RequireAuthorization(Policies.ManageSecurity);

        // ---- Notification settings
        var settings = api.MapGroup("/settings/notifications").RequireAuthorization(Policies.ManageDomain);
        settings.MapGet("/", (Notifier n) => Results.Ok(n.Masked()));
        settings.MapPut("/", async (NotificationSettings s, HttpContext ctx, Notifier n, IAuditLog audit) =>
        {
            try { n.Save(s); }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "settings.notifications.update", null, null, true, AuthEndpoints.Ip(ctx)));
            return Results.Ok(n.Masked());
        });
        settings.MapPost("/test", async (Notifier n) => Results.Ok(await n.TestAsync()));

        // ---- Dashboard summary
        api.MapGet("/dashboard", (ServerMetrics m, AgentRegistry reg, AlertService alerts, BackupStore backups, TimeProvider clock) =>
        {
            var list = reg.List();
            var history = backups.History();
            var open = alerts.List(openOnly: true);
            return Results.Ok(new
            {
                server = new { history = m.Points(), disks = MetricsCollector.Disks() },
                ad = m.Ad,
                agents = new
                {
                    total = list.Count, online = list.Count(a => a.Online),
                    defenderIssues = list.Count(a => a.Online && a.Defender is { } d && (!d.RealTimeProtection || d.ActiveThreats > 0 || d.SignatureAgeDays > 3)),
                    rebootPending = list.Count(a => a.Online && a.RebootPending),
                    outdated = list.Count(a => a.LastUpdateInstalled is { } u && clock.GetUtcNow() - u > TimeSpan.FromDays(45)),
                },
                backups = backups.Jobs().Select(j => new { j.Id, j.Name, last = history.FirstOrDefault(r => r.JobId == j.Id && r.Status != RunStatus.Running) is { } r ? r with { Log = [] } : null }),
                alerts = new
                {
                    critical = open.Count(a => a.Severity == Severity.Critical), warning = open.Count(a => a.Severity == Severity.Warning),
                    info = open.Count(a => a.Severity == Severity.Info), recent = open.Take(8),
                },
            });
        }).RequireAuthorization(Policies.ViewDashboard);

        return api;
    }
}

public sealed record QuietRequest(int Minutes);
