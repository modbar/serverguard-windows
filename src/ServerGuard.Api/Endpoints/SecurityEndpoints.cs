using System.Runtime.Versioning;
using ServerGuard.Api.Auth;
using ServerGuard.Api.Operations;
using ServerGuard.Api.Security;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Security;

namespace ServerGuard.Api.Endpoints;

[SupportedOSPlatform("windows")]
public static class SecurityEndpoints
{
    public sealed record BlockRequest(string Ip, string? Reason, int? Hours);
    public sealed record HardenRequest(bool AsrBlock, string ControlledFolderAccess);
    public sealed record UserRequest(string User);
    public sealed record PathRequest(string Path);
    public sealed record DecoyActionRequest(string Action, string? User, string? Ip);

    public static RouteGroupBuilder MapSecurityEndpoints(this RouteGroupBuilder api)
    {
        var sec = api.MapGroup("/security");
        var view = sec.MapGroup("").RequireAuthorization(Policies.ViewAudit);
        var manage = sec.MapGroup("").RequireAuthorization(Policies.ManageSecurity);

        view.MapGet("/overview", async (SecurityMonitor mon, DetectionStore store, FirewallService fw, CanaryService can, IntegrityService fim, CancellationToken ct) =>
        {
            var since = DateTimeOffset.UtcNow.AddDays(-1);
            var recent = store.List(2000).Where(d => d.Time > since).ToList();
            IReadOnlyList<FirewallProfile> profiles = [];
            try { profiles = await fw.ProfilesAsync(ct); } catch (Core.Execution.PowerShellExecutionException) { }
            return Results.Ok(new
            {
                eventLog = new { available = mon.EventLogError is null, error = mon.EventLogError, lastPoll = mon.LastPoll },
                last24h = recent.GroupBy(d => d.Kind).ToDictionary(g => g.Key, g => g.Count()),
                critical24h = recent.Count(d => d.Severity >= DetectionSeverity.High),
                blockedIps = fw.List().Count, firewall = profiles, canaries = can.List().Count,
                integrity = fim.Status() is var f ? new { f.BaselineUtc, f.Files, changes = f.Changes.Count, f.LastCheckUtc } : null,
                ransomBlocks = mon.RansomBlocks(),
            });
        });
        view.MapGet("/detections", (DetectionStore store, int? take) => Results.Ok(store.List(Math.Clamp(take ?? 300, 1, 2000))));

        // ---- Defender (this server)
        view.MapGet("/defender", async (DefenderService d, CancellationToken ct) => Results.Ok(new
        {
            status = await d.StatusAsync(ct), threats = await d.ThreatsAsync(ct), recommendedAsr = DefenderService.RecommendedAsr,
        }));
        manage.MapPost("/defender/scan", (bool? full, HttpContext ctx, DefenderService d, OperationTracker ops) =>
            Start(ctx, ops, full == true ? "security.defender.fullscan" : "security.defender.quickscan", async op =>
            {
                op.Log(full == true ? "Full scan started (can take hours)..." : "Quick scan started...");
                var r = await d.ScanAsync(full == true);
                foreach (var e in r.Errors) op.Log("ERROR: " + e);
                return r.Success;
            }));
        manage.MapPost("/defender/remove-threats", (HttpContext ctx, DefenderService d, OperationTracker ops) =>
            Start(ctx, ops, "security.defender.remove-threats", async op =>
            {
                op.Log("Removing every active threat on this server...");
                var (r, left) = await d.RemoveThreatsAsync();
                foreach (var e in r.Errors) op.Log("ERROR: " + e);
                op.Log(left.Count == 0 ? "No active threats left." : $"Still active: {string.Join(", ", left.Select(t => t.Name ?? t.ThreatId))}");
                return r.Success && left.Count == 0;
            }));
        manage.MapPost("/defender/update", (HttpContext ctx, DefenderService d, OperationTracker ops) =>
            Start(ctx, ops, "security.defender.update", async op =>
            {
                op.Log("Updating antivirus signatures...");
                var r = await d.UpdateSignaturesAsync();
                foreach (var e in r.Errors) op.Log("ERROR: " + e);
                return r.Success;
            }));
        manage.MapPost("/defender/harden", (HardenRequest req, HttpContext ctx, DefenderService d, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "security.defender.harden", Environment.MachineName, async () =>
            {
                try { await d.HardenAsync(req.AsrBlock, req.ControlledFolderAccess); }
                catch (ArgumentException ex) { throw new Core.Directory.DirectoryValidationException(ex.Message); }
            }, $"asr={(req.AsrBlock ? "block" : "audit")} cfa={req.ControlledFolderAccess}"));

        // ---- Firewall + blocklist
        view.MapGet("/firewall", (FirewallService fw, CancellationToken ct) =>
            EndpointHelpers.Query(async () => new { profiles = await fw.ProfilesAsync(ct), blocked = fw.List() }));
        manage.MapPost("/firewall/enable", (HttpContext ctx, FirewallService fw, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "security.firewall.enable", "all profiles", () => fw.EnableAllProfilesAsync()));
        manage.MapPost("/firewall/block", async (BlockRequest req, HttpContext ctx, FirewallService fw, IAuditLog a) =>
        {
            try
            {
                var b = await fw.BlockAsync(req.Ip, req.Reason ?? "Manual block", "manual", req.Hours is > 0 ? TimeSpan.FromHours(req.Hours.Value) : null, ctx.User.UserName());
                await a.AppendAsync(new AuditEvent(ctx.User.UserName(), "security.ip.block", b.Ip, req.Reason, true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(b);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (Core.Execution.PowerShellExecutionException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });
        manage.MapDelete("/firewall/block", (string ip, HttpContext ctx, FirewallService fw, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "security.ip.unblock", ip, () => fw.UnblockAsync(ip)));

        // ---- Ransomware
        view.MapGet("/canaries", (CanaryService c) => Results.Ok(c.List()));
        view.MapGet("/canaries/audit", (CanaryService c, SecurityMonitor mon) => Results.Ok(new { status = c.AuditStatus(), readError = mon.DecoyError }));
        view.MapGet("/canaries/access", (string? path, DecoyAccessLog log) => Results.Ok(log.List(path, 20)));
        manage.MapPost("/canaries/deploy", (HttpContext ctx, CanaryService c, IAuditLog a, Infrastructure.Monitoring.AlertService alerts) =>
            EndpointHelpers.Audited(ctx, a, "security.canary.deploy", null, async () =>
            {
                var n = (await c.DeployAsync()).Count;
                alerts.ResolveOthers("canary:", new HashSet<string>());
                return (object?)n;
            }));
        manage.MapPost("/canaries/restore", (PathRequest req, HttpContext ctx, CanaryService c, IAuditLog a, Infrastructure.Monitoring.AlertService alerts) =>
            EndpointHelpers.Audited(ctx, a, "security.canary.restore", req.Path, async () =>
            {
                var restored = await c.RestoreAsync(req.Path);
                alerts.ResolveOthers("canary:" + restored.Path, new HashSet<string>());
                return (object?)restored;
            }));
        manage.MapPost("/canaries/audit", (HttpContext ctx, CanaryService c, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "security.canary.audit", null, async () => (object?)await c.ApplyAuditAsync()));
        manage.MapPost("/canaries/respond", async (DecoyActionRequest req, HttpContext ctx, DecoyResponder r, IAuditLog a, CancellationToken ct) =>
        {
            if (!DecoyResponder.Actions.Contains(req.Action)) return Results.BadRequest(new { error = $"Unknown action '{req.Action}'." });
            var target = req.User ?? req.Ip;
            try
            {
                var message = await r.RunAsync(req.Action, req.User, req.Ip, ctx.User.UserName(), ct);
                await a.AppendAsync(new AuditEvent(ctx.User.UserName(), $"security.canary.{req.Action}", target, message, true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(new { message });
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or KeyNotFoundException
                or Core.Execution.PowerShellExecutionException or Core.Directory.DirectoryValidationException)
            {
                await a.AppendAsync(new AuditEvent(ctx.User.UserName(), $"security.canary.{req.Action}", target, ex.Message, false, AuthEndpoints.Ip(ctx)));
                return Results.BadRequest(new { error = ex.Message });
            }
        });
        manage.MapPost("/canaries/remove", async (HttpContext ctx, CanaryService c, IAuditLog a, Infrastructure.Monitoring.AlertService alerts) =>
        {
            c.Remove();
            alerts.ResolveOthers("canary:", new HashSet<string>());
            await a.AppendAsync(new AuditEvent(ctx.User.UserName(), "security.canary.remove", null, null, true, AuthEndpoints.Ip(ctx)));
            return Results.Ok();
        });
        manage.MapPost("/ransomware/unblock", (UserRequest req, HttpContext ctx, SecurityMonitor mon, IAuditLog a) =>
            EndpointHelpers.Audited(ctx, a, "security.ransomware.unblock", req.User, () => mon.UnblockUserAsync(req.User, CancellationToken.None)));

        // ---- Integrity
        view.MapGet("/integrity", (IntegrityService f) => Results.Ok(f.Status()));
        manage.MapPost("/integrity/accept", async (HttpContext ctx, IntegrityService f, IAuditLog a, Infrastructure.Monitoring.AlertService alerts) =>
        {
            var s = f.Rebaseline();
            alerts.Resolve("fim:changes");
            await a.AppendAsync(new AuditEvent(ctx.User.UserName(), "security.integrity.accept", null, $"{s.Files} files", true, AuthEndpoints.Ip(ctx)));
            return Results.Ok(s);
        });

        // ---- Settings
        view.MapGet("/settings", (SecuritySettingsStore s) => Results.Ok(s.Get()));
        manage.MapPut("/settings", async (DetectionSettings req, HttpContext ctx, SecuritySettingsStore s, IAuditLog a) =>
        {
            try
            {
                var saved = s.Save(req);
                await a.AppendAsync(new AuditEvent(ctx.User.UserName(), "security.settings.update", null,
                    $"autoBlock={saved.AutoBlock} threshold={saved.BruteForceThreshold} whitelist={saved.Whitelist.Count}", true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(saved);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });
        return api;
    }

    private static IResult Start(HttpContext ctx, OperationTracker ops, string kind, Func<Operation, Task<bool>> work)
    {
        try
        {
            var op = ops.Start(kind, ctx.User.UserName(), AuthEndpoints.Ip(ctx), Environment.MachineName, (o, _) => work(o));
            return Results.Accepted($"/api/operations/{op.Id}", op.Snapshot());
        }
        catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
    }
}
