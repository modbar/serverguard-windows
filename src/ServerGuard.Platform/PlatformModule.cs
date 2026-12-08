using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Platform.Branches;
using ServerGuard.Platform.Cloud;
using ServerGuard.Platform.Reports;
using ServerGuard.Platform.Standby;

namespace ServerGuard.Platform;

/// <summary>Plug-in entry points: the API host calls AddServerGuardPlatform and MapServerGuardPlatform.</summary>
[SupportedOSPlatform("windows")]
public static class PlatformModule
{
    /// <summary>Any signed-in user; branch admins are checked against their assignment on every call.</summary>
    public const string BranchPolicy = "PlatformBranchAdmin";

    /// <summary>Result of a standby activation applied at this start-up (shown on the Standby page).</summary>
    public static string? StartupRestore { get; private set; }

    public static IServiceCollection AddServerGuardPlatform(this IServiceCollection services)
    {
        // Must run before any service reads its data files.
        try { StartupRestore = StandbyService.ApplyPendingRestore(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException) { StartupRestore = $"Standby activation failed: {ex.Message}"; }

        services.AddSingleton<ReportService>();
        services.AddHostedService<ReportScheduler>();
        services.AddSingleton<BranchAdminService>();
        services.AddSingleton<StandbyService>();
        services.AddHostedService<StandbyWorker>();
        services.AddSingleton<M365Service>();
        services.AddHostedService<M365Worker>();
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";
    private static Task Audit(IAuditLog audit, HttpContext ctx, string action, string target, string? detail = null, bool ok = true) =>
        audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, detail, ok, Ip(ctx)));

    private static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status403Forbidden); }
        catch (Exception ex) when (ex is InvalidOperationException or PowerShellExecutionException or DirectoryValidationException or IOException
                                       or GraphException or HttpRequestException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    public sealed record PreviewBody(IReadOnlyList<string>? Sections, string? Language);
    public sealed record ResetBody(bool ChangePasswordAtLogon = true);
    public sealed record EnabledBody(bool Enabled);
    public sealed record CommandBody(string Type, string? Argument);
    public sealed record ActivateBody(string? Name, bool Restart = true);
    public sealed record PauseBody(int Minutes);

    private sealed class BodyLimit(long bytes) : Microsoft.AspNetCore.Http.Metadata.IRequestSizeLimitMetadata
    {
        public long? MaxRequestBodySize => bytes;
    }

    public static IEndpointRouteBuilder MapServerGuardPlatform(this IEndpointRouteBuilder app)
    {
        MapReports(app);
        MapBranches(app);
        MapStandby(app);
        MapM365(app);
        return app;
    }

    // ---------------- reports ----------------

    private static void MapReports(IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/reports").RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/", (ReportService r) => Results.Ok(new { sections = ReportSections.All, schedules = r.Schedules() }));
        // Download now (no sending): ?sections=alerts,updates&format=xlsx|html&lang=ar|en
        g.MapGet("/download", (string? sections, string? format, string? lang, HttpContext ctx, ReportService r, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var list = (sections ?? string.Join(',', ReportSections.All)).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(ReportSections.All.Contains).ToList();
            if (list.Count == 0) throw new ArgumentException("Choose at least one section.");
            var arabic = lang != "en";
            var doc = await r.BuildAsync(list, arabic, ct);
            await Audit(audit, ctx, "reports.download", string.Join(',', list), format);
            var stamp = doc.At.LocalDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            return format == "html"
                ? Results.File(Encoding.UTF8.GetBytes(HtmlReportWriter.Build(doc, arabic)), "text/html; charset=utf-8", $"ServerGuard-report-{stamp}.html")
                : Results.File(XlsxWriter.Build(doc), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", $"ServerGuard-report-{stamp}.xlsx");
        }));
        var admin = g.MapGroup("").RequireAuthorization(Policies.ManageDomain);
        admin.MapPost("/schedules", (ReportScheduleRequest req, HttpContext ctx, ReportService r, IAuditLog audit) => Guarded(async () =>
        {
            var s = r.Save(null, req);
            await Audit(audit, ctx, "reports.schedule.add", s.Name, $"{s.Frequency} {s.Hour}:00; email={s.Email}; telegram={s.Telegram}");
            return Results.Ok(s);
        }));
        admin.MapPut("/schedules/{id:guid}", (Guid id, ReportScheduleRequest req, HttpContext ctx, ReportService r, IAuditLog audit) => Guarded(async () =>
        {
            var s = r.Save(id, req);
            await Audit(audit, ctx, "reports.schedule.update", s.Name, $"{s.Frequency} {s.Hour}:00; enabled={s.Enabled}");
            return Results.Ok(s);
        }));
        admin.MapDelete("/schedules/{id:guid}", async (Guid id, HttpContext ctx, ReportService r, IAuditLog audit) =>
        {
            if (!r.Delete(id)) return Results.NotFound();
            await Audit(audit, ctx, "reports.schedule.delete", id.ToString());
            return Results.Ok();
        });
        admin.MapPost("/schedules/{id:guid}/run", (Guid id, HttpContext ctx, ReportService r, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var result = await r.RunAsync(id, ct);
            await Audit(audit, ctx, "reports.send", id.ToString(), string.Join("; ", result.Select(kv => $"{kv.Key}={kv.Value}")), result.Values.All(v => v == "ok"));
            return Results.Ok(result);
        }));
    }

    // ---------------- branch admins ----------------

    private static void MapBranches(IEndpointRouteBuilder app)
    {
        var admin = app.MapGroup("/api/branch-admins").RequireAuthorization(Policies.ManageDomain);
        admin.MapGet("/", (BranchAdminService b, JoinService join) =>
            Results.Ok(new { admins = b.List(), branches = join.Branches().Select(x => new { x.Id, x.Name, x.OuDn, x.Connection }) }));
        admin.MapPost("/", (BranchAdminRequest req, HttpContext ctx, BranchAdminService b, IAuditLog audit) => Guarded(async () =>
        {
            var a = b.Save(null, req);
            await Audit(audit, ctx, "branch-admin.add", a.Principal, $"{a.Branches.Count} branch(es); reset={a.ResetPasswords}; enable={a.EnableDisable}; devices={a.DeviceCommands}");
            return Results.Ok(a);
        }));
        admin.MapPut("/{id:guid}", (Guid id, BranchAdminRequest req, HttpContext ctx, BranchAdminService b, IAuditLog audit) => Guarded(async () =>
        {
            var a = b.Save(id, req);
            await Audit(audit, ctx, "branch-admin.update", a.Principal, $"{a.Branches.Count} branch(es); reset={a.ResetPasswords}; enable={a.EnableDisable}; devices={a.DeviceCommands}");
            return Results.Ok(a);
        }));
        admin.MapDelete("/{id:guid}", async (Guid id, HttpContext ctx, BranchAdminService b, IAuditLog audit) =>
        {
            if (!b.Delete(id)) return Results.NotFound();
            await Audit(audit, ctx, "branch-admin.delete", id.ToString());
            return Results.Ok();
        });

        var me = app.MapGroup("/api/my-branch").RequireAuthorization(BranchPolicy);
        me.MapGet("/", (HttpContext ctx, BranchAdminService b) =>
            Results.Ok(new { isBranchAdmin = b.For(ctx.User).Count > 0 }));
        me.MapGet("/data", (HttpContext ctx, BranchAdminService b, CancellationToken ct) => Guarded(async () => Results.Ok(await b.MineAsync(ctx.User, ct))));
        me.MapPost("/users/{sam}/reset", (string sam, ResetBody body, HttpContext ctx, BranchAdminService b, DirectoryService dir, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var branch = await b.AuthorizeUserAsync(ctx.User, sam, "reset", ct);
            var pw = await dir.ResetPasswordAsync(sam, new ResetPasswordRequest(null, body.ChangePasswordAtLogon, true), ct);
            await Audit(audit, ctx, "branch.user.reset", sam, branch);
            return Results.Ok(new { password = pw });
        }));
        me.MapPost("/users/{sam}/unlock", (string sam, HttpContext ctx, BranchAdminService b, DirectoryService dir, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var branch = await b.AuthorizeUserAsync(ctx.User, sam, "reset", ct);
            await dir.UnlockAsync(sam, ct);
            await Audit(audit, ctx, "branch.user.unlock", sam, branch);
            return Results.Ok();
        }));
        me.MapPost("/users/{sam}/enabled", (string sam, EnabledBody body, HttpContext ctx, BranchAdminService b, DirectoryService dir, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var branch = await b.AuthorizeUserAsync(ctx.User, sam, "enable", ct);
            await dir.SetEnabledAsync(sam, body.Enabled, ct);
            await Audit(audit, ctx, body.Enabled ? "branch.user.enable" : "branch.user.disable", sam, branch);
            return Results.Ok();
        }));
        me.MapPost("/devices/{id:guid}/command", (Guid id, CommandBody body, HttpContext ctx, BranchAdminService b, AgentRegistry agents, IAuditLog audit) => Guarded(async () =>
        {
            if (!BranchAdminService.AllowedCommands.Contains(body.Type)) throw new UnauthorizedAccessException("Branch admins cannot send this command.");
            var branch = b.AuthorizeDevice(ctx.User, id);
            var cmd = agents.Queue(id, body.Type, body.Argument, Actor(ctx));
            await Audit(audit, ctx, "branch.device.command", id.ToString(), $"{body.Type}; {branch}");
            return Results.Ok(cmd);
        }));
    }

    // ---------------- standby ----------------

    private static void MapStandby(IEndpointRouteBuilder app)
    {
        // The primary pushes copies here. No Windows sign-in: the package is encrypted and authenticated with the shared key.
        app.MapPost("/api/standby/receive", async (HttpContext ctx, StandbyService s) =>
        {
            if (!long.TryParse(ctx.Request.Headers["X-SG-Stamp"], NumberStyles.Integer, CultureInfo.InvariantCulture, out var stamp))
                return Results.BadRequest(new { error = "Missing stamp." });
            int? interval = int.TryParse(ctx.Request.Headers["X-SG-Interval"], NumberStyles.Integer, CultureInfo.InvariantCulture, out var i) ? i : null;
            using var ms = new MemoryStream();
            await ctx.Request.Body.CopyToAsync(ms, ctx.RequestAborted);
            try
            {
                var r = s.Receive(ms.ToArray(), stamp, ctx.Request.Headers["X-SG-From"], interval);
                return Results.Ok(new { ok = true, thumbprint = r.Thumbprint, proof = r.Proof });
            }
            catch (SupersededException ex)
            {
                return Results.Json(new { ok = false, superseded = true, at = ex.At.ToUnixTimeSeconds(), machine = ex.Machine, proof = ex.Proof, error = ex.Message },
                    statusCode: StatusCodes.Status409Conflict);
            }
            catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status403Forbidden); }
            catch (Exception ex) when (ex is ArgumentException or InvalidDataException) { return Results.BadRequest(new { error = ex.Message }); }
        }).AllowAnonymous().WithMetadata(new BodyLimit(StandbyService.MaxPackageBytes)).DisableAntiforgery();

        // Health check for the standby's automatic failover: the answer is signed with the shared key.
        app.MapGet("/api/standby/ping", (string? nonce, StandbyService s) =>
            nonce is not null && s.Ping(nonce) is { } a ? Results.Ok(a) : Results.NotFound()).AllowAnonymous();

        var g = app.MapGroup("/api/standby").RequireAuthorization(Policies.ManageDomain);
        g.MapGet("/", (StandbyService s) => Results.Ok(new { status = s.Status(), startupRestore = StartupRestore }));
        g.MapGet("/new-key", () => Results.Ok(new { key = StandbyService.NewKey() }));
        g.MapPut("/settings", (StandbySettings req, HttpContext ctx, StandbyService s, IAuditLog audit) => Guarded(async () =>
        {
            var r = s.Save(req);
            await Audit(audit, ctx, "standby.settings", r.Role,
                $"peer={r.PeerUrl}; every {r.IntervalMinutes} min; primary={r.PrimaryUrl}; auto={r.AutoFailover} after {r.FailoverMinutes} min; witnesses={string.Join(',', r.WitnessList)}");
            return Results.Ok(s.Status());
        }));
        g.MapPost("/send", (HttpContext ctx, StandbyService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            await s.SendAsync(ct);
            await Audit(audit, ctx, "standby.send", s.Settings().PeerUrl ?? "-");
            return Results.Ok(s.Status());
        }));
        g.MapPost("/pause", (PauseBody body, HttpContext ctx, StandbyService s, IAuditLog audit) => Guarded(async () =>
        {
            s.Pause(body.Minutes);
            await Audit(audit, ctx, "standby.failover.pause", Environment.MachineName, body.Minutes == 0 ? "resumed" : $"{body.Minutes} min");
            return Results.Ok(s.Status());
        }));
        g.MapPost("/activate", (ActivateBody body, HttpContext ctx, StandbyService s, IAuditLog audit) => Guarded(async () =>
        {
            var snap = s.Activate(body.Name, "by hand: " + Actor(ctx));
            await Audit(audit, ctx, "standby.activate", snap.Name, body.Restart ? "service restarts now" : "applies at next start");
            if (body.Restart && !Environment.UserInteractive)
            {
                // Exit with an error code: the service is registered to restart on failure, and the copy is applied at start-up.
                _ = Task.Run(async () => { await Task.Delay(TimeSpan.FromSeconds(3)); Environment.Exit(3); });
            }
            return Results.Ok(new { snapshot = snap, restarting = body.Restart && !Environment.UserInteractive });
        }));
    }

    // ---------------- Microsoft 365 ----------------

    private static void MapM365(IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/m365").RequireAuthorization(Policies.ManageDomain);
        g.MapGet("/", (M365Service m) => Results.Ok(m.Overview()));
        g.MapPut("/settings", (M365Settings req, HttpContext ctx, M365Service m, IAuditLog audit) => Guarded(async () =>
        {
            var r = m.Save(req);
            await Audit(audit, ctx, "m365.settings", r.TenantId ?? "-", $"enabled={r.Enabled}; mode={r.Mode}; licences={r.Licences?.Count ?? 0}");
            return Results.Ok(m.Overview());
        }));
        g.MapPost("/test", (M365Service m, CancellationToken ct) => Guarded(async () => Results.Ok(await m.TestAsync(ct))));
        g.MapPost("/onboard", (M365OnboardBody b, HttpContext ctx, M365Service m, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var a = await m.OnboardAsync(b.SamAccountName, ct);
            await Audit(audit, ctx, "m365.onboard", b.SamAccountName, $"{a.Status}: {a.Detail}", a.Status != "failed");
            return Results.Ok(a);
        }));
        g.MapPost("/offboard", (M365OffboardBody b, HttpContext ctx, M365Service m, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var a = await m.OffboardAsync(b.Upn, ct);
            await Audit(audit, ctx, "m365.offboard", b.Upn, $"{a.Status}: {a.Detail}", a.Status != "failed");
            return Results.Ok(a);
        }));
        g.MapPost("/actions/{id:guid}/password", async (Guid id, HttpContext ctx, M365Service m, IAuditLog audit) =>
        {
            var pw = m.TakeTempPassword(id);
            if (pw is null) return Results.NotFound(new { error = "The temporary password was already shown or does not exist." });
            await Audit(audit, ctx, "m365.password.view", id.ToString());
            return Results.Ok(new { password = pw });
        });
    }
}
