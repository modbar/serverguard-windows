using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Operations;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Operations.Assessment;
using ServerGuard.Operations.BitLocker;
using ServerGuard.Operations.Laps;
using ServerGuard.Operations.Lifecycle;
using ServerGuard.Operations.Resilience;
using ServerGuard.Operations.SelfService;
using ServerGuard.Operations.Updates;

namespace ServerGuard.Operations;

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class OperationsModule
{
    /// <summary>Any signed-in domain user (employee pages: register the phone for password reset).</summary>
    public const string EmployeePolicy = "OperationsEmployee";

    public static IServiceCollection AddServerGuardOperations(this IServiceCollection services)
    {
        services.AddSingleton<LapsService>();
        services.AddSingleton<UpdatesService>();
        services.AddSingleton<PasswordResetService>();
        services.AddSingleton<LifecycleService>();
        services.AddSingleton<DcHealthService>();
        services.AddSingleton<BitLockerService>();
        services.AddSingleton<AssessmentService>();
        services.AddHostedService<AssessmentScheduler>();
        services.AddAuthorization(o => o.AddPolicy(EmployeePolicy, p => p.RequireAuthenticatedUser()));
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";

    private static AgentRecord? AgentOf(HttpContext ctx, AgentRegistry reg)
    {
        var id = Guid.TryParse(ctx.Request.Headers["X-Agent-Id"], out var g) ? g : Guid.Empty;
        var auth = ctx.Request.Headers.Authorization.ToString();
        return reg.Authenticate(id, auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : null);
    }

    private static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (Exception ex) when (ex is InvalidOperationException or PowerShellExecutionException or DirectoryValidationException or IOException or UnauthorizedAccessException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static Task Audit(IAuditLog audit, HttpContext ctx, string action, string target, string? detail = null, bool ok = true) =>
        audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, detail, ok, Ip(ctx)));

    public static IEndpointRouteBuilder MapServerGuardOperations(this IEndpointRouteBuilder app)
    {
        MapLaps(app);
        MapUpdates(app);
        MapLifecycle(app);
        MapPasswordReset(app);
        MapResilience(app);
        MapBitLocker(app);
        MapAssessment(app);
        return app;
    }

    // ---------------- BitLocker ----------------

    private static void MapBitLocker(IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/bitlocker").RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/", (BitLockerService s, CancellationToken ct) => Guarded(async () => Results.Ok(await s.OverviewAsync(ct))));
        g.MapPost("/enable", (BitLockerEnableRequest req, HttpContext ctx, BitLockerService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.EnableAsync(req, ct);
            await Audit(audit, ctx, "bitlocker.policy", BitLockerService.GpoName, string.Join("; ", req.TargetDns));
            return Results.Ok(r);
        })).RequireAuthorization(Policies.ManageDomain);
        g.MapPut("/settings", (BitLockerSettings req, HttpContext ctx, BitLockerService s, IAuditLog audit) => Guarded(async () =>
        {
            var r = s.SaveSettings(req);
            await Audit(audit, ctx, "bitlocker.settings", "auto-encrypt", $"auto={r.AutoEncrypt}; data={r.EncryptDataDrives}; servers={r.IncludeServers}");
            return Results.Ok(r);
        })).RequireAuthorization(Policies.ManageDomain);
        g.MapPost("/encrypt", (BitLockerEncryptRequest req, HttpContext ctx, BitLockerService s, IAuditLog audit) => Guarded(async () =>
        {
            var n = s.RequestEncrypt(req);
            await Audit(audit, ctx, "bitlocker.encrypt", $"{n} computer(s)");
            return Results.Ok(new { count = n });
        }));
        // Every recovery key view is audited (who read which computer's key, when).
        g.MapPost("/keys/{computer}", (string computer, HttpContext ctx, BitLockerService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var keys = await s.KeysAsync(computer, ct);
            await Audit(audit, ctx, "bitlocker.key.view", computer, $"{keys.Count} key(s)");
            return Results.Ok(keys);
        }));
        g.MapPost("/find", (KeyIdBody b, HttpContext ctx, BitLockerService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            try
            {
                var keys = await s.FindAsync(b.KeyId, ct);
                await Audit(audit, ctx, "bitlocker.key.view", string.Join(", ", keys.Select(k => k.Computer).Distinct()), $"by key ID {b.KeyId}");
                return Results.Ok(keys);
            }
            catch (KeyNotFoundException)
            {
                await Audit(audit, ctx, "bitlocker.key.view", b.KeyId, "not found", ok: false);
                throw;
            }
        }));

        var agent = app.MapGroup("/api/agent/bitlocker").AllowAnonymous();
        agent.MapGet("/", (HttpContext ctx, AgentRegistry reg, BitLockerService s) =>
            AgentOf(ctx, reg) is { } a ? Results.Ok(s.Orders(a.MachineName, a.Last?.Os)) : Results.Unauthorized());
        agent.MapPost("/", (AgentBitLockerReport report, HttpContext ctx, AgentRegistry reg, BitLockerService s) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            s.Accept(a.MachineName, report);
            return Results.Ok();
        });
    }

    public sealed record KeyIdBody(string KeyId);

    // ---------------- AD security assessment ----------------

    private static void MapAssessment(IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/assessment").RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/", (AssessmentService s) => Results.Ok(s.Latest()));
        g.MapPost("/run", (HttpContext ctx, AssessmentService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.RunAsync(ct);
            await Audit(audit, ctx, "assessment.run", $"score {r.Score}", $"{r.Findings.Count} finding(s)");
            return Results.Ok(r);
        }));
        g.MapPost("/fix", (FixRequest req, HttpContext ctx, AssessmentService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.FixAsync(req, ct);
            await Audit(audit, ctx, $"assessment.fix.{req.Fix}", $"{r.Done.Count} object(s)",
                string.Join("; ", r.Done.Concat(r.Failed.Select(f => $"{f.Item} FAILED: {f.Error}"))), r.Failed.Count == 0);
            return Results.Ok(r);
        })).RequireAuthorization(Policies.ManageDomain);
    }

    // ---------------- Windows LAPS ----------------

    private static void MapLaps(IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/laps");
        g.MapGet("/", (LapsService s, CancellationToken ct) => Guarded(async () => Results.Ok(await s.StatusAsync(ct)))).RequireAuthorization(Policies.ManageSecurity);
        g.MapPost("/enable", (LapsEnableRequest req, HttpContext ctx, LapsService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.EnableAsync(req, ct);
            await Audit(audit, ctx, "laps.enable", LapsService.GpoName, string.Join("; ", req.TargetDns));
            return Results.Ok(r);
        })).RequireAuthorization(Policies.ManageDomain);
        // Every password view is audited (who looked at which computer's admin password, when).
        g.MapPost("/password/{computer}", (string computer, HttpContext ctx, LapsService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var p = await s.PasswordAsync(computer, ct);
            await Audit(audit, ctx, "laps.password.view", p.Computer);
            return Results.Ok(p);
        })).RequireAuthorization(Policies.ManageSecurity);
        g.MapPost("/rotate/{computer}", (string computer, HttpContext ctx, LapsService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var pushed = await s.RotateAsync(computer, Actor(ctx), ct);
            await Audit(audit, ctx, "laps.password.rotate", computer, pushed ? "gpupdate sent to the agent" : "at the next policy refresh");
            return Results.Ok(new { pushed });
        })).RequireAuthorization(Policies.ManageSecurity);
    }

    // ---------------- Windows Update ----------------

    private static void MapUpdates(IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/updates").RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/", (UpdatesService s) => Results.Ok(s.Overview()));
        g.MapPost("/install", async (UpdateRequest req, HttpContext ctx, UpdatesService s, IAuditLog audit) =>
        {
            var n = s.RequestInstall(req, Actor(ctx));
            await Audit(audit, ctx, "updates.install", req.AllWithPending ? "all computers behind" : $"{n} computer(s)");
            return Results.Ok(new { count = n });
        });
        g.MapPost("/scan", (UpdateRequest req, UpdatesService s) => Results.Ok(new { count = s.RequestScan(req) }));
        g.MapPost("/block", async (UpdateBlockRequest req, HttpContext ctx, UpdatesService s, IAuditLog audit) =>
        {
            var setting = s.SetBlock(req.Enabled, Actor(ctx));
            await Audit(audit, ctx, req.Enabled ? "updates.block" : "updates.unblock", "all computers (agent)");
            return Results.Ok(setting);
        });
        g.MapPost("/restart", async (UpdateRequest req, HttpContext ctx, UpdatesService s, IAuditLog audit) =>
        {
            var n = s.RestartPending(req, Actor(ctx));
            await Audit(audit, ctx, "updates.restart", req.AllWithPending ? "all waiting for a restart" : $"{n} computer(s)");
            return Results.Ok(new { count = n });
        });
        g.MapPost("/approve", async (ApproveUpdateRequest req, HttpContext ctx, UpdatesService s, IAuditLog audit) =>
        {
            try
            {
                var a = s.Approve(req.Kb, req.Title, Actor(ctx));
                await Audit(audit, ctx, "updates.approve", a.Kb, a.Title);
                return Results.Ok(a);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });
        g.MapPost("/revoke", async (ApproveUpdateRequest req, HttpContext ctx, UpdatesService s, IAuditLog audit) =>
        {
            try
            {
                var removed = s.Revoke(req.Kb);
                if (removed) await Audit(audit, ctx, "updates.revoke", UpdateKb.Normalize(req.Kb));
                return Results.Ok(new { removed });
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });

        var agent = app.MapGroup("/api/agent/updates").AllowAnonymous();
        agent.MapGet("/", (HttpContext ctx, AgentRegistry reg, UpdatesService s) =>
            AgentOf(ctx, reg) is { } a ? Results.Ok(s.Orders(a.MachineName)) : Results.Unauthorized());
        agent.MapPost("/", (AgentUpdateReport report, HttpContext ctx, AgentRegistry reg, UpdatesService s) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            s.Accept(a.MachineName, report);
            return Results.Ok();
        });
    }

    // ---------------- joiners & leavers ----------------

    private static void MapLifecycle(IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/lifecycle").RequireAuthorization(Policies.ManageDirectory);
        g.MapGet("/", (LifecycleService s) => Results.Ok(new { templates = s.Templates(), settings = s.Settings(), history = s.History().Take(200) }));
        g.MapPut("/settings", (LifecycleSettings req, HttpContext ctx, LifecycleService s, IAuditLog audit) => Guarded(async () =>
        {
            var r = s.SaveSettings(req);
            await Audit(audit, ctx, "lifecycle.settings", "joiners-leavers", $"folders={r.RedirectedRoot}; archive={r.ArchiveRoot}; ou={r.DisabledOuDn}");
            return Results.Ok(r);
        }));
        g.MapPost("/templates", (NewRoleTemplate req, HttpContext ctx, LifecycleService s, IAuditLog audit) => Guarded(async () =>
        {
            var t = s.SaveTemplate(null, req);
            await Audit(audit, ctx, "lifecycle.template.add", t.Name, string.Join("; ", t.Groups));
            return Results.Ok(t);
        }));
        g.MapPut("/templates/{id:guid}", (Guid id, NewRoleTemplate req, HttpContext ctx, LifecycleService s, IAuditLog audit) => Guarded(async () =>
        {
            var t = s.SaveTemplate(id, req);
            await Audit(audit, ctx, "lifecycle.template.update", t.Name, string.Join("; ", t.Groups));
            return Results.Ok(t);
        }));
        g.MapDelete("/templates/{id:guid}", async (Guid id, HttpContext ctx, LifecycleService s, IAuditLog audit) =>
        {
            if (!s.DeleteTemplate(id)) return Results.NotFound();
            await Audit(audit, ctx, "lifecycle.template.delete", id.ToString());
            return Results.Ok();
        });
        g.MapPost("/onboard", (OnboardRequest req, HttpContext ctx, LifecycleService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.OnboardAsync(req, Actor(ctx), ct);
            await Audit(audit, ctx, "lifecycle.onboard", r.SamAccountName, string.Join("; ", r.Groups));
            return Results.Ok(r);
        }));
        g.MapPost("/offboard", (OffboardRequest req, HttpContext ctx, LifecycleService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.OffboardAsync(req, Actor(ctx), ct);
            await Audit(audit, ctx, "lifecycle.offboard", r.User, string.Join(", ", r.Steps.Select(x => $"{x.Step}={(x.Ok ? "ok" : "failed")}")), r.Steps.All(x => x.Ok));
            return Results.Ok(r);
        }));
    }

    // ---------------- self-service password reset ----------------

    private static void MapPasswordReset(IEndpointRouteBuilder app)
    {
        // IT side.
        var g = app.MapGroup("/api/sspr");
        g.MapGet("/", (PasswordResetService s) => Results.Ok(s.Overview())).RequireAuthorization(Policies.ResetPasswords);
        g.MapPut("/enabled", async (EnabledBody b, HttpContext ctx, PasswordResetService s, IAuditLog audit) =>
        {
            s.SetEnabled(b.Enabled);
            await Audit(audit, ctx, "sspr.enabled", b.Enabled ? "on" : "off");
            return Results.Ok();
        }).RequireAuthorization(Policies.ManageDirectory);
        g.MapPost("/enroll/{user}", (string user, HttpContext ctx, PasswordResetService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.EnrollAsync(user, Actor(ctx), confirmed: true, ct);
            await Audit(audit, ctx, "sspr.enroll", r.User, "registered by IT");
            return Results.Ok(r);
        })).RequireAuthorization(Policies.ResetPasswords);
        g.MapDelete("/enroll/{user}", async (string user, HttpContext ctx, PasswordResetService s, IAuditLog audit) =>
        {
            if (!s.Remove(user)) return Results.NotFound();
            await Audit(audit, ctx, "sspr.unenroll", user);
            return Results.Ok();
        }).RequireAuthorization(Policies.ResetPasswords);

        // Employee side.
        var me = app.MapGroup("/api/reset/me").RequireAuthorization(EmployeePolicy);
        me.MapGet("/", (HttpContext ctx, PasswordResetService s) =>
            Results.Ok(new { user = Actor(ctx), enrolled = s.IsEnrolled(Actor(ctx)), enabled = s.Overview().Enabled }));
        me.MapPost("/enroll", (HttpContext ctx, PasswordResetService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            if (!s.Overview().Enabled) return Results.BadRequest(new { error = "Self-service password reset is not enabled yet. Please contact IT." });
            var r = await s.EnrollAsync(Actor(ctx), Actor(ctx), confirmed: false, ct);
            await Audit(audit, ctx, "sspr.self-enroll.start", r.User);
            return Results.Ok(new { r.User, r.QrPng, r.Secret });
        }));
        me.MapPost("/confirm", async (CodeBody b, HttpContext ctx, PasswordResetService s, IAuditLog audit) =>
        {
            var ok = s.Confirm(Actor(ctx), b.Code ?? "");
            await Audit(audit, ctx, "sspr.self-enroll.confirm", Actor(ctx), null, ok);
            return ok ? Results.Ok() : Results.BadRequest(new { error = "Wrong code. Check the phone's time and try the newest code. / الكود غير صحيح." });
        });

        // Anonymous: the employee cannot sign in (forgot the password).
        app.MapPost("/api/reset", async (SelfResetRequest req, HttpContext ctx, PasswordResetService s, IAuditLog audit, AlertService alerts, CancellationToken ct) =>
        {
            try
            {
                var user = await s.ResetAsync(req, Ip(ctx), ct);
                await audit.AppendAsync(new AuditEvent(user, "sspr.reset", user, "self-service password reset", true, Ip(ctx)), ct);
                return Results.Ok(new { user });
            }
            catch (ResetRefusedException ex)
            {
                await audit.AppendAsync(new AuditEvent(PasswordResetService.NormalizeUser(req.User) ?? "?", "sspr.reset", req.User ?? "", ex.Message, false, Ip(ctx)), ct);
                return Results.BadRequest(new { error = ex.Message });
            }
        }).AllowAnonymous();
        app.MapGet("/reset", () => Results.Content(ResetPages.Reset, "text/html; charset=utf-8")).AllowAnonymous();
        app.MapGet("/reset/enroll", () => Results.Content(ResetPages.Enroll, "text/html; charset=utf-8")).RequireAuthorization(EmployeePolicy);
        app.MapGet("/reset.js", () => Results.Content(ResetPages.Script, "text/javascript; charset=utf-8")).AllowAnonymous();
    }

    private sealed record EnabledBody(bool Enabled);
    private sealed record CodeBody(string? Code);

    // ---------------- domain controllers ----------------

    private static void MapResilience(IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/resilience");
        g.MapGet("/dcs", (DcHealthService s, CancellationToken ct) => Guarded(async () => Results.Ok(await s.HealthAsync(ct)))).RequireAuthorization(Policies.ViewDirectory);
        g.MapPost("/sites", (NewSiteRequest req, HttpContext ctx, DcHealthService s, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await s.CreateSiteAsync(req, ct);
            await Audit(audit, ctx, "ad.site.create", r.Name, string.Join(", ", r.Subnets));
            return Results.Ok(r);
        })).RequireAuthorization(Policies.ManageDomain);
    }
}
