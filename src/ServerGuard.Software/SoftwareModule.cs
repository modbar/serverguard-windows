using System.Net;
using System.Runtime.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Core.Software;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Software;

public sealed record UrgentRequest(bool Urgent);

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class SoftwareModule
{
    public static IServiceCollection AddServerGuardSoftware(this IServiceCollection services)
    {
        services.AddSingleton<SoftwareCatalog>();
        services.AddSingleton<ServerGuard.Infrastructure.Join.IResetKitPackages>(sp => new SoftwareResetKitPackages(sp.GetRequiredService<SoftwareCatalog>()));
        services.AddSingleton<AgentRollout>();
        services.AddSingleton<UserFolders>();
        services.AddSingleton<SoftwareInventory>();
        services.AddSingleton(sp => new InstallCodeService(
            sp.GetRequiredService<AgentRegistry>(), sp.GetRequiredService<IAuditLog>(), sp.GetRequiredService<AlertService>(),
            sp.GetRequiredService<TimeProvider>(),
            async ct => [.. (await sp.GetRequiredService<DomainService>().GetDomainInfoAsync(ct)).DomainControllers.Select(d => d.HostName)]));
        services.AddSingleton<IInstallCodeChat>(sp => sp.GetRequiredService<InstallCodeService>());
        services.AddSingleton(sp =>
        {
            var dp = new Distribution.DistributionPointService(
                sp.GetRequiredService<ServerGuard.Infrastructure.Join.JoinService>(), sp.GetRequiredService<AgentRegistry>(), sp.GetRequiredService<SoftwareCatalog>(),
                sp.GetRequiredService<ServerGuard.Infrastructure.Storage.SecretBox>(),
                () => sp.GetService<ServerGuard.Infrastructure.Join.ResetJoinService>()?.Settings() is { } kit
                    ? new[] { kit.AnyDeskPackageId, kit.ZeroTierPackageId }.OfType<Guid>() : [],
                ct => sp.GetRequiredService<DomainService>().GetDomainInfoAsync(ct), sp.GetRequiredService<TimeProvider>());
            // The Windows image for "Install fresh Windows and join" travels through the branch distribution point too.
            if (sp.GetService<ServerGuard.Infrastructure.Join.WindowsImageService>() is { } images)
            {
                dp.ImageContent = images.Content;
                dp.ImageFile = sha => images.FilePath(sha) is { } f && File.Exists(f) ? f : null;
            }
            // Branch backup: the sets the DP keeps and what it holds (resolved late: branch backup needs the DP service).
            dp.BackupSetsFor = id => sp.GetService<BranchBackup.BranchBackupService>()?.SetsForDp(id) ?? [];
            dp.OnBackupState = (id, held) => sp.GetService<BranchBackup.BranchBackupService>()?.DpHolds(id, held);
            dp.BackupRetentionDays = () => sp.GetService<BranchBackup.BranchBackupService>()?.RetentionDays() ?? Core.Backup.BranchBackupRules.DefaultRetentionDays;
            return dp;
        });
        services.AddSingleton(sp =>
        {
            var b = new BranchBackup.BranchBackupService(sp.GetRequiredService<Distribution.DistributionPointService>(),
                sp.GetRequiredService<ServerGuard.Infrastructure.Join.JoinService>(), sp.GetRequiredService<AgentRegistry>(),
                sp.GetRequiredService<ServerGuard.Infrastructure.Storage.SecretBox>(), sp.GetRequiredService<AlertService>(), sp.GetRequiredService<TimeProvider>());
            b.WireTo(sp.GetRequiredService<Distribution.DistributionPointService>(), sp.GetService<ServerGuard.Infrastructure.Join.ResetJoinService>());
            return b;
        });
        services.AddSingleton(sp => new BranchBackup.BranchBackupHqStore(sp.GetRequiredService<BranchBackup.BranchBackupService>(),
            () => new DriveInfo(Path.GetPathRoot(Path.GetFullPath(ServerGuard.Infrastructure.Storage.JsonFile.DataDirectory))!).AvailableFreeSpace,
            sp.GetRequiredService<TimeProvider>()));
        return services;
    }

    internal static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    internal static string? Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString();
    /// <summary>ServerGuard roles of the signed-in user (claim GovernanceModule.RoleClaim).</summary>
    private static string[] Roles(HttpContext c) => [.. c.User.FindAll("sg:role").Select(x => x.Value).Distinct()];

    /// <summary>The address domain computers use for the agent: this server's DNS name on the HTTPS port Kestrel listens on.</summary>
    private static string ServerUrl(HttpContext ctx)
    {
        var port = ctx.Request.Host.Port ?? 443;
        foreach (var a in ctx.RequestServices.GetService<IServer>()?.Features.Get<IServerAddressesFeature>()?.Addresses ?? [])
            if (a.StartsWith("https://", StringComparison.OrdinalIgnoreCase) && int.TryParse(a[(a.LastIndexOf(':') + 1)..].TrimEnd('/'), out var p)) { port = p; break; }
        string host;
        try { host = Dns.GetHostEntry("").HostName; } catch (System.Net.Sockets.SocketException) { host = Environment.MachineName; }
        return port == 443 ? $"https://{host}" : $"https://{host}:{port}";
    }

    internal static AgentRecord? AgentOf(HttpContext ctx, AgentRegistry reg)
    {
        var id = Guid.TryParse(ctx.Request.Headers["X-Agent-Id"], out var g) ? g : Guid.Empty;
        var auth = ctx.Request.Headers.Authorization.ToString();
        return reg.Authenticate(id, auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : null);
    }

    internal static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (Exception ex) when (ex is InvalidOperationException or PowerShellExecutionException or DirectoryValidationException or IOException or UnauthorizedAccessException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>One alert per package while any computer reports a failure (it notifies once; resolves when none fail any more).</summary>
    private static void AlertOnFailures(SoftwareCatalog c, AlertService alerts, string machine, IReadOnlyList<PackageStatusReport> reports)
    {
        var status = c.Status();
        foreach (var id in reports.Select(r => r.PackageId).Distinct())
        {
            if (c.Packages().FirstOrDefault(p => p.Id == id) is not { } p) continue;
            var failed = status.Where(s => s.PackageId == id && s.State == PackageStates.Failed).ToList();
            var key = $"software-failed:{id:N}";
            if (failed.Count == 0) { alerts.Resolve(key); continue; }
            var last = reports.LastOrDefault(r => r.PackageId == id && r.State == PackageStates.Failed);
            alerts.Raise(key, failed.Count >= 5 ? Severity.Critical : Severity.Warning, "software",
                $"{p.Name} {p.Version}: failed on {failed.Count} computer(s)",
                last is null ? string.Join(", ", failed.Select(f => f.Machine).Take(10)) : $"{machine}: {last.Message ?? "exit " + last.ExitCode}", machine);
        }
    }

    public static IEndpointRouteBuilder MapServerGuardSoftware(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/software").RequireAuthorization(Policies.ManageDomain);

        // ---- agent rollout (GPO startup script)
        g.MapGet("/rollout", (AgentRollout r, CancellationToken ct) => Guarded(async () => Results.Ok(await r.StatusAsync(ct))));
        g.MapPost("/rollout", (RolloutRequest req, HttpContext ctx, AgentRollout r, AgentRegistry agents, IConfiguration config, IAuditLog audit, CancellationToken ct) =>
            Guarded(async () =>
            {
                var exe = Path.Combine(Path.GetDirectoryName(Environment.ProcessPath) ?? AppContext.BaseDirectory, "agent", "ServerGuard.Agent.exe");
                var status = await r.DeployAsync(req, ServerUrl(ctx), agents.EnrollmentKey(), config["ServerGuard:Https:Thumbprint"], exe, ct);
                await audit.AppendAsync(new AuditEvent(Actor(ctx), "software.agent-rollout", AgentRollout.GpoName, string.Join("; ", req.TargetDns), true, Ip(ctx)), ct);
                return Results.Ok(status);
            }));

        // ---- redirected user folders (share prepared here; Folder Redirection GPO set in Group Policy Management)
        g.MapPost("/user-folders", (UserFoldersRequest req, HttpContext ctx, UserFolders f, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var r = await f.PrepareAsync(req, ct);
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "software.user-folders.prepare", r.Unc, r.Path, true, Ip(ctx)), ct);
            return Results.Ok(r);
        }));

        // ---- catalogue
        g.MapGet("/", (SoftwareCatalog c) => Results.Ok(c.Summary()));
        g.MapPost("/packages", (NewPackage req, HttpContext ctx, SoftwareCatalog c, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var p = await c.CreateAsync(req, Actor(ctx), ct);
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "software.package.add", $"{p.Name} {p.Version}", p.Ready ? $"SHA-256 {p.Sha256}" : "waiting for upload", true, Ip(ctx)), ct);
            return Results.Ok(p);
        }));
        // Raw body upload (no multipart limits): installers can be several GB.
        g.MapPut("/packages/{id:guid}/file", (Guid id, string fileName, HttpContext ctx, SoftwareCatalog c, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit) limit.MaxRequestBodySize = null;
            var p = await c.StoreFileAsync(id, fileName, ctx.Request.Body, ct);
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "software.package.upload", $"{p.Name} {p.Version}", $"{p.FileName} {p.Size} bytes SHA-256 {p.Sha256}", true, Ip(ctx)), ct);
            return Results.Ok(p);
        }));
        g.MapDelete("/packages/{id:guid}", async (Guid id, HttpContext ctx, SoftwareCatalog c, IAuditLog audit) =>
        {
            var name = c.Packages().FirstOrDefault(p => p.Id == id) is { } p ? $"{p.Name} {p.Version}" : id.ToString();
            if (!c.Delete(id)) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "software.package.delete", name, null, true, Ip(ctx)));
            return Results.Ok();
        });
        g.MapPost("/assignments", (NewAssignment req, HttpContext ctx, SoftwareCatalog c, IAuditLog audit) => Guarded(async () =>
        {
            var a = c.Assign(req, Actor(ctx));
            var p = c.Packages().First(x => x.Id == a.PackageId);
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "software.assign", $"{p.Name} {p.Version}", $"{a.Target}: {a.Label}", true, Ip(ctx)));
            return Results.Ok(a);
        }));
        g.MapDelete("/assignments/{id:guid}", async (Guid id, HttpContext ctx, SoftwareCatalog c, IAuditLog audit) =>
        {
            if (!c.Unassign(id)) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "software.unassign", id.ToString(), null, true, Ip(ctx)));
            return Results.Ok();
        });
        // ---- inventory (what is installed, from the agents) and licence counts
        g.MapGet("/inventory", (SoftwareInventory inv, string? q) =>
            Results.Ok(inv.Inventory().Where(r => string.IsNullOrWhiteSpace(q) || r.Name.Contains(q.Trim(), StringComparison.OrdinalIgnoreCase)
                || (r.Publisher?.Contains(q.Trim(), StringComparison.OrdinalIgnoreCase) ?? false)).Take(1000)));
        g.MapGet("/licences", (SoftwareInventory inv) => Results.Ok(inv.LicenceReport()));
        g.MapPost("/licences", (NewLicence req, HttpContext ctx, SoftwareInventory inv, IAuditLog audit) => Guarded(async () =>
        {
            var l = inv.AddLicence(req);
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "software.licence.set", l.Product, $"{l.Owned} owned", true, Ip(ctx)));
            return Results.Ok(l);
        }));
        g.MapDelete("/licences/{id:guid}", async (Guid id, HttpContext ctx, SoftwareInventory inv, IAuditLog audit) =>
        {
            if (!inv.RemoveLicence(id)) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "software.licence.delete", id.ToString(), null, true, Ip(ctx)));
            return Results.Ok();
        });

        g.MapGet("/status", (SoftwareCatalog c, Distribution.DistributionPointService dp, TimeProvider clock, Guid? packageId) =>
        {
            var reported = c.Status();
            // PCs holding back for their branch distribution point's next sync (non-urgent packages it does not have yet).
            var waiting = dp.Waiting().SelectMany(w => w.Value.Select(id => new DeviceStatus { Machine = w.Key, PackageId = id, State = "waiting", At = clock.GetUtcNow() }))
                .Where(w => !reported.Any(r => r.PackageId == w.PackageId && string.Equals(r.Machine, w.Machine, StringComparison.OrdinalIgnoreCase)));
            return Results.Ok(reported.Concat(waiting).Where(s => packageId is null || s.PackageId == packageId).OrderBy(s => s.Machine));
        });
        g.MapPost("/packages/{id:guid}/urgent", (Guid id, UrgentRequest req, HttpContext ctx, SoftwareCatalog c, IAuditLog audit, CancellationToken ct) => Guarded(async () =>
        {
            var p = await c.SetUrgentAsync(id, req.Urgent);
            await audit.AppendAsync(new AuditEvent(Actor(ctx), "software.package.urgent", $"{p.Name} {p.Version}", req.Urgent ? "on" : "off", true, Ip(ctx)), ct);
            return Results.Ok(p);
        }));
        Distribution.DistributionEndpoints.MapDistributionPoints(app);
        BranchBackup.BranchBackupEndpoints.MapBranchBackup(app);

        // ---- agents
        var agent = app.MapGroup("/api/agent/software").AllowAnonymous();
        agent.MapGet("/", async (HttpContext ctx, AgentRegistry reg, SoftwareCatalog c, Distribution.DistributionPointService dp, string? users, CancellationToken ct) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            var supportsUninstall = PackageRules.VersionAtLeast(a.Last?.AgentVersion, "1.8.0");
            var signedIn = (users ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var list = await c.ForComputerAsync(a.MachineName, signedIn, ct, supportsUninstall);
            return Results.Ok(await dp.ApplySourcesAsync(a.Id, list, ct, signedIn)); // branch distribution point first, or wait for it (agents 1.26+)
        });
        agent.MapGet("/{id:guid}/file", (Guid id, HttpContext ctx, AgentRegistry reg, SoftwareCatalog c) =>
        {
            if (AgentOf(ctx, reg) is null) return Results.Unauthorized();
            var p = c.Packages().FirstOrDefault(x => x.Id == id && x.Ready);
            return p is null || !File.Exists(c.FilePath(p)) ? Results.NotFound()
                : Results.File(c.FilePath(p), "application/octet-stream", p.FileName, enableRangeProcessing: true);
        });
        agent.MapPost("/status", (List<PackageStatusReport> reports, HttpContext ctx, AgentRegistry reg, SoftwareCatalog c, AlertService alerts) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            c.Report(a.MachineName, reports);
            AlertOnFailures(c, alerts, a.MachineName, reports);
            return Results.Ok();
        });

        // ---- technician install codes: the technician gets a code (here or from Telegram), the agent checks it
        app.MapPost("/api/install-codes/{agentId:guid}", (Guid agentId, HttpContext ctx, InstallCodeService codes, CancellationToken ct) => Guarded(async () =>
        {
            try { return Results.Ok(await codes.IssueAsync(Actor(ctx), Roles(ctx), agentId, "web", ct)); }
            catch (UnauthorizedAccessException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status403Forbidden); }
            catch (InvalidOperationException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status429TooManyRequests); }
        })).RequireAuthorization(Policies.ViewDashboard);

        var inst = app.MapGroup("/api/agent/install-codes").AllowAnonymous();
        inst.MapPost("/redeem", async (InstallRedeemRequest req, HttpContext ctx, AgentRegistry reg, InstallCodeService codes, CancellationToken ct) =>
            AgentOf(ctx, reg) is { } a ? Results.Ok(await codes.RedeemAsync(a, req, ct)) : Results.Unauthorized());
        inst.MapPost("/revoke", async (InstallRevokeRequest req, HttpContext ctx, AgentRegistry reg, InstallCodeService codes, CancellationToken ct) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            await codes.RevokeAsync(a, req.Code, ct);
            return Results.Ok();
        });
        inst.MapPost("/override", async (InstallOverrideRequest req, HttpContext ctx, AgentRegistry reg, InstallCodeService codes, CancellationToken ct) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            if (ctx.RequestServices.GetService<IChatMessenger>() is not { } chat) return Results.Ok(new InstallOverrideResponse(false, InstallReasons.NoTelegram));
            var (res, pin, owner) = await codes.RequestOverrideAsync(a, req, ct);
            if (!res.Ok || pin is null || owner is null) return Results.Ok(res);
            var shown = InstallRules.Display(pin);
            var sent = await chat.MessageUserAsync(owner,
                $"⚠ تخطّي الأنتي فيروس لـ {req.FileName} على {a.MachineName}؟\nالتهديد: {req.Threat}\nPIN: {shown} (5 دقايق)\n" +
                $"⚠ Override antivirus for {req.FileName} on {a.MachineName}? Threat: {req.Threat}. PIN: {shown} (5 min)", ct);
            if (!sent) return Results.Ok(new InstallOverrideResponse(false, InstallReasons.NoTelegram));
            await chat.MessageRoleAsync(ServerGuard.Core.Security.Roles.SuperAdmin,
                $"ℹ {owner} طلب تخطّي الأنتي فيروس لـ {req.FileName} على {a.MachineName} ({req.Threat}). / " +
                $"{owner} asked to override antivirus for {req.FileName} on {a.MachineName} ({req.Threat}).", owner, ct);
            return Results.Ok(res);
        });
        inst.MapPost("/result", async (InstallResultReport req, HttpContext ctx, AgentRegistry reg, InstallCodeService codes, CancellationToken ct) =>
        {
            if (AgentOf(ctx, reg) is not { } a) return Results.Unauthorized();
            await codes.ReportAsync(a, req, ct);
            return Results.Ok();
        });
        return app;
    }
}
