using System.Runtime.Versioning;
using ServerGuard.Api.Auth;
using ServerGuard.Api.Hosting;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Join;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Api.Endpoints;

/// <summary>Automatic domain join: ServerGuard.Join.exe on a new PC (key-authenticated) + the admin "Join devices" page.</summary>
[SupportedOSPlatform("windows")]
public static class JoinEndpoints
{
    public static WebApplication MapJoinToolEndpoints(this WebApplication app)
    {
        var tool = app.MapGroup("/api/join").AllowAnonymous().RequireRateLimiting("enroll");
        tool.MapPost("/request", async (JoinRequest req, HttpContext ctx, JoinService join, IAuditLog audit, IConfiguration config, CancellationToken ct) =>
        {
            var ip = ctx.Connection.RemoteIpAddress?.MapToIPv4().ToString();
            var local = ctx.Connection.LocalIpAddress is { } l ? (l.IsIPv4MappedToIPv6 ? l.MapToIPv4() : l).ToString() : null;
            try
            {
                var res = await join.RequestAsync(req, ip, $"https://{ctx.Request.Host}", local, config["ServerGuard:Https:Thumbprint"], ct);
                await audit.AppendAsync(new AuditEvent($"join:{req.CurrentName}", "join.provision", res.ComputerName,
                    $"was {req.CurrentName}, OU {res.Ou ?? "(default)"}", true, ip), ct);
                return Results.Ok(res);
            }
            catch (JoinDeniedException ex)
            {
                await audit.AppendAsync(new AuditEvent($"join:{req.CurrentName}", "join.provision", req.CurrentName, ex.Message, false, ip), ct);
                return Results.Json(new JoinError(ex.Message), statusCode: 403);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Core.Execution.PowerShellExecutionException
                                         or Core.Directory.DirectoryValidationException)
            {
                await audit.AppendAsync(new AuditEvent($"join:{req.CurrentName}", "join.provision", req.CurrentName, ex.Message, false, ip), ct);
                return Results.Json(new JoinError(ex.Message), statusCode: 400);
            }
        });
        tool.MapPost("/complete", async (JoinCompletion c, HttpContext ctx, JoinService join, IAuditLog audit, AlertService alerts, CancellationToken ct) =>
        {
            var ip = ctx.Connection.RemoteIpAddress?.MapToIPv4().ToString();
            try
            {
                var r = await join.CompleteAsync(c, ct);
                await audit.AppendAsync(new AuditEvent($"join:{r.ComputerName}", "join.complete", r.ComputerName, c.Message, c.Success, ip), ct);
                if (!c.Success)
                    alerts.Raise($"join-failed:{r.ComputerName}", Severity.Warning, "devices", $"Domain join failed on {r.PreviousName} ({r.ComputerName})", c.Message, r.Branch);
                return Results.Ok();
            }
            catch (JoinDeniedException ex) { return Results.Json(new JoinError(ex.Message), statusCode: 403); }
            catch (KeyNotFoundException ex) { return Results.Json(new JoinError(ex.Message), statusCode: 404); }
        });

        // Public download (contains no secret): copy it to a USB stick for branch PCs.
        app.MapGet("/join/ServerGuard.Join.exe", () =>
        {
            var path = Path.Combine(AppPaths.InstallDirectory, "join", "ServerGuard.Join.exe");
            return File.Exists(path) ? Results.File(path, "application/octet-stream", "ServerGuard.Join.exe") : Results.NotFound();
        }).AllowAnonymous();
        return app;
    }

    public static RouteGroupBuilder MapJoinAdminEndpoints(this RouteGroupBuilder api)
    {
        var g = api.MapGroup("/join").RequireAuthorization(Policies.ManageDomain);

        // ---- branches
        g.MapGet("/branches", (JoinService j) => Results.Ok(j.Branches()));
        g.MapPost("/branches", (BranchRequest req, HttpContext ctx, JoinService j, IAuditLog audit, CancellationToken ct) =>
            EndpointHelpers.Audited(ctx, audit, "join.branch.create", req.Name, async () => await j.CreateBranchAsync(req, ct)));
        g.MapPut("/branches/{id:guid}", (Guid id, BranchRequest req, HttpContext ctx, JoinService j, IAuditLog audit, CancellationToken ct) =>
            EndpointHelpers.Audited(ctx, audit, "join.branch.update", req.Name, async () => await j.UpdateBranchAsync(id, req, ct)));
        g.MapDelete("/branches/{id:guid}", async (Guid id, HttpContext ctx, JoinService j, IAuditLog audit) =>
        {
            if (!j.DeleteBranch(id)) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "join.branch.delete", id.ToString(), null, true, AuthEndpoints.Ip(ctx)));
            return Results.Ok();
        });
        g.MapPost("/branches/{id:guid}/rotate", async (Guid id, HttpContext ctx, JoinService j, IAuditLog audit) =>
        {
            try
            {
                var b = j.RotateKey(id);
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "join.branch.rotate-key", b.Name, null, true, AuthEndpoints.Ip(ctx)));
                return Results.Ok(b);
            }
            catch (KeyNotFoundException) { return Results.NotFound(); }
        });
        g.MapGet("/branches/{id:guid}/commands", async (Guid id, HttpContext ctx, JoinService j, IConfiguration config, CancellationToken ct) =>
        {
            var b = j.Branches().FirstOrDefault(x => x.Id == id);
            if (b is null) return Results.NotFound();
            var thumb = config["ServerGuard:Https:Thumbprint"];
            var pin = string.IsNullOrWhiteSpace(thumb) ? "" : $" --thumbprint {thumb}";
            string Command(string host) => $"ServerGuard.Join.exe --server {PublicUrl.Server(ctx, host)} --key {b.Key}{pin}";
            // ZeroTier branches, and laptops of other branches that also travel ("roaming").
            IReadOnlyList<ZtJoinOption> zt = b.Connection == BranchConnections.ZeroTier || b.RoamingZeroTier
                ? await j.ZeroTierOptionsAsync(id, Command, ct) : [];
            var recommended = zt.FirstOrDefault(o => o.Command is not null && !o.Full);
            string? ztProblem = zt.Count == 0 ? (b.Connection == BranchConnections.ZeroTier ? "zerotierNotConfigured" : null)
                : recommended is null ? (zt.All(o => o.Full) ? "allFull" : "serverNotOnZeroTier") : null;
            // VPN or internal routed branch: the server's office address (reachable through the tunnel/routing before names resolve).
            string? internalCommand = null;
            if (b.Connection is BranchConnections.Vpn or BranchConnections.Lan && await j.ServerLanAddressAsync(ct) is { } lanIp)
                internalCommand = Command(lanIp);
            return Results.Ok(new
            {
                connection = b.Connection, vpnDevice = b.VpnDevice, vpn = internalCommand,
                lan = Command(ctx.Request.Host.Host),
                port = PublicUrl.HttpsPort(ctx),
                zerotier = recommended?.Command, zerotierProblem = ztProblem, zerotierManual = recommended?.Manual ?? false,
                zerotierOptions = zt,
                download = $"https://{ctx.Request.Host}/join/ServerGuard.Join.exe",
            });
        });
        g.MapGet("/history", (JoinService j) => Results.Ok(j.History().AsEnumerable().Reverse().Take(500)));

        // ---- ZeroTier (one or more networks)
        g.MapGet("/zerotier", async (JoinService j, CancellationToken ct) =>
            Results.Ok(new { networks = j.ZeroTierViews(), accounts = j.ZeroTierAccountViews(), server = await j.ServerStatusAsync(ct) }));
        // ZeroTier Central accounts: one API token each, shared by the networks of that account. Tokens are never returned.
        g.MapPost("/zerotier/accounts", async (ZeroTierAccountUpdate u, HttpContext ctx, JoinService j, IAuditLog audit, CancellationToken ct) =>
            await Zt(async () =>
            {
                var v = await j.SaveZeroTierAccountAsync(null, u, ct);
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "join.zerotier.account.add", v.Id.ToString(), v.Name, true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(v);
            }));
        g.MapPut("/zerotier/accounts/{id:guid}", async (Guid id, ZeroTierAccountUpdate u, HttpContext ctx, JoinService j, IAuditLog audit, CancellationToken ct) =>
            await Zt(async () =>
            {
                var v = await j.SaveZeroTierAccountAsync(id, u, ct);
                var what = string.IsNullOrWhiteSpace(u.Token) ? v.Name : $"{v.Name}, new token";
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "join.zerotier.account.settings", v.Id.ToString(), what, true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(v);
            }));
        g.MapDelete("/zerotier/accounts/{id:guid}", async (Guid id, HttpContext ctx, JoinService j, IAuditLog audit, CancellationToken ct) =>
            await Zt(async () =>
            {
                if (!await j.DeleteZeroTierAccountAsync(id, ct)) return Results.NotFound();
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "join.zerotier.account.delete", id.ToString(), null, true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok();
            }));
        g.MapGet("/zerotier/accounts/{id:guid}/networks", async (Guid id, JoinService j, CancellationToken ct) =>
            await Zt(async () => Results.Ok(await j.DiscoverZeroTierAsync(id, ct))));
        g.MapPost("/zerotier/networks", async (ZeroTierNetworkUpdate u, HttpContext ctx, JoinService j, IAuditLog audit, CancellationToken ct) =>
            await Zt(async () =>
            {
                var v = await j.SaveZeroTierNetworkAsync(null, u, ct);
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "join.zerotier.add", v.NetworkId, $"{v.Name}, mode={v.Mode}", true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(v);
            }));
        g.MapPut("/zerotier/networks/{id:guid}", async (Guid id, ZeroTierNetworkUpdate u, HttpContext ctx, JoinService j, IAuditLog audit, CancellationToken ct) =>
            await Zt(async () =>
            {
                var v = await j.SaveZeroTierNetworkAsync(id, u, ct);
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "join.zerotier.settings", v.NetworkId, $"{v.Name}, mode={v.Mode}", true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(v);
            }));
        g.MapDelete("/zerotier/networks/{id:guid}", async (Guid id, HttpContext ctx, JoinService j, IAuditLog audit, CancellationToken ct) =>
        {
            if (!await j.DeleteZeroTierNetworkAsync(id, ct)) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "join.zerotier.delete", id.ToString(), null, true, AuthEndpoints.Ip(ctx)), ct);
            return Results.Ok();
        });
        g.MapPost("/zerotier/networks/{id:guid}/test", async (Guid id, JoinService j, CancellationToken ct) => await Zt(async () => Results.Ok(await j.TestZeroTierAsync(id, ct))));
        g.MapGet("/zerotier/networks/{id:guid}/members", async (Guid id, JoinService j, CancellationToken ct) => await Zt(async () => Results.Ok(await j.MembersAsync(id, ct))));
        g.MapPost("/zerotier/networks/{id:guid}/members/{node}/{action:regex(^(approve|reject)$)}",
            async (Guid id, string node, string action, HttpContext ctx, JoinService j, IAuditLog audit, AlertService alerts, CancellationToken ct) =>
            await Zt(async () =>
            {
                if (action == "approve") await j.ApproveAsync(id, node, ct);
                else await j.RejectAsync(id, node, ct);
                alerts.Resolve($"zt-pending:{node}");
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), $"join.zerotier.{action}", node, j.Network(id).NetworkId, true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok();
            }));
        g.MapPost("/zerotier/private", async (HttpContext ctx, JoinService j, IAuditLog audit, CancellationToken ct) =>
            await Zt(async () =>
            {
                var n = await j.SetZeroTierPrivateAsync(ct);
                await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "join.zerotier.private-profile", null, $"{n} adapter(s)", true, AuthEndpoints.Ip(ctx)), ct);
                return Results.Ok(new { changed = n });
            }));
        return api;
    }

    private static async Task<IResult> Zt(Func<Task<IResult>> action)
    {
        try { return await action(); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (Exception ex) when (ex is ZeroTierException or InvalidOperationException or ArgumentException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }
}

/// <summary>Raises an alert for every device waiting for ZeroTier approval (so it reaches email/Telegram too).</summary>
[SupportedOSPlatform("windows")]
public sealed class JoinMonitor(JoinService join, AlertService alerts, IAuditLog audit, TimeProvider clock, ILogger<JoinMonitor> logger) : BackgroundService
{
    /// <summary>Alert after this long without contact to the ZeroTier controller (a blip is normal).</summary>
    public static readonly TimeSpan AlertAfter = TimeSpan.FromMinutes(5);
    /// <summary>Restart ZeroTier on this server after this long (restarting fixed the real outage); at most once an hour.</summary>
    public static readonly TimeSpan RestartAfter = TimeSpan.FromMinutes(15);

    private readonly Dictionary<string, DateTimeOffset> _badSince = [];
    private DateTimeOffset _lastRestart = DateTimeOffset.MinValue;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        string? lastError = null;
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await CheckServerZeroTierAsync(stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Server ZeroTier check failed"); }
            try { CheckBranches(); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Branch check failed"); }
            try
            {
                var active = new HashSet<string>();
                var errors = new List<string>();
                foreach (var n in join.ZeroTierNetworks().Where(n => n.Mode is "central" or "selfHosted")) // manual mode has no API to poll
                {
                    try
                    {
                        foreach (var m in (await join.MembersAsync(n.Id, stoppingToken)).Where(m => !m.Authorized))
                        {
                            var key = $"zt-pending:{m.NodeId}";
                            active.Add(key);
                            alerts.Raise(key, Severity.Info, "devices", $"Device {m.NodeId} is waiting for ZeroTier approval ({n.Name})",
                                $"Approve it on the Join devices page if you are setting up this PC.{(m.PhysicalAddress is { } p ? $" Public IP: {p}" : "")}", "zerotier");
                        }
                    }
                    catch (Exception ex) when (ex is ZeroTierException or InvalidOperationException or HttpRequestException)
                    {
                        errors.Add($"{n.Name}: {ex.Message}");
                        // Keep the alerts of a network we could not read (its devices may still be waiting).
                        foreach (var k in alerts.List(openOnly: true).Where(a => a.Key.StartsWith("zt-pending:", StringComparison.Ordinal))) active.Add(k.Key);
                    }
                }
                alerts.ResolveOthers("zt-pending:", active);
                var error = errors.Count == 0 ? null : string.Join(" | ", errors);
                if (error is not null && error != lastError) logger.LogWarning("ZeroTier poll failed: {Error}", error);
                lastError = error;
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Join monitor tick failed"); }
            try { await Task.Delay(TimeSpan.FromSeconds(60), stoppingToken); } catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>
    /// A branch whose devices ALL went silent at about the same time has lost its link (site-to-site VPN, ZeroTier or
    /// internet). Devices shutting down one by one at the end of the day do not trigger it (their last reports are spread out).
    /// </summary>
    private void CheckBranches()
    {
        var now = clock.GetUtcNow();
        var active = new HashSet<string>();
        foreach (var b in join.Health())
        {
            var key = $"branch-down:{b.BranchId}";
            if (b.Online > 0 || b.Devices < 2) continue;
            var seen = join.LastSeenOf(b.Machines).Where(t => now - t < TimeSpan.FromHours(2)).ToList();
            if (seen.Count < 2 || now - seen.Max() < TimeSpan.FromMinutes(10) || seen.Max() - seen.Min() > TimeSpan.FromMinutes(3)) continue;
            active.Add(key);
            var hint = b.Connection switch
            {
                BranchConnections.Vpn => VpnDevices.Hint(b.VpnDevice),
                BranchConnections.ZeroTier => "Check ZeroTier (Join devices > ZeroTier) and the branch internet.",
                BranchConnections.Lan => "Check the internal link to this site (switch/fiber/radio between the buildings, VLAN routing).",
                _ => "Check the network at this site.",
            };
            alerts.Raise(key, Severity.Critical, "devices", $"Branch {b.Name} is unreachable",
                $"All {seen.Count} recently active devices stopped reporting at about {seen.Max():HH:mm} UTC. {hint}", b.Name);
        }
        alerts.ResolveOthers("branch-down:", active);
    }

    /// <summary>
    /// Branch PCs reach the domain controller only through this server's ZeroTier. If it loses a network's controller (seen in
    /// production: "Last Seen 2 hours", branch PCs then could not sign in), raise a critical alert per network and restart
    /// ZeroTier here (one service for all networks: at most once an hour).
    /// </summary>
    private async Task CheckServerZeroTierAsync(CancellationToken ct)
    {
        var active = new HashSet<string>();
        try
        {
            if (!ZeroTierLocal.Installed) { _badSince.Clear(); return; }
            var names = join.ZeroTierNetworks().ToDictionary(n => n.NetworkId, n => n.Name);
            var now = clock.GetUtcNow();
            foreach (var (nwid, h) in await join.ZeroTierHealthAsync(ct))
            {
                var key = $"zt-server:{nwid}";
                if (h.Unknown || h.Healthy)
                {
                    if (_badSince.Remove(nwid) && h.Healthy) logger.LogInformation("ZeroTier network {Network} on this server is healthy again", nwid);
                    continue;
                }
                var since = _badSince.TryGetValue(nwid, out var t) ? t : _badSince[nwid] = now;
                var down = now - since;
                logger.LogWarning("ZeroTier {Network} unhealthy for {Minutes:0} min: {Problem}", nwid, down.TotalMinutes, h.Problem);
                if (down < AlertAfter) { if (alerts.List(openOnly: true).Any(a => a.Key == key)) active.Add(key); continue; }

                var restarted = "";
                if (down >= RestartAfter && now - _lastRestart > TimeSpan.FromHours(1))
                {
                    _lastRestart = now;
                    try
                    {
                        await ZeroTierLocal.RestartAsync(ct);
                        restarted = $" ServerGuard restarted the ZeroTier service at {now:HH:mm} UTC.";
                        await audit.AppendAsync(new AuditEvent("ServerGuard", "zerotier.server.restart", Environment.MachineName, h.Problem, true), ct);
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or System.ServiceProcess.TimeoutException)
                    {
                        restarted = $" Automatic restart of ZeroTier failed: {ex.Message}";
                        await audit.AppendAsync(new AuditEvent("ServerGuard", "zerotier.server.restart", Environment.MachineName, ex.Message, false), ct);
                    }
                }
                active.Add(key);
                alerts.Raise(key, Severity.Critical, "devices", $"ZeroTier network {names.GetValueOrDefault(nwid, nwid)} is not connected on the server: its branch PCs cannot reach the domain",
                    $"{h.Problem} For {down.TotalMinutes:0} minutes.{restarted} Check internet access and UDP 9993 for this server on the firewall.", "zerotier");
            }
            foreach (var gone in _badSince.Keys.Where(k => !names.ContainsKey(k)).ToList()) _badSince.Remove(gone);
        }
        finally
        {
            alerts.ResolveOthers("zt-server", active); // also the single-network alert key of 1.7 ("zt-server")
        }
    }
}
