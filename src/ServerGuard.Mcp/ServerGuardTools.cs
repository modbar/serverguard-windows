using System.ComponentModel;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using ModelContextProtocol.Server;
using ServerGuard.Core.Activity;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Directory;
using ServerGuard.Infrastructure.Activity;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Security;
using ServerGuard.Insights;

namespace ServerGuard.Mcp;

public sealed class McpAccessDeniedException(string message) : Exception(message);

/// <summary>
/// Tools for AI agents. Read tools need scope "read", actions need "manage", employee activity needs "activity".
/// Every action and every activity read is written to the audit log as "mcp:&lt;token name&gt;".
/// Actions are the same fixed operations the dashboard offers (no scripts, no arbitrary commands).
/// </summary>
[McpServerToolType]
public sealed class ServerGuardTools(
    IHttpContextAccessor http, IAuditLog audit, AlertService alerts, AgentRegistry agents, DirectoryService directory,
    DetectionStore detections, FirewallService firewall, BackupStore backups, BackupEngine backupEngine,
    ActivityStore activity, WebInsights insights, TimeProvider clock)
{
    private ClaimsPrincipal User => http.HttpContext?.User ?? new ClaimsPrincipal();
    private string Actor => User.Identity?.Name ?? "mcp:?";
    private string? Ip => http.HttpContext?.Connection.RemoteIpAddress?.ToString();

    private void Require(string scope)
    {
        if (!User.HasClaim(ApiTokenAuthenticationHandler.ScopeClaim, scope))
            throw new McpAccessDeniedException($"This API token does not have the '{scope}' scope.");
    }

    private Task Audit(string action, string? target, string? details, bool success = true) =>
        audit.AppendAsync(new AuditEvent(Actor, $"mcp.{action}", target, details, success, Ip));

    // ------------------------------------------------------------------ read

    [McpServerTool(Name = "get_overview", ReadOnly = true), Description("Overall status: devices online, open alerts by severity, last result of each backup job.")]
    public object GetOverview()
    {
        Require(McpScopes.Read);
        var list = agents.List();
        var open = alerts.List(openOnly: true);
        var history = backups.History();
        return new
        {
            devices = new { total = list.Count, online = list.Count(a => a.Online), offline = list.Where(a => !a.Online).Select(a => a.MachineName).Take(50) },
            alerts = new
            {
                critical = open.Count(a => a.Severity == Severity.Critical), warning = open.Count(a => a.Severity == Severity.Warning),
                info = open.Count(a => a.Severity == Severity.Info),
            },
            backups = backups.Jobs().Select(j => new
            {
                j.Name, j.Enabled,
                last = history.FirstOrDefault(r => r.JobId == j.Id && r.Status != RunStatus.Running) is { } r
                    ? new { status = r.Status.ToString(), r.StartedUtc, r.Error } : null,
            }),
        };
    }

    [McpServerTool(Name = "list_alerts", ReadOnly = true), Description("Alerts (open ones by default), most severe first.")]
    public object ListAlerts([Description("Include resolved alerts too")] bool includeResolved = false, [Description("Max results")] int limit = 50)
    {
        Require(McpScopes.Read);
        return alerts.List(openOnly: !includeResolved).Take(Math.Clamp(limit, 1, 500))
            .Select(a => new { a.Key, severity = a.Severity.ToString(), a.Category, a.Title, a.Detail, a.Source, a.RaisedUtc, a.LastSeenUtc, a.ResolvedUtc, a.AcknowledgedBy, a.Count });
    }

    [McpServerTool(Name = "list_devices", ReadOnly = true), Description("Computers with the ServerGuard agent: online state, user, CPU/RAM/disk, Defender, updates.")]
    public object ListDevices([Description("Filter by computer name, user or IP (contains)")] string? search = null)
    {
        Require(McpScopes.Read);
        return agents.List().Where(a => string.IsNullOrWhiteSpace(search)
                || new[] { a.MachineName, a.LastIp, a.Os }.Concat(a.LoggedOnUsers).Any(v => v?.Contains(search, StringComparison.OrdinalIgnoreCase) == true))
            .Select(a => new
            {
                a.MachineName, a.Online, a.LastSeenUtc, a.LastIp, a.Os, a.AgentVersion, a.CpuPercent, a.MemoryPercent, worstDiskPercent = a.WorstDiskPercent,
                users = a.LoggedOnUsers, defender = a.Defender, a.LastUpdateInstalled, a.RebootPending,
            });
    }

    [McpServerTool(Name = "search_users", ReadOnly = true), Description("Active Directory users: name, logon, department, enabled/locked, last logon.")]
    public async Task<object> SearchUsers([Description("Text to find in logon name, name, e-mail, department or title")] string? query = null,
        [Description("Only locked, disabled or password-expired accounts")] bool problemsOnly = false, CancellationToken ct = default)
    {
        Require(McpScopes.Read);
        var users = await directory.GetUsersAsync(null, ct);
        return users.Where(u => (string.IsNullOrWhiteSpace(query)
                    || new[] { u.SamAccountName, u.Name, u.DisplayName, u.Email, u.Department, u.Title }.Any(v => v?.Contains(query, StringComparison.OrdinalIgnoreCase) == true))
                && (!problemsOnly || u.LockedOut || !u.Enabled || u.PasswordExpired))
            .Take(200)
            .Select(u => new { u.SamAccountName, u.DisplayName, u.Department, u.Title, u.Email, u.Enabled, u.LockedOut, u.PasswordExpired, u.LastLogon, u.DistinguishedName });
    }

    [McpServerTool(Name = "list_security_detections", ReadOnly = true), Description("Attacks detected from the Windows security logs (brute force, password spray, Kerberoasting, ransomware decoys...).")]
    public object ListDetections([Description("Look back this many hours")] int hours = 24)
    {
        Require(McpScopes.Read);
        var since = clock.GetUtcNow().AddHours(-Math.Clamp(hours, 1, 24 * 90));
        return detections.List(2000).Where(d => d.Time >= since)
            .Select(d => new { d.Kind, severity = d.Severity.ToString(), d.Title, d.Detail, d.Time, d.SourceIp, d.User });
    }

    [McpServerTool(Name = "list_blocked_ips", ReadOnly = true), Description("IP addresses blocked on the Windows Firewall by ServerGuard.")]
    public object ListBlockedIps()
    {
        Require(McpScopes.Read);
        return firewall.List();
    }

    [McpServerTool(Name = "backup_history", ReadOnly = true), Description("Recent backup runs (newest first) with status, size and errors.")]
    public object BackupHistory([Description("Max results")] int limit = 20)
    {
        Require(McpScopes.Read);
        return backups.History().Take(Math.Clamp(limit, 1, 200))
            .Select(r => new { r.JobName, status = r.Status.ToString(), r.Trigger, r.StartedUtc, r.FinishedUtc, r.ArchiveBytes, r.FileCount, r.Verified, r.CopiedTo, r.Error });
    }

    // ------------------------------------------------------------------ activity (personal data)

    [McpServerTool(Name = "top_websites", ReadOnly = true),
     Description("Most used websites for the whole company and per user over a period (from browser history). Includes sites new in the period and a suggested allow-list.")]
    public async Task<object> TopWebsites([Description("Look back this many days")] int days = 7, [Description("Only users whose name contains this")] string? user = null,
        [Description("Top sites per user")] int perUser = 10)
    {
        Require(McpScopes.Activity);
        var to = clock.GetUtcNow();
        var from = to.AddDays(-Math.Clamp(days, 1, 90));
        var report = insights.Analyze(from, to, new WebInsightsOptions(TopPerUser: Math.Clamp(perUser, 3, 50), User: string.IsNullOrWhiteSpace(user) ? null : user));
        await Audit("activity.top_websites", user, $"{days} days");
        return report;
    }

    [McpServerTool(Name = "search_activity", ReadOnly = true),
     Description("Employee activity records: websites (web), downloads, files opened/changed, file-share access (share), DNS lookups (dns).")]
    public async Task<object> SearchActivity([Description("web, download, file-open, file-change, share or dns")] string? kind = null,
        [Description("User name contains")] string? user = null, [Description("Computer name contains")] string? machine = null,
        [Description("Text in the URL, file path or details")] string? text = null, [Description("Look back this many hours")] int hours = 24,
        [Description("Max results")] int limit = 100)
    {
        Require(McpScopes.Activity);
        if (kind is not null && !ActivityKinds.All.Contains(kind)) throw new ArgumentException($"Unknown kind '{kind}'.");
        var to = clock.GetUtcNow();
        var items = activity.Query(new ActivityQuery(to.AddHours(-Math.Clamp(hours, 1, 24 * 90)), to, kind, machine, user, text, Math.Clamp(limit, 1, 1000)));
        await Audit("activity.search", user ?? machine, $"kind={kind} text={text} hours={hours}");
        return items;
    }

    // ------------------------------------------------------------------ actions

    [McpServerTool(Name = "acknowledge_alert", Destructive = false), Description("Mark an open alert as acknowledged (it stays open until the condition clears).")]
    public async Task<string> AcknowledgeAlert([Description("Alert key from list_alerts")] string key)
    {
        Require(McpScopes.Manage);
        var ok = alerts.Acknowledge(key, Actor);
        await Audit("alert.ack", key, null, ok);
        return ok ? "Acknowledged." : "No open alert with that key.";
    }

    [McpServerTool(Name = "unlock_user", Destructive = false), Description("Unlock an Active Directory account locked by wrong passwords.")]
    public async Task<string> UnlockUser([Description("Logon name (sAMAccountName)")] string user, CancellationToken ct = default)
    {
        Require(McpScopes.Manage);
        try
        {
            await directory.UnlockAsync(user, ct);
            await Audit("user.unlock", user, null);
            return $"{user} unlocked.";
        }
        catch (Exception ex) when (ex is DirectoryValidationException or Core.Execution.PowerShellExecutionException)
        {
            await Audit("user.unlock", user, ex.Message, false);
            throw new InvalidOperationException(ex.Message);
        }
    }

    [McpServerTool(Name = "set_user_enabled", Destructive = true), Description("Enable or disable an Active Directory account (disabling signs the user out of new sessions).")]
    public async Task<string> SetUserEnabled([Description("Logon name (sAMAccountName)")] string user, [Description("true = enable, false = disable")] bool enabled,
        [Description("Why (kept in the audit log)")] string reason, CancellationToken ct = default)
    {
        Require(McpScopes.Manage);
        if (string.IsNullOrWhiteSpace(reason)) throw new ArgumentException("A reason is required.");
        try
        {
            await directory.SetEnabledAsync(user, enabled, ct);
            await Audit(enabled ? "user.enable" : "user.disable", user, reason);
            return $"{user} {(enabled ? "enabled" : "disabled")}.";
        }
        catch (Exception ex) when (ex is DirectoryValidationException or Core.Execution.PowerShellExecutionException)
        {
            await Audit(enabled ? "user.enable" : "user.disable", user, ex.Message, false);
            throw new InvalidOperationException(ex.Message);
        }
    }

    [McpServerTool(Name = "device_command", Destructive = true),
     Description("Send a fixed command to a computer's agent: gpupdate, defender-quick-scan, defender-full-scan, defender-update, inventory, message, restart, shutdown.")]
    public async Task<string> DeviceCommand([Description("Computer name")] string device, [Description("Command verb")] string command,
        [Description("Text for 'message'; optional otherwise")] string? argument = null)
    {
        Require(McpScopes.Manage);
        var agent = agents.List().FirstOrDefault(a => a.MachineName.Equals(device, StringComparison.OrdinalIgnoreCase))
                    ?? throw new ArgumentException($"No agent named '{device}'.");
        var cmd = agents.Queue(agent.Id, command, argument, Actor); // rejects anything outside the fixed verbs
        await Audit($"agent.command.{command}", agent.MachineName, argument);
        return $"Queued {cmd.Type} for {agent.MachineName}; it runs within about a minute (next agent report).";
    }

    [McpServerTool(Name = "block_ip", Destructive = true), Description("Block an IP address on this server's Windows Firewall (the server itself, the gateway and whitelisted addresses are refused).")]
    public async Task<object> BlockIp([Description("IPv4/IPv6 address")] string ip, [Description("Why")] string reason,
        [Description("Hours (0 = until removed)")] int hours = 24, CancellationToken ct = default)
    {
        Require(McpScopes.Manage);
        var b = await firewall.BlockAsync(ip, reason, "mcp", hours > 0 ? TimeSpan.FromHours(Math.Min(hours, 24 * 365)) : null, Actor, ct);
        await Audit("security.ip.block", b.Ip, reason);
        return b;
    }

    [McpServerTool(Name = "unblock_ip", Destructive = false), Description("Remove a ServerGuard firewall block.")]
    public async Task<string> UnblockIp([Description("Blocked IP address")] string ip, CancellationToken ct = default)
    {
        Require(McpScopes.Manage);
        await firewall.UnblockAsync(ip, ct);
        await Audit("security.ip.unblock", ip, null);
        return $"{ip} unblocked.";
    }

    [McpServerTool(Name = "run_backup", Destructive = false), Description("Start a backup job now (encrypted, verified like a scheduled run).")]
    public async Task<string> RunBackup([Description("Backup job name")] string job)
    {
        Require(McpScopes.Manage);
        var j = backups.Jobs().FirstOrDefault(x => x.Name.Equals(job, StringComparison.OrdinalIgnoreCase)) ?? throw new ArgumentException($"No backup job named '{job}'.");
        var run = backupEngine.TryStart(j, "mcp", Actor);
        await Audit("backup.run", j.Name, run is null ? "already running" : null, run is not null);
        return run is null ? $"'{j.Name}' is already running." : $"'{j.Name}' started (run {run.Id}). Check backup_history for the result.";
    }
}
