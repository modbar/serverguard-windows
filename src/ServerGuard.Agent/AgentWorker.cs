using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using ServerGuard.Agent.Activity;
using ServerGuard.Agent.Performance;
using ServerGuard.Agent.WebPolicy;
using ServerGuard.Agent.Software;
using ServerGuard.Agent.Updates;
using ServerGuard.Core.Agents;

namespace ServerGuard.Agent;

/// <summary>Reports every N seconds, runs queued commands, sends software inventory when it changes (or daily).</summary>
[SupportedOSPlatform("windows")]
public sealed class AgentWorker : Microsoft.Extensions.Hosting.BackgroundService
{
    private readonly MetricsCollector _metrics = new();
    private readonly ActivityCollector _activity = new();
    private readonly BrowserPolicyWriter _webPolicy = new();
    private readonly PackageInstaller _software = new();
    private readonly WindowsUpdater _updates = new();
    private readonly BitLocker.BitLockerManager _bitlocker = new();
    private readonly AppControl.AppControlManager _appControl = new();
    private readonly CredentialProtection.CredentialProtectionManager _credProtect = new();
    private readonly Telemetry.SysmonManager _sysmon = new();
    private readonly Distribution.DistributionPointManager _dp = new();
    private readonly Backup.BranchBackupManager? _branchBackup = OperatingSystem.IsWindows() ? new() : null;
    private readonly PerformanceManager _perf = new();
    private readonly Security.Isolation _isolation = new();
    private readonly List<CommandResult> _pendingResults = [];
    /// <summary>Results of commands that finished in the background (system repair) and could not be sent at once.</summary>
    private readonly ConcurrentQueue<CommandResult> _late = new();
    private DefenderStatus? _defender;
    private IReadOnlyList<string>? _firewallOff;
    private DateTimeOffset? _lastUpdate;
    private string? _timeSource;
    private DateTimeOffset _statusAt = DateTimeOffset.MinValue;
    private string? _softwareHash;
    private DateTimeOffset _softwareSentAt = DateTimeOffset.MinValue;
    private bool _forceInventory = true;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var config = AgentConfig.Load();
        if (config is null || config.AgentId == Guid.Empty)
        {
            AgentLog.Write("Not enrolled. Run: ServerGuard.Agent.exe install --server https://SERVER:8443 --key ENROLLMENT-KEY");
            return;
        }
        AgentLog.Write($"Agent {AgentInfo.Version} started, reporting to {config.ServerUrl}");
        var client = new ServerClient(config.ServerUrl, config.ServerThumbprint);
        var secret = config.Secret;
        // Technician installs: right-click menu, local pipe, and removal of anything a crash left behind.
        var installs = new ServerGuard.Agent.Install.InstallBroker(AgentConfig.DataDirectory, () => (client, config.AgentId, secret));
        ServerGuard.Agent.Install.InstallVerb.Register();
        _ = Task.Run(async () =>
        {
            try
            {
                installs.PrepareRoot(); // before the pipe listens: no user-made folder is ever used
                await installs.CleanupAsync(atStart: true, stoppingToken);
                var pipe = new ServerGuard.Agent.Install.InstallPipe(installs).RunAsync(stoppingToken);
                while (!stoppingToken.IsCancellationRequested)
                {
                    await Task.Delay(TimeSpan.FromHours(1), stoppingToken);
                    await installs.CleanupAsync(atStart: false, stoppingToken);
                }
                await pipe;
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { AgentLog.Write($"Technician installs: {ex.Message}"); }
        }, CancellationToken.None);
        var delay = TimeSpan.FromSeconds(Math.Clamp(config.IntervalSeconds, 15, 3600));
        var failures = 0;
        var lastSuccess = DateTimeOffset.UtcNow;
        var lastFailoverTry = DateTimeOffset.MinValue;

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    var response = await client.ReportAsync(config.AgentId, secret, await BuildReportAsync(stoppingToken), stoppingToken);
                    lastSuccess = DateTimeOffset.UtcNow;
                    failures = 0;
                    delay = await HandleAsync(client, config, secret, response, stoppingToken);
                    // This server was replaced by its standby: move there (only if it accepts this agent).
                    if (response.MoveTo is { } move && !AgentFailover.Same(move.Url, config.ServerUrl)
                        && await TrySwitchAsync(config, secret, move, "the server was replaced", stoppingToken) is { } moved)
                    {
                        client.Dispose();
                        (client, delay) = moved;
                    }
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UnauthorizedAccessException or IOException)
                {
                    failures++;
                    if (failures is 1 or 10 or 100) AgentLog.Write($"Report failed ({failures}x): {ex.Message}");
                    var now = DateTimeOffset.UtcNow;
                    if (AgentFailover.ShouldTry(failures, lastSuccess, lastFailoverTry, now) && config.FailoverServers is { Count: > 0 } standbys)
                    {
                        lastFailoverTry = now;
                        foreach (var f in standbys.ToList())
                            if (await TrySwitchAsync(config, secret, f, $"{config.ServerUrl} not answering since {lastSuccess.LocalDateTime:HH:mm}", stoppingToken) is { } moved)
                            {
                                client.Dispose();
                                (client, delay) = moved;
                                failures = 0;
                                lastSuccess = DateTimeOffset.UtcNow;
                                break;
                            }
                    }
                }
                // An isolation that never reached the server undoes itself (a wrong allow list must not lock the PC out).
                try { if (await _isolation.CheckRollbackAsync(stoppingToken) is { } undone) _late.Enqueue(undone); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AgentLog.Write($"Isolation check failed: {ex.Message}"); }
                // Back off up to 10 minutes while the server is unreachable.
                var wait = failures == 0 ? delay : TimeSpan.FromSeconds(Math.Min(600, delay.TotalSeconds * Math.Min(failures, 10)));
                try { await Task.Delay(wait, stoppingToken); } catch (OperationCanceledException) { break; }
            }
        }
        finally
        {
            // Last word to the server: a shutdown, or someone stopping the service while Windows keeps running.
            if (stoppingToken.IsCancellationRequested)
            {
                using var bye = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await client.GoodbyeAsync(config.AgentId, secret, ShutdownSignal.Reason(), bye.Token);
            }
            client.Dispose();
            _activity.Dispose();
        }
    }

    /// <summary>Everything done after a report was accepted; returns the next interval.</summary>
    private async Task<TimeSpan> HandleAsync(ServerClient client, AgentConfig config, string secret, ReportResponse response, CancellationToken stoppingToken)
    {
        _pendingResults.Clear();
        _isolation.ReportSucceeded();
        _activity.Acknowledge();
        _activity.Apply(response.Activity);
        _perf.Acknowledge();
        _perf.Policy = response.Performance?.Normalized();
        if (response.Failover is { } list && !AgentFailover.Same(list, config.FailoverServers))
        {
            config.FailoverServers = [.. list];
            config.Save();
            AgentLog.Write(list.Count == 0 ? "No standby server any more." : $"Standby server(s): {string.Join(", ", list.Select(f => f.Url))}");
        }
        await ApplyTimeZoneAsync(response.TimeZoneId, stoppingToken);
        await SyncWebPolicyAsync(client, config.AgentId, secret, stoppingToken);
        _software.Tick(client, config.AgentId, secret, DomainUsers(), stoppingToken); // background, every 5 minutes
        _updates.Tick(client, config.AgentId, secret, stoppingToken);   // background, every 5 minutes
        _bitlocker.Tick(client, config.AgentId, secret, stoppingToken); // background, every 5 minutes
        _appControl.Tick(client, config.AgentId, secret, stoppingToken); // background, every 5 minutes
        _credProtect.Tick(client, config.AgentId, secret, stoppingToken); // background, every 10 minutes
        _sysmon.Tick(client, config.AgentId, secret, stoppingToken);      // background, every 5 minutes
        _dp.Tick(client, config.AgentId, secret, stoppingToken);          // background, every 5 minutes (branch distribution point)
        if (OperatingSystem.IsWindows()) _branchBackup?.Tick(client, config.AgentId, secret, stoppingToken); // background, every 10 minutes (nightly branch backup)
        if (OperatingSystem.IsWindows() && Interlocked.Exchange(ref _imageLeftoverChecked, 1) == 0)
            await RecoverImageAsync(client, config.AgentId, secret, stoppingToken); // once per start, before any command: a fresh install that did not happen
        foreach (var cmd in response.Commands)
        {
            AgentLog.Write($"Command {cmd.Type} from {cmd.CreatedBy}");
            if (cmd.Type == AgentCommandTypes.Inventory) _forceInventory = true;
            if (cmd.Type is AgentCommandTypes.ResetAndJoin or AgentCommandTypes.RetryJoin or AgentCommandTypes.ImageAndJoin && OperatingSystem.IsWindows())
            {
                _ = RunResetJoinAsync(client, config.AgentId, secret, cmd, stoppingToken); // minutes of copying; reports keep going
                continue;
            }
            if (cmd.Type == AgentCommandTypes.BackupRestore && OperatingSystem.IsWindows())
            {
                _ = RunRestoreAsync(client, config.AgentId, secret, cmd, stoppingToken); // a restore can take hours: reports keep going
                continue;
            }
            if (cmd.Type == AgentCommandTypes.RepairSystem)
            {
                _ = RunInBackgroundAsync(client, config.AgentId, secret, cmd, stoppingToken); // takes up to hours: reports keep going
                continue;
            }
            var result = cmd.Type switch
            {
                AgentCommandTypes.Isolate => await _isolation.IsolateAsync(cmd, [config.ServerUrl, .. config.FailoverServers?.Select(f => f.Url) ?? []], stoppingToken),
                AgentCommandTypes.Unisolate => await _isolation.UnisolateAsync(cmd.Id, stoppingToken),
                _ => await Probes.ExecuteAsync(cmd, stoppingToken, _perf.Policy),
            };
            // Confirm at once (a restart would otherwise power the PC off before the next report); fall back to the next report.
            if (!await client.SendResultsAsync(config.AgentId, secret, [result], stoppingToken)) _pendingResults.Add(result);
        }
        return TimeSpan.FromSeconds(Math.Clamp(response.IntervalSeconds, 15, 3600));
    }

    private int _resetRunning;
    private int _imageLeftoverChecked;

    /// <summary>An image step report with its own short timeout: the last one ("the agent stopped… everything was undone") is sent while
    /// the agent is stopping, when the worker's token is already cancelled.</summary>
    private static async Task ReportImageStepAsync(ServerClient client, Guid agentId, string secret, ServerGuard.Core.Join.ResetStepReport s)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.ReportResetStepAsync(agentId, secret, s, cts.Token);
    }

    /// <summary>A temporary SGIMAGE partition from a fresh install that did not happen (WinPE refused the partition, or the agent stopped):
    /// reported to the server as failed, with WinPE's log, and removed.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private async Task RecoverImageAsync(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        if (Interlocked.CompareExchange(ref _resetRunning, 1, 0) != 0) return;
        try
        {
            await ImageJoin.ImageJoinRunner.RecoverAsync(new ImageJoin.WindowsImageSystem(client, agentId, secret, _bitlocker),
                s => client.ReportResetStepAsync(agentId, secret, s, ct), ct);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException) { AgentLog.Write($"Fresh Windows: leftover check failed: {ex.Message}"); }
        catch (OperationCanceledException) { }
        finally { Interlocked.Exchange(ref _resetRunning, 0); }
    }

    /// <summary>Reset and join (checks, copy, kit, reset) or its "retry join", beside the report loop; one at a time.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private async Task RunResetJoinAsync(ServerClient client, Guid agentId, string secret, AgentCommand cmd, CancellationToken ct)
    {
        (bool Ok, string Output) r;
        if (Interlocked.Exchange(ref _resetRunning, 1) == 1) r = (false, "A reset is already running on this PC.");
        else
        {
            try
            {
                if (cmd.Type == AgentCommandTypes.RetryJoin)
                {
                    r = await ResetJoin.WindowsResetSystem.RetryJoinAsync(ct);
                    if (Guid.TryParseExact(cmd.Argument, "N", out var job))
                        try { await client.ReportResetStepAsync(agentId, secret, new ServerGuard.Core.Join.ResetStepReport(job, ServerGuard.Core.Join.ResetJobStates.Joining, r.Ok, r.Output), ct); }
                        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException) { }
                }
                else if (cmd.Type == AgentCommandTypes.ImageAndJoin)
                    r = await ImageJoin.ImageJoinRunner.RunAsync(cmd.Argument, s => ReportImageStepAsync(client, agentId, secret, s),
                        job => client.GetResetKitAsync(agentId, secret, job, ct), new ImageJoin.WindowsImageSystem(client, agentId, secret, _bitlocker),
                        ImageJoin.ImageJoinRunner.BeforeRestart, ct);
                else
                    r = await ResetJoin.ResetJoinRunner.RunAsync(cmd.Argument, s => client.ReportResetStepAsync(agentId, secret, s, ct),
                        job => client.GetResetKitAsync(agentId, secret, job, ct), new ResetJoin.WindowsResetSystem(client, agentId, secret, _bitlocker),
                        ResetJoin.ResetJoinRunner.BeforeWipe, ct);
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) when (ex is not OutOfMemoryException) { r = (false, ex.Message); }
            finally { Interlocked.Exchange(ref _resetRunning, 0); }
        }
        var result = new CommandResult(cmd.Id, r.Ok, r.Output.Length > 2000 ? r.Output[..2000] : r.Output, DateTimeOffset.UtcNow);
        AgentLog.Write($"Command {cmd.Type} finished: {(r.Ok ? "ok" : "failed")}");
        try { if (await client.SendResultsAsync(agentId, secret, [result], ct)) return; }
        catch (Exception ex) when (ex is ObjectDisposedException or HttpRequestException or TaskCanceledException or IOException) { }
        _late.Enqueue(result);
    }

    /// <summary>Restores a branch backup beside the report loop; its summary is the command's result.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private async Task RunRestoreAsync(ServerClient client, Guid agentId, string secret, AgentCommand cmd, CancellationToken ct)
    {
        (bool Ok, string Output) r;
        try { r = await Backup.BranchBackupManager.RestoreAsync(client, agentId, secret, cmd.Argument, ct); }
        catch (OperationCanceledException) { return; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { r = (false, ex.Message); }
        var result = new CommandResult(cmd.Id, r.Ok, r.Output.Length > 2000 ? r.Output[..2000] : r.Output, DateTimeOffset.UtcNow);
        AgentLog.Write($"Command {cmd.Type} finished: {r.Output}");
        try { if (await client.SendResultsAsync(agentId, secret, [result], ct)) return; }
        catch (Exception ex) when (ex is ObjectDisposedException or HttpRequestException or TaskCanceledException or IOException) { }
        _late.Enqueue(result);
    }

    /// <summary>Runs a long command beside the report loop and sends its result when it ends (or with the next report).</summary>
    private async Task RunInBackgroundAsync(ServerClient client, Guid agentId, string secret, AgentCommand cmd, CancellationToken ct)
    {
        CommandResult result;
        try { result = await Probes.ExecuteAsync(cmd, ct, _perf.Policy); }
        catch (OperationCanceledException) { return; } // the service is stopping
        catch (Exception ex) when (ex is not OutOfMemoryException) { result = new CommandResult(cmd.Id, false, ex.Message, DateTimeOffset.UtcNow); }
        AgentLog.Write($"Command {cmd.Type} finished: {(result.Success ? "ok" : "failed")}");
        try { if (await client.SendResultsAsync(agentId, secret, [result], ct)) return; }
        catch (Exception ex) when (ex is ObjectDisposedException or HttpRequestException or TaskCanceledException or IOException) { }
        _late.Enqueue(result);
    }

    /// <summary>
    /// Reports to another server; if it accepts this agent (it has this agent's record: it is the activated standby), it becomes
    /// the agent's server from now on. A standby that has not taken over does not know the agent and refuses.
    /// </summary>
    private async Task<(ServerClient Client, TimeSpan Delay)?> TrySwitchAsync(AgentConfig config, string secret, FailoverServer target, string why, CancellationToken ct)
    {
        var next = new ServerClient(target.Url, target.Thumbprint);
        try
        {
            var response = await next.ReportAsync(config.AgentId, secret, await BuildReportAsync(ct), ct);
            AgentLog.Write($"Switched to {target.Url} ({why}).");
            config.ServerUrl = target.Url;
            config.ServerThumbprint = target.Thumbprint;
            config.FailoverServers = response.Failover is { } f ? [.. f] : [];
            config.Save();
            var delay = await HandleAsync(next, config, secret, response, ct);
            return (next, delay);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UnauthorizedAccessException or IOException)
        {
            AgentLog.Write($"Standby {target.Url} not available: {ex.Message}");
            next.Dispose();
            return null;
        }
    }

    /// <summary>Website policy for the domain users signed in here (local accounts such as the local administrator are not filtered).</summary>
    private async Task SyncWebPolicyAsync(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        try
        {
            var users = DomainUsers();
            var policy = await client.GetWebPolicyAsync(agentId, secret, users, ct);
            if (policy is null) return;
            if (_webPolicy.Apply(policy) is { } summary) AgentLog.Write($"Web policy ({policy.Mode}): {summary}");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            AgentLog.Write($"Web policy sync failed: {ex.Message}");
        }
    }

    /// <summary>The time zone the server asks every computer to use (validated: it goes to tzutil).</summary>
    private static async Task ApplyTimeZoneAsync(string? zone, CancellationToken ct)
    {
        if (zone is null || !TimeInfo.IsValidZone(zone) || zone.Equals(TimeZoneInfo.Local.Id, StringComparison.OrdinalIgnoreCase)) return;
        var (ok, output) = await Probes.RunAsync(Path.Combine(Environment.SystemDirectory, "tzutil.exe"), ["/s", zone], TimeSpan.FromSeconds(30), ct);
        TimeZoneInfo.ClearCachedData();
        AgentLog.Write(ok ? $"Time zone set to {zone}." : $"Could not set time zone {zone}: {output.Trim()}");
    }

    /// <summary>Signed-in domain users (local accounts such as the local administrator are left out).</summary>
    private static List<string> DomainUsers() => MetricsCollector.LoggedOnUsers()
        .Where(u => u.Contains('\\') && !u.StartsWith(Environment.MachineName + "\\", StringComparison.OrdinalIgnoreCase)).ToList();

    private async Task<AgentReport> BuildReportAsync(CancellationToken ct)
    {
        while (_late.TryDequeue(out var late)) _pendingResults.Add(late);
        if (DateTimeOffset.UtcNow - _statusAt > TimeSpan.FromMinutes(15))
        {
            (_defender, _lastUpdate, _firewallOff) = await Probes.StatusAsync(ct);
            _timeSource = await Probes.TimeSourceAsync(ct);
            _statusAt = DateTimeOffset.UtcNow;
        }

        IReadOnlyList<SoftwareItem>? software = null;
        HardwareInfo? hardware = null;
        if (_forceInventory || DateTimeOffset.UtcNow - _softwareSentAt > TimeSpan.FromHours(6))
        {
            var list = MetricsCollector.Software();
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', list.Select(s => $"{s.Name}|{s.Version}")))));
            if (_forceInventory || hash != _softwareHash || DateTimeOffset.UtcNow - _softwareSentAt > TimeSpan.FromHours(24))
            {
                software = list;
                try { hardware = Hardware.Read(); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { AgentLog.Write($"Hardware read failed: {ex.Message}"); }
                _softwareHash = hash;
                _softwareSentAt = DateTimeOffset.UtcNow;
            }
            _forceInventory = false;
        }

        try { _activity.Poll(); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { AgentLog.Write($"Activity poll failed: {ex.Message}"); }
        var (activity, dropped) = _activity.NextBatch();

        var (os, build) = MetricsCollector.OsInfo();
        var (memTotal, memUsed) = MetricsCollector.Memory();
        var perf = _perf.Tick(memTotal > 0 ? 100.0 * memUsed / memTotal : 0, DateTimeOffset.UtcNow);
        return new AgentReport
        {
            MachineName = Environment.MachineName,
            Domain = Environment.UserDomainName,
            Os = os, OsBuild = build, AgentVersion = AgentInfo.Version,
            BootTimeUtc = MetricsCollector.BootTime(),
            CpuPercent = _metrics.CpuPercent(),
            MemoryTotalBytes = memTotal, MemoryUsedBytes = memUsed,
            Disks = MetricsCollector.Disks(),
            IpAddresses = MetricsCollector.IpAddresses(),
            LoggedOnUsers = MetricsCollector.LoggedOnUsers(),
            TopProcesses = perf.TopMemory, TopCpu = perf.TopCpu, Heavy = perf.Heavy, MemoryHighSince = perf.MemoryHighSince,
            PerformanceActions = perf.Actions,
            Defender = _defender, FirewallOff = _firewallOff, LastUpdateInstalled = _lastUpdate,
            RebootPending = MetricsCollector.RebootPending(),
            Software = software,
            Hardware = hardware,
            Results = [.. _pendingResults],
            Activity = activity.Count > 0 ? activity : null,
            ActivityDropped = dropped,
            ClockUtc = DateTimeOffset.UtcNow,
            TimeZoneId = TimeZoneInfo.Local.Id,
            TimeSource = _timeSource,
            Isolation = _isolation.Current(),
        };
    }
}
