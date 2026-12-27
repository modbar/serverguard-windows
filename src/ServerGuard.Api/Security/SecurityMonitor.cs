using System.Runtime.Versioning;
using System.Threading.Channels;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Files;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Security;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Api.Security;

public sealed record RansomBlock(string User, IReadOnlyList<string> Shares, string Reason, DateTimeOffset At, bool AccountDisabled);

/// <summary>
/// Host defense loop behind the perimeter firewall (Sophos): reads security events, runs the detector, blocks attacking
/// IPs, reacts to ransomware canaries / FSRM blocks (cut the user off all shares), and checks file integrity.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class SecurityMonitor(
    EventCollector events, ThreatDetector detector, DetectionStore store, FirewallService firewall, CanaryService canaries,
    IntegrityService integrity, FileServerService files, DirectoryService directory, AlertService alerts, IAuditLog audit,
    SecuritySettingsStore settings, DecoyAccessLog decoyLog, KnownDevices knownDevices, LiveFeed live, AgentLiveness liveness, RansomRecovery recovery, ILogger<SecurityMonitor> logger) : BackgroundService
{
    private readonly Channel<CanaryTrip> _trips = Channel.CreateUnbounded<CanaryTrip>();
    private readonly string _blocksFile = JsonFile.PathOf("security", "ransom-blocks.json");

    public string? EventLogError => events.LastError;
    public DateTimeOffset? LastPoll => events.LastPoll;
    /// <summary>Why decoy accesses could not be read from the Security log, if they could not.</summary>
    public string? DecoyError { get; private set; }

    public IReadOnlyList<RansomBlock> RansomBlocks() => JsonFile.Load<List<RansomBlock>>(_blocksFile) ?? [];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        canaries.Tripped += t => _trips.Writer.TryWrite(t);
        canaries.StartWatching();
        _ = Task.Run(() => HandleTripsAsync(stoppingToken), stoppingToken);

        var tick = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await PollEventsAsync(stoppingToken);
                if (tick % 2 == 0) canaries.Verify();
                await ProcessDecoyAccessAsync(stoppingToken);
                if (tick % 10 == 0) await firewall.ExpireAsync(stoppingToken);
                if (tick % 30 == 5) CheckIntegrity();
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Security monitor tick failed"); }
            tick++;
            try { await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken); } catch (OperationCanceledException) { break; }
        }
    }

    private async Task PollEventsAsync(CancellationToken ct)
    {
        var batch = events.ReadNew();
        if (batch.Count == 0) return;
        // A computer account asking for service tickets means that PC is on, whatever its agent says.
        foreach (var e in batch.Where(e => e.EventId == 4769 && e.Status is null or "0x0" or "0")) liveness.SeenOnDomain(e.TargetUser, e.Time);
        foreach (var e in LiveEvents.FromSecEvents(batch)) live.Publish(e);
        var found = detector.Process(batch);
        if (found.Count == 0) return;
        var s = settings.Get();
        var decided = new List<(Detection D, AutoBlockAction Action)>();
        foreach (var f in found)
        {
            var known = f.BlockSuggested && s.AutoBlock && f.SourceIp is { } sip ? await knownDevices.ResolveAsync(sip, ct) : null;
            var action = AutoBlockPolicy.Decide(f.BlockSuggested, s.AutoBlock, s.BlockKnownDevices, f.SourceIp, known?.Known == true);
            decided.Add((action == AutoBlockAction.Hold ? f with { Held = true, Device = known?.Device ?? f.SourceIp } : f, action));
        }
        store.Add(decided.Select(x => x.D));
        foreach (var (d, action) in decided)
        {
            var detail = action == AutoBlockAction.Hold
                ? $"{d.Detail} Not blocked automatically: {d.Device} is a company device. Block it from Security > Detections if this is an attack."
                : d.Detail;
            alerts.Raise($"det:{d.Kind}:{d.SourceIp ?? d.User}", Map(d.Severity), "security", d.Title, detail, d.SourceIp ?? d.User);
            if (action == AutoBlockAction.Hold)
                await audit.AppendAsync(new AuditEvent("ServerGuard", "security.ip.autoblock.held", d.SourceIp!, $"{d.Title} ({d.Device})", true), ct);
            if (action == AutoBlockAction.Block && d.SourceIp is { } ip)
            {
                try
                {
                    await firewall.BlockAsync(ip, d.Title, "auto", s.BlockHours > 0 ? TimeSpan.FromHours(s.BlockHours) : null, "ServerGuard", ct);
                    await audit.AppendAsync(new AuditEvent("ServerGuard", "security.ip.autoblock", ip, d.Title, true), ct);
                }
                catch (ArgumentException ex) { logger.LogInformation("Not blocking {Ip}: {Reason}", ip, ex.Message); }
                catch (Core.Execution.PowerShellExecutionException ex) { logger.LogWarning(ex, "Firewall block of {Ip} failed", ip); }
            }
            if (d.Kind == "file-screen" && s.RespondToFileScreen && d.User is { } u)
                await RespondAsync([u], $"FSRM blocked a ransomware-type file: {d.Detail}", ct);
        }
    }

    private async Task HandleTripsAsync(CancellationToken ct)
    {
        await foreach (var trip in _trips.Reader.ReadAllAsync(ct))
            _ = Task.Run(() => HandleTripAsync(trip, ct), ct);
    }

    /// <summary>
    /// A decoy is now changed or missing: one alert for that state. When the Security log names who did it, the access
    /// handler already responded to that user; only without it are the users with files open on the share suspected.
    /// </summary>
    private async Task HandleTripAsync(CanaryTrip trip, CancellationToken ct)
    {
        try
        {
            var detail = $"Decoy file {trip.Canary.Path} was {trip.Change}.";
            var audited = canaries.AuditStatus().Share;
            if (audited)
            {
                await Task.Delay(TimeSpan.FromSeconds(45), ct); // the 5145/4663 events are read every 30 s
                var named = decoyLog.List(trip.Canary.Path, 5).FirstOrDefault(a => a.Action != "read" && a.At >= trip.At.AddMinutes(-2));
                if (named is not null)
                {
                    await CaseAsync(new RansomSignal(named.Device, null, named.Ip is { } nip ? [nip] : [], named.User, trip.At, "decoy", [trip.Canary.SharePath]), ct);
                    alerts.Raise($"canary:{trip.Canary.Path}:state", Severity.Critical, "security", $"Ransomware decoy {trip.Change} on {trip.Canary.Share}",
                        $"{detail} {DecoyAlerts.Detail(named)} Restore it on Security > Ransomware.", trip.Canary.Share);
                    return;
                }
            }
            var users = await files.UsersWithOpenFilesAsync(trip.Canary.SharePath, trip.Canary.Path, ct);
            await CaseAsync(new RansomSignal(null, null, [], users.Count == 1 ? users[0] : null, trip.At, "decoy", [trip.Canary.SharePath]), ct);
            store.Add([new Detection("ransomware-canary", DetectionSeverity.Critical, $"Ransomware activity on share {trip.Canary.Share}",
                detail + (users.Count > 0 ? $" Suspects: {string.Join(", ", users)}" : " No user had files open; check the connected users."), trip.At,
                null, users.FirstOrDefault())]);
            // Act only on a precise signal (few suspects); a broad list would lock out the whole company.
            if (users.Count is > 0 and <= 3) await RespondAsync(users, detail, ct);
            alerts.Raise($"canary:{trip.Canary.Path}:state", Severity.Critical, "security", $"Ransomware decoy {trip.Change} on {trip.Canary.Share}",
                detail + (users.Count is > 0 and <= 3 ? $" Suspects cut off: {string.Join(", ", users)}." :
                    audited ? " The Security log did not name who did it." : " Turn on decoy auditing to see who did it.") + " Restore it on Security > Ransomware.",
                trip.Canary.Share);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Canary response failed"); }
    }

    /// <summary>Reads who opened, changed or deleted a decoy (Security log), names the device, alerts and responds to changes.</summary>
    private async Task ProcessDecoyAccessAsync(CancellationToken ct)
    {
        IReadOnlyList<DecoyAccess> found;
        try { found = canaries.ReadEvents(); DecoyError = null; }
        catch (Exception ex) when (ex is System.Diagnostics.Eventing.Reader.EventLogException or UnauthorizedAccessException)
        {
            DecoyError = ex.Message;
            return;
        }
        if (found.Count == 0) return;
        var s = settings.Get();
        var done = new List<DecoyAccess>();
        foreach (var raw in found)
        {
            var device = await knownDevices.ResolveAsync(raw.Ip, ct);
            var (verdict, severity) = DecoyClassifier.Classify(raw, device.Known, s.TrustedPrograms);
            var a = raw with { Device = device.Device, KnownIp = device.Known, Verdict = verdict.ToString(), ZeroTier = device.ZeroTier is not null };
            done.Add(a);
            canaries.RecordAccess(a);
            if (verdict == DecoyVerdict.Trusted) continue;
            var title = DecoyAlerts.Title(a, verdict);
            var detail = DecoyAlerts.Detail(a);
            store.Add([new Detection("ransomware-canary", severity, title, detail, a.At, a.Ip, a.User)]);
            alerts.Raise(DecoyAlerts.Key(a), Map(severity), "security", title, detail + " Respond on Security > Ransomware.", a.User ?? a.Ip ?? a.Process);
            if (verdict == DecoyVerdict.Change && a.Source == "share")
                await CaseAsync(new RansomSignal(a.Device, null, a.Ip is { } ip ? [ip] : [], a.User, a.At, "decoy",
                    canaries.List().Where(c => c.Path.Equals(a.Path, StringComparison.OrdinalIgnoreCase)).Select(c => c.SharePath).ToList()), ct);
            // Only a change over a share by a named user gets the automatic response; reads only suggest actions.
            if (verdict == DecoyVerdict.Change && a.Source == "share" && a.User is { } user) await RespondAsync([user], detail, ct);
        }
        decoyLog.Add(done);
    }

    /// <summary>
    /// A recovery case for the files (Security > Ransomware > Recover files). Runs on its own (it reads the open files over
    /// PowerShell), so it never holds up cutting the user off.
    /// </summary>
    private Task CaseAsync(RansomSignal signal, CancellationToken ct)
    {
        _ = Task.Run(async () =>
        {
            try { await recovery.SignalAsync(signal, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Could not open a ransomware recovery case"); }
        }, CancellationToken.None);
        return Task.CompletedTask;
    }

    /// <summary>Blocks a user on every share and remembers it, so it shows (and can be undone) on the Ransomware tab.</summary>
    public async Task<int> BlockOnSharesAsync(string user, string reason, CancellationToken ct)
    {
        var shares = await files.BlockUserAsync(user, ct);
        var blocks = RansomBlocks().Where(b => !b.User.Equals(user, StringComparison.OrdinalIgnoreCase)).ToList();
        blocks.Add(new RansomBlock(user, shares, reason, DateTimeOffset.UtcNow, false));
        JsonFile.Save(_blocksFile, blocks);
        return shares.Count;
    }

    /// <summary>Cuts suspected users off every share (and optionally disables their AD account).</summary>
    public async Task RespondAsync(IReadOnlyList<string> users, string reason, CancellationToken ct)
    {
        var s = settings.Get();
        var blocks = RansomBlocks().ToList();
        foreach (var user in users)
        {
            IReadOnlyList<string> shares = [];
            var disabled = false;
            if (s.RansomwareBlockSmb) shares = await files.BlockUserAsync(user, ct);
            if (s.RansomwareDisableAccount)
            {
                try { await directory.SetEnabledAsync(user.Split('\\').Last(), false, ct); disabled = true; }
                catch (Exception ex) when (ex is DirectoryValidationException or Core.Execution.PowerShellExecutionException)
                { logger.LogWarning(ex, "Could not disable {User}", user); }
            }
            blocks.RemoveAll(b => b.User.Equals(user, StringComparison.OrdinalIgnoreCase));
            blocks.Add(new RansomBlock(user, shares, reason, DateTimeOffset.UtcNow, disabled));
            alerts.Raise($"ransom:{user}", Severity.Critical, "security", $"Ransomware response: {user} cut off from file shares",
                $"{reason} Blocked on {shares.Count} share(s){(disabled ? ", AD account disabled" : "")}. Clean the user's PC, then unblock on the Security page.", user);
            await audit.AppendAsync(new AuditEvent("ServerGuard", "security.ransomware.response", user, reason, true), ct);
        }
        JsonFile.Save(_blocksFile, blocks);
    }

    public async Task UnblockUserAsync(string user, CancellationToken ct)
    {
        await files.UnblockUserAsync(user, ct);
        JsonFile.Save(_blocksFile, RansomBlocks().Where(b => !b.User.Equals(user, StringComparison.OrdinalIgnoreCase)).ToList());
        alerts.Resolve($"ransom:{user}");
    }

    private void CheckIntegrity()
    {
        var changes = integrity.Check();
        if (changes.Count == 0) return;
        var install = Path.GetDirectoryName(Environment.ProcessPath) ?? "?";
        var critical = changes.Any(c => c.Path.StartsWith(install, StringComparison.OrdinalIgnoreCase) || c.Path.Contains(@"drivers\etc", StringComparison.OrdinalIgnoreCase));
        store.Add(changes.Select(c => new Detection("integrity", critical ? DetectionSeverity.High : DetectionSeverity.Medium,
            $"Protected file {c.Change}: {Path.GetFileName(c.Path)}", c.Path, c.DetectedUtc)));
        alerts.Raise("fim:changes", critical ? Severity.Critical : Severity.Warning, "security", $"{changes.Count} protected file change(s) detected",
            string.Join("; ", changes.Take(5).Select(c => $"{c.Change} {c.Path}")), "integrity");
    }

    private static Severity Map(DetectionSeverity s) => s switch
    {
        DetectionSeverity.Critical or DetectionSeverity.High => Severity.Critical,
        DetectionSeverity.Medium => Severity.Warning,
        _ => Severity.Info,
    };
}
