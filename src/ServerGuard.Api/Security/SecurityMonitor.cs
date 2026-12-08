using System.Runtime.Versioning;
using System.Threading.Channels;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Security;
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
    SecuritySettingsStore settings, ILogger<SecurityMonitor> logger) : BackgroundService
{
    private readonly Channel<CanaryTrip> _trips = Channel.CreateUnbounded<CanaryTrip>();
    private readonly string _blocksFile = JsonFile.PathOf("security", "ransom-blocks.json");

    public string? EventLogError => events.LastError;
    public DateTimeOffset? LastPoll => events.LastPoll;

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
        var found = detector.Process(batch);
        if (found.Count == 0) return;
        store.Add(found);
        var s = settings.Get();
        foreach (var d in found)
        {
            alerts.Raise($"det:{d.Kind}:{d.SourceIp ?? d.User}", Map(d.Severity), "security", d.Title, d.Detail, d.SourceIp ?? d.User);
            if (d.BlockSuggested && s.AutoBlock && d.SourceIp is { } ip)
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
        {
            try
            {
                var users = await files.UsersWithOpenFilesAsync(trip.Canary.SharePath, trip.Canary.Path, ct);
                var detail = $"Decoy file {trip.Canary.Path} was {trip.Change}.";
                store.Add([new Detection("ransomware-canary", DetectionSeverity.Critical, $"Ransomware activity on share {trip.Canary.Share}",
                    detail + (users.Count > 0 ? $" Suspects: {string.Join(", ", users)}" : " No user had files open; check the connected users."), trip.At,
                    null, users.FirstOrDefault())]);
                // Act only on a precise signal (few suspects); a broad list would lock out the whole company.
                if (users.Count is > 0 and <= 3) await RespondAsync(users, detail, ct);
                else alerts.Raise($"canary:{trip.Canary.Path}", Severity.Critical, "security", $"Ransomware decoy touched on {trip.Canary.Share}",
                    detail + " Automatic response skipped: the user could not be identified.", trip.Canary.Share);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Canary response failed"); }
        }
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
