using ServerGuard.Core.Activity;

namespace ServerGuard.Core.Agents;

// Wire contracts between ServerGuard.Agent (on each PC/server) and the ServerGuard API.

public sealed record EnrollRequest(string EnrollmentKey, string MachineName, string? Domain, string Os, string AgentVersion);

public sealed record EnrollResponse(Guid AgentId, string Secret, int IntervalSeconds);

public sealed record DiskMetric(string Name, long TotalBytes, long FreeBytes);

/// <param name="CpuPercent">Share of the whole PC's CPU since the previous report (0 from agents before 1.19).</param>
public sealed record ProcessMetric(string Name, int Pid, long MemoryBytes, double CpuPercent = 0);

/// <param name="Threats">Up to 10 of the active threats by name (agent 1.19+; null from older agents, which send only the count).</param>
public sealed record DefenderStatus(
    bool AntivirusEnabled, bool RealTimeProtection, int SignatureAgeDays, string? SignatureVersion,
    DateTimeOffset? LastQuickScan, int ActiveThreats, bool TamperProtected, IReadOnlyList<ActiveThreat>? Threats = null)
{
    /// <summary>"Trojan:Win32/X (trojan), PUA:Win32/Y (pua)" for alerts; a hint when an older agent sent only the count.</summary>
    public string? DescribeThreats()
    {
        if (ActiveThreats <= 0) return null;
        if (Threats is not { Count: > 0 } list) return "Update the agent on this device to see each threat's name and kind.";
        var shown = string.Join(", ", list.Take(5).Select(t => $"{t.Name} ({t.Category})"));
        return ActiveThreats > 5 ? $"{shown}, and {ActiveThreats - Math.Min(5, list.Count)} more" : shown;
    }
}

/// <summary>A threat Defender found on the device and has not removed yet.</summary>
public sealed record ActiveThreat(string Name, string? Severity, DateTimeOffset? Detected, string? Resource)
{
    /// <summary>The kind of threat, worked out on the server from the name (so a better rule needs no agent update).</summary>
    public string Category => ServerGuard.Core.Security.ThreatCategories.Of(Name);
}

public sealed record SoftwareItem(string Name, string? Version, string? Publisher);

public sealed record CommandResult(Guid CommandId, bool Success, string Output, DateTimeOffset CompletedUtc);

public sealed record AgentReport
{
    public string MachineName { get; init; } = "";
    public string? Domain { get; init; }
    public string Os { get; init; } = "";
    public string? OsBuild { get; init; }
    public string AgentVersion { get; init; } = "";
    public DateTimeOffset BootTimeUtc { get; init; }
    public double CpuPercent { get; init; }
    public long MemoryTotalBytes { get; init; }
    public long MemoryUsedBytes { get; init; }
    public IReadOnlyList<DiskMetric> Disks { get; init; } = [];
    public IReadOnlyList<string> IpAddresses { get; init; } = [];
    public IReadOnlyList<string> LoggedOnUsers { get; init; } = [];
    public IReadOnlyList<ProcessMetric> TopProcesses { get; init; } = [];
    /// <summary>The programs using the most CPU (agent 1.19+); <see cref="TopProcesses"/> are the ones using the most memory.</summary>
    public IReadOnlyList<ProcessMetric>? TopCpu { get; init; }
    /// <summary>Programs above the CPU limit for the time limit, now.</summary>
    public IReadOnlyList<HeavyProcess>? Heavy { get; init; }
    /// <summary>Since when memory has stayed above the limit (null = not now).</summary>
    public DateTimeOffset? MemoryHighSince { get; init; }
    /// <summary>What the agent did on its own since the last accepted report.</summary>
    public IReadOnlyList<PerformanceAction>? PerformanceActions { get; init; }
    public DefenderStatus? Defender { get; init; }
    public DateTimeOffset? LastUpdateInstalled { get; init; }
    public bool RebootPending { get; init; }
    /// <summary>Only sent when the inventory changed or was requested (keeps reports small).</summary>
    public IReadOnlyList<SoftwareItem>? Software { get; init; }
    /// <summary>Make, model and serial from the firmware; sent with the software inventory.</summary>
    public HardwareInfo? Hardware { get; init; }
    public IReadOnlyList<CommandResult> Results { get; init; } = [];
    /// <summary>User activity collected since the last report (only when the server's activity policy enables it).</summary>
    public IReadOnlyList<ActivityEvent>? Activity { get; init; }
    /// <summary>Activity records dropped on the agent because the queue overflowed while the server was unreachable.</summary>
    public int ActivityDropped { get; init; }
    /// <summary>The agent's clock when the report was built (null = older agent). The server compares it with its own.</summary>
    public DateTimeOffset? ClockUtc { get; init; }
    /// <summary>Windows time zone id, e.g. "Egypt Standard Time".</summary>
    public string? TimeZoneId { get; init; }
    /// <summary>Where Windows Time syncs from (w32tm /query /source).</summary>
    public string? TimeSource { get; init; }
    /// <summary>Whether ServerGuard has cut this device off the network (agent 1.21+; null from older agents).</summary>
    public IsolationState? Isolation { get; init; }
    /// <summary>Windows Firewall profiles that are off in the effective policy (agent 1.23+; null from older agents).</summary>
    public IReadOnlyList<string>? FirewallOff { get; init; }
}

/// <summary>The agent's last message when its service stops (agent 1.23+).</summary>
public sealed record AgentGoodbye(string Reason);

public static class GoodbyeReasons
{
    /// <summary>Windows is shutting down or restarting.</summary>
    public const string Shutdown = "shutdown";
    /// <summary>The service was stopped while Windows kept running.</summary>
    public const string Stopped = "stopped";

    public static bool Valid(string? reason) => reason is Shutdown or Stopped;
}

/// <summary>A device cut off the network by its agent: it can reach only <paramref name="Allowed"/> (the ServerGuard servers, DNS, DHCP).</summary>
public sealed record IsolationState(bool Isolated, DateTimeOffset? Since, string? By, IReadOnlyList<string> Allowed);

/// <summary>Commands are fixed verbs; the agent never runs arbitrary scripts sent by the server.</summary>
public static class AgentCommandTypes
{
    public const string Restart = "restart";
    public const string Shutdown = "shutdown";
    public const string Message = "message";
    public const string DefenderQuickScan = "defender-quick-scan";
    public const string DefenderFullScan = "defender-full-scan";
    public const string DefenderUpdate = "defender-update";
    public const string GpUpdate = "gpupdate";
    public const string Inventory = "inventory";
    /// <summary>Sync the clock from the domain hierarchy now (w32tm).</summary>
    public const string TimeResync = "time-resync";
    /// <summary>Close one program; argument "&lt;pid&gt;:&lt;name&gt;" (see <see cref="CloseProgramArgument"/>). The user is warned a minute before.</summary>
    public const string CloseProgram = "close-program";
    /// <summary>sfc /scannow then DISM /RestoreHealth, in the background; the result comes when it finishes.</summary>
    public const string RepairSystem = "repair-system";
    public const string RepairWindowsUpdate = "repair-windows-update";
    public const string CleanDisk = "clean-disk";
    public const string RepairPrinter = "repair-printer";
    public const string RepairNetwork = "repair-network";
    /// <summary>Remove every active threat Defender found (Remove-MpThreat) and say what is left.</summary>
    public const string RemoveThreats = "defender-remove-threats";
    /// <summary>Cut the device off the network except the IPs in the argument (comma-separated, see <see cref="IsolationAllowList"/>).</summary>
    public const string Isolate = "isolate";
    /// <summary>Put the firewall back as it was before <see cref="Isolate"/>.</summary>
    public const string Unisolate = "unisolate";
    /// <summary>Reset Windows on the OS drive and come back joined (argument: job id, optionally "|no-data-drive-ok"). Only queued by
    /// the dedicated SuperAdmin endpoint.</summary>
    public const string ResetAndJoin = "reset-and-join";
    /// <summary>Run the domain join again from the staged reset kit (argument: job id).</summary>
    public const string RetryJoin = "retry-join";
    /// <summary>Install a fresh Windows from the server's image on the OS partition and come back joined (argument: job id, then
    /// "|no-data-drive-ok", "|unsupported-hw-ok", "|hq-now" as set). Only queued by its SuperAdmin endpoint.</summary>
    public const string ImageAndJoin = "image-and-join";
    /// <summary>Restore a branch backup snapshot into C:\Restored-{date} (argument: setId|snapshotId|user).</summary>
    public const string BackupRestore = "backup-restore";

    public static readonly IReadOnlyList<string> Repairs = [RepairSystem, RepairWindowsUpdate, CleanDisk, RepairPrinter, RepairNetwork];

    public static readonly IReadOnlySet<string> All = new HashSet<string>(
        [Restart, Shutdown, Message, DefenderQuickScan, DefenderFullScan, DefenderUpdate, GpUpdate, Inventory, TimeResync, CloseProgram, .. Repairs,
         RemoveThreats, Isolate, Unisolate, ResetAndJoin, RetryJoin, ImageAndJoin, BackupRestore]);
}

/// <summary>Which agent version can take which command (newer verbs are refused for older agents instead of failing on the PC).</summary>
public static class AgentFeatures
{
    public const string MinThreatResponse = "1.21.0";
    public const string MinResetJoin = "1.25.0";
    /// <summary>Branch distribution point: serving files to the branch, and downloading from it.</summary>
    public const string MinDistributionPoint = "1.26.0";
    /// <summary>Install a fresh Windows from the server's image (temporary partition + WinPE).</summary>
    public const string MinImageInstall = "1.27.0";
    /// <summary>Branch backup: the nightly backup of the users' folders, and restores.</summary>
    public const string MinBranchBackup = "1.27.0";

    private static readonly HashSet<string> ThreatResponse = [AgentCommandTypes.RemoveThreats, AgentCommandTypes.Isolate, AgentCommandTypes.Unisolate];
    private static readonly HashSet<string> ResetJoin = [AgentCommandTypes.ResetAndJoin, AgentCommandTypes.RetryJoin];

    public static string MinimumFor(string commandType) =>
        commandType == AgentCommandTypes.ImageAndJoin ? MinImageInstall
        : commandType == AgentCommandTypes.BackupRestore ? MinBranchBackup
        : ResetJoin.Contains(commandType) ? MinResetJoin : ThreatResponse.Contains(commandType) ? MinThreatResponse : "0.0.0";

    public static bool Supports(string? agentVersion, string commandType) =>
        MinimumFor(commandType) == "0.0.0" || AtLeast(agentVersion, MinimumFor(commandType));

    public static bool AtLeast(string? version, string minimum)
    {
        if (string.IsNullOrWhiteSpace(version)) return false;
        var core = version.Split('-', '+')[0];
        return Version.TryParse(core, out var v) && Version.TryParse(minimum, out var m) && v >= m;
    }
}

/// <summary>The addresses an isolated device may still reach, as sent in the <see cref="AgentCommandTypes.Isolate"/> argument.</summary>
public static class IsolationAllowList
{
    public static IReadOnlyList<string> Build(IEnumerable<string?> ips)
    {
        var list = new List<string>();
        foreach (var raw in ips)
        {
            if (string.IsNullOrWhiteSpace(raw) || !System.Net.IPAddress.TryParse(raw.Trim(), out var ip)) continue;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (System.Net.IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.Equals(System.Net.IPAddress.Any) || ip.Equals(System.Net.IPAddress.IPv6Any)) continue;
            var b = ip.GetAddressBytes();
            if (b.Length == 4 && b[0] == 169 && b[1] == 254) continue;
            var s = ip.ToString();
            if (!list.Contains(s, StringComparer.OrdinalIgnoreCase)) list.Add(s);
        }
        return list;
    }

    public static string Encode(IReadOnlyList<string> ips) => string.Join(",", ips);

    public static IReadOnlyList<string> Decode(string? arg) =>
        Build((arg ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
}

public sealed record AgentCommand(Guid Id, string Type, string? Argument, DateTimeOffset CreatedUtc, string? CreatedBy);

/// <summary>Another ServerGuard server the agent may report to (the standby). Thumbprint null = normal certificate validation.</summary>
public sealed record FailoverServer(string Url, string? Thumbprint);

/// <param name="Failover">Servers to try when this one stops answering (null = older server: keep what the agent has).</param>
/// <param name="MoveTo">This server was replaced: report to that one from now on (if it accepts this agent).</param>
/// <param name="TimeZoneId">Time zone every computer should use (null = leave the computer's own).</param>
public sealed record ReportResponse(IReadOnlyList<AgentCommand> Commands, int IntervalSeconds, ActivityPolicy? Activity = null,
    IReadOnlyList<FailoverServer>? Failover = null, FailoverServer? MoveTo = null, string? TimeZoneId = null, PerformancePolicy? Performance = null);
