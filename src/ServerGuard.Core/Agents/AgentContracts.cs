using ServerGuard.Core.Activity;

namespace ServerGuard.Core.Agents;

// Wire contracts between ServerGuard.Agent (on each PC/server) and the ServerGuard API.

public sealed record EnrollRequest(string EnrollmentKey, string MachineName, string? Domain, string Os, string AgentVersion);

public sealed record EnrollResponse(Guid AgentId, string Secret, int IntervalSeconds);

public sealed record DiskMetric(string Name, long TotalBytes, long FreeBytes);

public sealed record ProcessMetric(string Name, int Pid, long MemoryBytes);

public sealed record DefenderStatus(
    bool AntivirusEnabled, bool RealTimeProtection, int SignatureAgeDays, string? SignatureVersion,
    DateTimeOffset? LastQuickScan, int ActiveThreats, bool TamperProtected);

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
}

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

    public static readonly IReadOnlySet<string> All = new HashSet<string>
        { Restart, Shutdown, Message, DefenderQuickScan, DefenderFullScan, DefenderUpdate, GpUpdate, Inventory, TimeResync };
}

public sealed record AgentCommand(Guid Id, string Type, string? Argument, DateTimeOffset CreatedUtc, string? CreatedBy);

/// <summary>Another ServerGuard server the agent may report to (the standby). Thumbprint null = normal certificate validation.</summary>
public sealed record FailoverServer(string Url, string? Thumbprint);

/// <param name="Failover">Servers to try when this one stops answering (null = older server: keep what the agent has).</param>
/// <param name="MoveTo">This server was replaced: report to that one from now on (if it accepts this agent).</param>
/// <param name="TimeZoneId">Time zone every computer should use (null = leave the computer's own).</param>
public sealed record ReportResponse(IReadOnlyList<AgentCommand> Commands, int IntervalSeconds, ActivityPolicy? Activity = null,
    IReadOnlyList<FailoverServer>? Failover = null, FailoverServer? MoveTo = null, string? TimeZoneId = null);
