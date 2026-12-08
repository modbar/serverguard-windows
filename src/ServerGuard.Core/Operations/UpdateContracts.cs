namespace ServerGuard.Core.Operations;

// Wire contracts between the agent and the Operations module (Windows Update). Kept apart from AgentReport so the
// core report format does not change: the agent talks to /api/agent/updates on its own 5-minute cycle.

public sealed record PendingUpdate(string Title, string? Kb, string? Severity);

public sealed record UpdateInstallResult(DateTimeOffset At, int Installed, int Failed, bool RebootRequired, string? Error);

/// <summary>What the agent knows about Windows Update on its computer.</summary>
public sealed record AgentUpdateReport(
    int? Pending, IReadOnlyList<PendingUpdate>? Updates, DateTimeOffset? ScanUtc, UpdateInstallResult? LastInstall, bool Installing);

/// <summary>What the server asks the agent to do next.</summary>
public sealed record AgentUpdateOrders(bool InstallNow, bool ScanNow);
