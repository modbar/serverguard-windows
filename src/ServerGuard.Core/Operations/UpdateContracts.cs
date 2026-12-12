namespace ServerGuard.Core.Operations;

// Wire contracts between the agent and the Operations module (Windows Update). Kept apart from AgentReport so the
// core report format does not change: the agent talks to /api/agent/updates on its own 5-minute cycle.

public sealed record PendingUpdate(string Title, string? Kb, string? Severity);

public sealed record UpdateInstallResult(DateTimeOffset At, int Installed, int Failed, bool RebootRequired, string? Error);

/// <summary>What the agent knows about Windows Update on its computer.</summary>
public sealed record AgentUpdateReport(
    int? Pending, IReadOnlyList<PendingUpdate>? Updates, DateTimeOffset? ScanUtc, UpdateInstallResult? LastInstall, bool Installing);

/// <summary>What the server asks the agent to do next.</summary>
/// <param name="Approved">KB numbers IT approved: the agent installs them by itself wherever they are missing (null = older server).</param>
public sealed record AgentUpdateOrders(bool InstallNow, bool ScanNow, IReadOnlyList<string>? Approved = null);

/// <summary>ServerGuard's "Stop Windows Update" policy points computers at this address, where nothing answers.</summary>
public static class UpdateBlock
{
    public const string DummyServer = "http://127.0.0.1:8531";
}

/// <summary>An update IT allowed onto the computers.</summary>
public sealed record UpdateApproval(string Kb, string? Title, string ApprovedBy, DateTimeOffset ApprovedUtc);

/// <summary>KB numbers as "KB" + 4 to 8 digits; the only form that goes into the agent's update script.</summary>
public static partial class UpdateKb
{
    [System.Text.RegularExpressions.GeneratedRegex(@"^(?:KB)?(\d{4,8})$", System.Text.RegularExpressions.RegexOptions.IgnoreCase)]
    private static partial System.Text.RegularExpressions.Regex Pattern();

    public static string Normalize(string? kb) =>
        kb is not null && Pattern().Match(kb.Trim()) is { Success: true } m ? "KB" + m.Groups[1].Value
            : throw new ArgumentException($"Not a KB number: '{kb}'.");

    public static bool TryNormalize(string? kb, out string normalized)
    {
        normalized = kb is not null && Pattern().Match(kb.Trim()) is { Success: true } m ? "KB" + m.Groups[1].Value : "";
        return normalized.Length > 0;
    }
}
