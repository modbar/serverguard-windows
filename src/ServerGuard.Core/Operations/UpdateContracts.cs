namespace ServerGuard.Core.Operations;

// Wire contracts between the agent and the Operations module (Windows Update). Kept apart from AgentReport so the
// core report format does not change: the agent talks to /api/agent/updates on its own 5-minute cycle.

public sealed record PendingUpdate(string Title, string? Kb, string? Severity);

public sealed record UpdateInstallResult(DateTimeOffset At, int Installed, int Failed, bool RebootRequired, string? Error);

/// <summary>What the agent knows about Windows Update on its computer.</summary>
/// <param name="Block">The agent's check of the "Stop Windows Update" settings on its computer (null = older agent).</param>
public sealed record AgentUpdateReport(
    int? Pending, IReadOnlyList<PendingUpdate>? Updates, DateTimeOffset? ScanUtc, UpdateInstallResult? LastInstall, bool Installing,
    UpdateBlockState? Block = null);

/// <summary>What the server asks the agent to do next.</summary>
/// <param name="Approved">KB numbers IT approved: the agent installs them by itself wherever they are missing (null = older server).</param>
/// <param name="BlockUpdates">true = the agent makes sure Windows Update is stopped on its computer and confirms it; false = it
/// takes back only the settings it wrote itself; null = older server (the agent changes nothing).</param>
public sealed record AgentUpdateOrders(bool InstallNow, bool ScanNow, IReadOnlyList<string>? Approved = null, bool? BlockUpdates = null);

/// <summary>The agent's confirmation that Windows Update is stopped on its computer.</summary>
/// <param name="Blocked">The settings that stop Windows Update are in place.</param>
/// <param name="AppliedByAgent">The agent wrote them (the Group Policy did not reach the computer).</param>
/// <param name="Missing">Settings that are absent or different, by value name.</param>
/// <param name="Error">Why the agent could not write them.</param>
public sealed record UpdateBlockState(bool Blocked, bool AppliedByAgent, IReadOnlyList<string> Missing, DateTimeOffset CheckedUtc, string? Error = null);

/// <summary>
/// ServerGuard's "Stop Windows Update": the settings the Group Policy template writes, and that the agent writes itself where
/// the policy does not reach. Computers point at a dummy update server, so nothing installs by itself; the agent installs
/// only IT-approved updates. Defender definitions keep coming straight from Microsoft's malware center (MMPC).
/// </summary>
public static class UpdateBlock
{
    public const string DummyServer = "http://127.0.0.1:8531";
    public const string WuKey = @"HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate";
    public const string AuKey = WuKey + @"\AU";
    public const string DefenderKey = @"HKLM\Software\Policies\Microsoft\Windows Defender\Signature Updates";

    /// <summary>Without these three Windows Update is not stopped; the rest hide it from users.</summary>
    public static readonly IReadOnlyList<string> Essential = ["NoAutoUpdate", "UseWUServer", "WUServer"];

    public static readonly IReadOnlyList<GroupPolicy.RegistrySetting> Settings =
    [
        // Nothing automatic: computers point at a dummy update server.
        new(AuKey, "NoAutoUpdate", GroupPolicy.RegType.DWord, 1),
        new(AuKey, "UseWUServer", GroupPolicy.RegType.DWord, 1),
        new(AuKey, "NoAutoRebootWithLoggedOnUsers", GroupPolicy.RegType.DWord, 1),
        new(WuKey, "WUServer", GroupPolicy.RegType.String, DummyServer),
        new(WuKey, "WUStatusServer", GroupPolicy.RegType.String, DummyServer),
        // Users see nothing: no "Check for updates", no update or restart notifications.
        new(WuKey, "SetDisableUXWUAccess", GroupPolicy.RegType.DWord, 1),
        new(WuKey, "SetUpdateNotificationLevel", GroupPolicy.RegType.DWord, 1),
        new(WuKey, "UpdateNotificationLevel", GroupPolicy.RegType.DWord, 2),
        new(WuKey, "ExcludeWUDriversInQualityUpdate", GroupPolicy.RegType.DWord, 1),
        // Explicitly off (1.12.0 had them on): they also stop the agent from fetching approved updates from Microsoft.
        new(WuKey, "DisableWindowsUpdateAccess", GroupPolicy.RegType.DWord, 0),
        new(WuKey, "DoNotConnectToWindowsUpdateInternetLocations", GroupPolicy.RegType.DWord, 0),
        new(DefenderKey, "FallbackOrder", GroupPolicy.RegType.String, "MMPC"),
    ];

    /// <summary>Value names whose current value differs from <see cref="Settings"/> (pure; read returns null when absent).</summary>
    public static List<string> Missing(Func<string, string, object?> read) =>
        [.. Settings.Where(s => !Same(read(s.Key, s.ValueName), s.Value)).Select(s => s.ValueName)];

    /// <summary>Windows Update is stopped when none of the essential settings is missing.</summary>
    public static bool IsBlocked(IEnumerable<string> missing) => !missing.Intersect(Essential, StringComparer.OrdinalIgnoreCase).Any();

    private static bool Same(object? actual, object wanted) => (actual, wanted) switch
    {
        (int a, int w) => a == w,
        (string a, string w) => string.Equals(a.Trim(), w, StringComparison.OrdinalIgnoreCase),
        _ => false,
    };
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
