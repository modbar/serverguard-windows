namespace ServerGuard.Core.AppControl;

/// <summary>How App Control (WDAC) runs on a computer.</summary>
public static class AppControlModes
{
    /// <summary>No ServerGuard policy (an existing one is removed).</summary>
    public const string Off = "off";
    /// <summary>Nothing is blocked; what would be blocked is logged and reported.</summary>
    public const string Audit = "audit";
    /// <summary>Programs outside the allow list are blocked.</summary>
    public const string Enforce = "enforce";
}

/// <summary>What the server tells an agent (GET /api/agent/appcontrol). PolicyId null = remove the ServerGuard policy.</summary>
public sealed record AgentAppControlOrders(string? PolicyId, string Mode, string? Version, string? Sha256, string? CipBase64);

/// <summary>One would-be-blocked (audit) or blocked (enforce) program, from CodeIntegrity events 3076/3077 (+3089 for the signer).</summary>
public sealed record AppControlEvent(
    DateTimeOffset At, bool Enforced, string FilePath, string? Process, string? User, string? Sha256, string? Sha1,
    string? Publisher, string? Issuer, string? IssuerTbs, string? PolicyName);

/// <summary>Agent state + new events (POST /api/agent/appcontrol).</summary>
public sealed record AgentAppControlReport(
    string? AppliedPolicyId, string? AppliedSha256, string? Mode, string? Error, bool RebootNeeded, bool Supported, int OsBuild,
    IReadOnlyList<AppControlEvent> Events);
