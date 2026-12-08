namespace ServerGuard.Core.Telemetry;

/// <summary>
/// What the server tells an agent (GET /api/agent/sysmon). Managed = false: remove Sysmon if ServerGuard installed it,
/// and take the ServerGuard block out of the Wazuh agent configuration.
/// </summary>
/// <param name="BinarySha256">SHA-256 of the Sysmon64.exe the server holds (GET /api/agent/sysmon/binary); null = none uploaded yet.</param>
/// <param name="BinaryVersion">File version of that Sysmon64.exe (an older installed Sysmon is upgraded to it).</param>
/// <param name="ConfigSha256">SHA-256 of the configuration XML (GET /api/agent/sysmon/config).</param>
/// <param name="TakeOver">Also manage a Sysmon that was already installed before ServerGuard (its configuration is replaced).</param>
/// <param name="ForwardToWazuh">Add the Sysmon log to the Wazuh agent's ossec.conf when the Wazuh agent is installed.</param>
/// <param name="AllowLsassAccess">Extra programs (file name or full path) allowed to read lsass memory.</param>
public sealed record AgentSysmonOrders(
    bool Managed, string? BinarySha256, string? BinaryVersion, string ConfigSha256, bool TakeOver, bool ForwardToWazuh, bool Detect,
    IReadOnlyList<string> AllowLsassAccess);

/// <summary>A Sysmon event that matched one of the detection rules.</summary>
public sealed record SysmonHit(
    DateTimeOffset At, string Rule, string Severity, int EventId, string? Image, string? Parent, string? Detail, string? User);

/// <summary>What the agent reports (POST /api/agent/sysmon).</summary>
/// <param name="InstalledByServerGuard">ServerGuard installed it (and will remove it when the computer leaves the policy).</param>
/// <param name="ConfigSha256">Configuration ServerGuard applied last (null = not applied by ServerGuard).</param>
public sealed record AgentSysmonReport(
    bool Managed, bool Installed, bool Running, string? Version, bool InstalledByServerGuard, string? ConfigSha256,
    bool WazuhInstalled, bool WazuhRunning, bool WazuhForwarding, string? Error, IReadOnlyList<SysmonHit> Hits);

/// <summary>A Sysmon event with the fields the rules look at (EventData by name).</summary>
public sealed record SysmonEvent(
    long RecordId, DateTimeOffset At, int EventId, string? Image = null, string? ParentImage = null, string? CommandLine = null,
    string? User = null, string? SourceImage = null, string? TargetImage = null, string? GrantedAccess = null,
    string? ImageLoaded = null, string? Signed = null, string? SignatureStatus = null, string? Signature = null);
