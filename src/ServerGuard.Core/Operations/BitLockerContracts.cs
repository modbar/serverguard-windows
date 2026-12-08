namespace ServerGuard.Core.Operations;

// Wire contracts between the agent and the Operations module (BitLocker), on the agent's own 5-minute cycle like
// Windows Update: the core AgentReport format does not change.

/// <param name="Type">"OperatingSystem" or "Data".</param>
/// <param name="Status">FullyDecrypted, EncryptionInProgress, FullyEncrypted, DecryptionInProgress, EncryptionPaused...</param>
/// <param name="Protection">"On" or "Off" (encrypted but suspended = Off).</param>
/// <param name="RecoveryKeyIds">Recovery password protector IDs (GUID, no braces): the first 8 characters are shown on the
/// BitLocker recovery screen.</param>
public sealed record BitLockerVolume(
    string MountPoint, string Type, string Status, string Protection, int Percent, string? Method, bool Removable, IReadOnlyList<string> RecoveryKeyIds);

/// <param name="Escrowed">Recovery key IDs this agent has backed up to Active Directory.</param>
public sealed record AgentBitLockerReport(
    bool TpmPresent, bool TpmReady, IReadOnlyList<BitLockerVolume> Volumes, IReadOnlyList<string> Escrowed, string? LastError, DateTimeOffset? LastAttemptUtc,
    bool Encrypting);

/// <summary>What the server asks the agent to do.</summary>
public sealed record AgentBitLockerOrders(bool EncryptSystem, bool EncryptDataDrives);
