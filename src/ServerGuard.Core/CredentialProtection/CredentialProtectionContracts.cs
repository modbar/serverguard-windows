namespace ServerGuard.Core.CredentialProtection;

/// <summary>How LSA protection (lsass.exe as a protected process) runs on a computer.</summary>
public static class LsaModes
{
    /// <summary>ServerGuard does not touch it (values it set earlier are put back).</summary>
    public const string Off = "off";
    /// <summary>lsass keeps loading everything; plug-ins and drivers that would be refused are logged (events 3065/3066).</summary>
    public const string Audit = "audit";
    /// <summary>lsass runs protected: unsigned plug-ins cannot load and memory-dumping tools cannot read it.</summary>
    public const string Enforce = "enforce";
}

/// <summary>
/// What the server tells an agent (GET /api/agent/credprotect). Managed = false: put back every value ServerGuard changed.
/// </summary>
public sealed record AgentCredentialOrders(bool Managed, string LsaMode, bool CredentialGuard, bool DisableWDigest);

/// <summary>A plug-in or driver lsass loaded that LSA protection would refuse (audit 3065/3066) or refused (3033/3063).</summary>
public sealed record LsaLoadEvent(DateTimeOffset At, bool Blocked, int EventId, string File);

/// <summary>What the computer can do and what is running now (POST /api/agent/credprotect).</summary>
/// <param name="LsaProtected">lsass.exe is running as a protected process right now.</param>
/// <param name="LsaConfigured">RunAsPPL is set (takes effect after a restart).</param>
/// <param name="LsaAudit">LSA audit mode is set (takes effect after a restart).</param>
/// <param name="CredentialGuardRunning">Credential Guard is running (Win32_DeviceGuard).</param>
/// <param name="CredentialGuardConfigured">Credential Guard is configured (takes effect after a restart).</param>
/// <param name="VbsRunning">Virtualization-based security is running.</param>
/// <param name="VbsCapable">The hypervisor/CPU supports VBS (virtualization extensions, SLAT).</param>
/// <param name="EditionSupported">Windows edition can run Credential Guard (Enterprise, Education, Server).</param>
public sealed record AgentCredentialReport(
    bool Managed, string? LsaMode, bool LsaProtected, bool LsaConfigured, bool LsaAudit,
    bool CredentialGuardRunning, bool CredentialGuardConfigured, bool VbsRunning, bool? VbsCapable, bool? SecureBoot, bool? Tpm,
    string? Edition, bool EditionSupported, bool IsDomainController, bool WDigestOff, bool RebootNeeded, string? Error, int OsBuild,
    IReadOnlyList<LsaLoadEvent> Events);
