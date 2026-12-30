using System.Security.Cryptography;
using System.Text;

namespace ServerGuard.Core.Join;

// "Reset and join": the server asks an agent to reset Windows on the OS drive only; the PC comes back by itself with
// ZeroTier, AnyDesk, the agent and a domain join (see docs/superpowers/specs/2026-12-29-reset-and-join-design.md).

public static class ResetJobStates
{
    public const string Requested = "requested";
    public const string Checking = "checking";
    public const string CopyingFiles = "copying-files";
    /// <summary>Image mode: C: is shrunk and the temporary SGIMAGE partition made.</summary>
    public const string PreparingDisk = "preparing-disk";
    /// <summary>Image mode: the Windows image comes from the distribution point or HQ (or waits for the DP).</summary>
    public const string DownloadingImage = "downloading-image";
    public const string StagingKit = "staging-kit";
    /// <summary>Image mode: the PC restarted into WinPE, which installs the new Windows (the point of no return, like Resetting).</summary>
    public const string Installing = "installing";
    public const string Resetting = "resetting";
    /// <summary>After the reset: the agent is installed again (before the domain join).</summary>
    public const string AgentBack = "agent-back";
    /// <summary>The join tool asked for its domain join with the job's token.</summary>
    public const string Joining = "joining";
    public const string Completed = "completed";
    public const string Failed = "failed";
    public const string Cancelled = "cancelled";

    /// <summary>Order of the states a job moves through (a report never moves a job backwards).</summary>
    public static readonly IReadOnlyList<string> Order =
        [Requested, Checking, CopyingFiles, PreparingDisk, DownloadingImage, StagingKit, Installing, Resetting, AgentBack, Joining, Completed];

    public static bool IsOpen(string? state) => state is not (Completed or Failed or Cancelled);

    public static int Rank(string state) => Order.ToList().IndexOf(state);
}

/// <summary>How a reset job brings Windows back: reset from the PC's own copy (Part 1), or a fresh image from the server.</summary>
public static class ResetModes
{
    public const string Reset = "reset";
    public const string Image = "image";
}

/// <summary>"Install fresh Windows and join": like <see cref="ResetStartRequest"/>, plus the Windows 11 hardware confirmation and
/// "download from HQ now" (skip waiting for the branch distribution point).</summary>
public sealed record ImageStartRequest(Guid BranchId, string ConfirmName, bool NoDataDriveOk, bool UnsupportedHardwareOk, bool FromHqNow,
    bool RestoreBackup = false);

/// <param name="RestoreBackup">When the PC is back and joined, restore the newest branch backup of this machine into C:\Restored-{date}.</param>
public sealed record ResetStartRequest(Guid BranchId, string ConfirmName, bool NoDataDriveOk, bool RestoreBackup = false);

public sealed record ResetStepReport(Guid JobId, string State, bool Ok, string? Detail);

/// <param name="Role">"anydesk" or "zerotier".</param>
public sealed record ResetKitInstaller(string Role, Guid PackageId, string FileName, string Sha256, string Kind, string InstallArgs,
    IReadOnlyList<ServerGuard.Core.Distribution.PackageSource>? Sources = null);

/// <summary>What the agent stages in C:\Recovery\OEM\ServerGuard. <paramref name="JoinToken"/> works only for this job's join.</summary>
public sealed record ResetKitManifest(
    Guid JobId, string ComputerName, bool KeepName, string ServerUrl, string? Thumbprint, string JoinToken, string EnrollmentKey,
    string? ZeroTierNetworkId, IReadOnlyList<ResetKitInstaller> Installers, string Mode = ResetModes.Reset, WindowsImageKit? Image = null);

public sealed record ResetKitSettings(Guid? AnyDeskPackageId, Guid? ZeroTierPackageId);

public static class ResetKitRoles
{
    public const string AnyDesk = "anydesk";
    public const string ZeroTier = "zerotier";
}

/// <summary>One-time join tokens ("sgjt_…"), accepted by the join API in place of a branch key.</summary>
public static class JoinTokens
{
    public const string Prefix = "sgjt_";

    public static bool IsToken(string? key) => key is { Length: > 40 } k && k.StartsWith(Prefix, StringComparison.Ordinal);

    public static string New() =>
        Prefix + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token.Trim())));
}

public static class ResetJoinRules
{
    /// <summary>The reset commands are queued only by their own SuperAdmin endpoints (confirmation, token, job), never as plain commands.</summary>
    public static bool AllowedOnGenericEndpoint(string type) =>
        type is not (Agents.AgentCommandTypes.ResetAndJoin or Agents.AgentCommandTypes.RetryJoin or Agents.AgentCommandTypes.ImageAndJoin
        or Agents.AgentCommandTypes.BackupRestore);
}
