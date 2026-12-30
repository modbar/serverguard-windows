namespace ServerGuard.Core.Distribution;

/// <summary>Where a branch PC may fetch a file before HQ: the branch distribution point, with a ticket HQ signed and the
/// certificate thumbprint to pin (agent 1.26+).</summary>
public sealed record PackageSource(string Url, string Ticket, string Thumbprint);

/// <summary>What the distribution point PC must do (agent 1.26+). Null from the server = this PC is no distribution point.</summary>
public sealed record DpAgentSettings(
    Guid BranchId, string Drive, long QuotaBytes, TimeOnly WindowStart, TimeOnly WindowEnd, int SpeedMbit, int Port, string TicketKey,
    IReadOnlyList<string> Subnets, long BackupQuotaBytes = 0, IReadOnlyList<Guid>? BackupSets = null, int BackupRetentionDays = 14);

/// <summary>One file the distribution point should hold, by SHA-256.</summary>
public sealed record DpContentItem(string Sha256, long Size, string Kind, string Name);

public static class DpContentKinds
{
    public const string Package = "package";
    public const string Image = "image";
}

/// <summary>What the distribution point holds after a sync pass.</summary>
public sealed record DpStateReport(
    IReadOnlyList<string> Held, long BytesUsed, long FreeBytes, DateTimeOffset? LastSyncUtc, string? LastError, string? Thumbprint,
    IReadOnlyList<DpBackupSetState>? Backup = null);

/// <summary>What the distribution point holds of one branch backup set.</summary>
public sealed record DpBackupSetState(Guid SetId, int Snapshots, long Bytes);

/// <summary>A branch PC could not use the distribution point and went to HQ.</summary>
public sealed record DpFallbackReport(string Sha256, string Reason);

public sealed record DpSyncPlan(IReadOnlyList<DpContentItem> Download, IReadOnlyList<string> Delete, IReadOnlyList<DpContentItem> DoesNotFit);
