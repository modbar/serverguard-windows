namespace ServerGuard.Core.Backup;

/// <summary>Where a backup set lives: the branch's distribution point, or HQ.</summary>
public static class BackupStoreKinds
{
    public const string Dp = "dp";
    public const string Hq = "hq";
}

/// <summary>A set's store for one run. HQ: Url = "api/agent/backup/{setId}/", no ticket. DP: Url = "https://{ip}:{port}/sg-dp/backup/{setId}/",
/// a ticket for that set and the DP's certificate thumbprint.</summary>
public sealed record BackupStoreRef(string Kind, string Url, string Ticket, string? Thumbprint);

/// <summary>Tonight's backup for one branch PC (agent 1.27+). Key: the set's 32-byte key, base64. SpeedMbit 0 = no limit.</summary>
public sealed record BackupPlan(Guid SetId, string Key, BackupStoreRef Store, TimeOnly WindowStart, TimeOnly WindowEnd, int StartMinute,
    long MaxFileBytes, IReadOnlyList<string> SkipExtensions, int SpeedMbit);

/// <summary>One file in a snapshot. Path is relative to the user's folder.</summary>
public sealed record BackupItem(string User, string Sid, string Folder, string Path, long Size, DateTimeOffset MtimeUtc, string BlobId);

public sealed record BackupSnapshot(Guid Id, DateTimeOffset CreatedUtc, string Machine, IReadOnlyList<BackupItem> Items);

/// <summary>A snapshot as the store holds it: the blob ids it uses in plain (ids reveal nothing), the rest encrypted.</summary>
public sealed record SnapshotEnvelope(Guid Id, IReadOnlyList<string> BlobIds, string Payload);

/// <summary>A night's result. Full = the store answered 507 (out of room).</summary>
public sealed record BackupDoneReport(Guid SetId, Guid? SnapshotId, DateTimeOffset At, int Files, long Bytes, long NewBytes, int Skipped,
    string? Error, bool Full);

/// <summary>What an agent needs to read a set it restores from: its key and a read-only store.</summary>
public sealed record RestoreAccess(string Key, BackupStoreRef Store, int SpeedMbit);

/// <summary>The backup-restore command's argument: set, snapshot and optionally one user.</summary>
public sealed record BackupRestoreOrder(Guid SetId, Guid SnapshotId, string? User)
{
    public string Argument() => $"{SetId:N}|{SnapshotId:N}|{User}";

    public static bool TryParse(string? argument, out BackupRestoreOrder order)
    {
        order = new(Guid.Empty, Guid.Empty, null);
        if (argument?.Split('|') is not [var s, var n, var u] || !Guid.TryParseExact(s, "N", out var set) || !Guid.TryParseExact(n, "N", out var snap))
            return false;
        order = new(set, snap, u.Length == 0 ? null : u);
        return true;
    }
}
