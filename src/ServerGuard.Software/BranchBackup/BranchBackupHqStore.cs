using ServerGuard.Core.Backup;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Software.BranchBackup;

/// <summary>The HQ store for branches without a distribution point: {data}\branch-backup\store. Writes only by the set's owner, reads by
/// the owner or a restore order (<see cref="BranchBackupService.MayAccessHq"/>).</summary>
public sealed class BranchBackupHqStore(BranchBackupService backup, Func<long> freeBytes, TimeProvider clock)
{
    /// <summary>One store for every request (one lock, one byte count); quota and retention are read from the settings when used.</summary>
    public BranchBackupStore Store { get; } = new(Path.Combine(JsonFile.DataDirectory, "branch-backup", "store"), clock.GetUtcNow, freeBytes,
        backup.HqQuotaBytes, backup.RetentionDays);

    public BackupStoreResult Has(Guid agent, Guid set, string id) =>
        !backup.MayAccessHq(agent, set, write: false) ? BackupStoreResult.Forbidden
        : !BranchBackupFormat.IsId(id) ? BackupStoreResult.Bad
        : Store.HasBlob(set, id) ? BackupStoreResult.Ok : BackupStoreResult.NotFound;

    public Stream? OpenBlob(Guid agent, Guid set, string id, out BackupStoreResult result)
    {
        result = Has(agent, set, id);
        return result == BackupStoreResult.Ok ? Store.OpenBlob(set, id) : null;
    }

    public Task<BackupStoreResult> PutBlobAsync(Guid agent, Guid set, string id, Stream body, long length, CancellationToken ct) =>
        backup.MayAccessHq(agent, set, write: true) ? Store.PutBlobAsync(set, id, body, length, ct) : Task.FromResult(BackupStoreResult.Forbidden);

    public IReadOnlyList<(Guid Id, DateTimeOffset Received, long Bytes)>? Snapshots(Guid agent, Guid set, out BackupStoreResult result)
    {
        result = backup.MayAccessHq(agent, set, write: false) ? BackupStoreResult.Ok : BackupStoreResult.Forbidden;
        return result == BackupStoreResult.Ok ? Store.Snapshots(set) : null;
    }

    public Stream? OpenSnapshot(Guid agent, Guid set, Guid id, out BackupStoreResult result)
    {
        result = backup.MayAccessHq(agent, set, write: false) ? BackupStoreResult.Ok : BackupStoreResult.Forbidden;
        if (result != BackupStoreResult.Ok) return null;
        var s = Store.OpenSnapshot(set, id);
        if (s is null) result = BackupStoreResult.NotFound;
        return s;
    }

    public Task<BackupStoreResult> PutSnapshotAsync(Guid agent, Guid set, Guid id, Stream body, CancellationToken ct) =>
        backup.MayAccessHq(agent, set, write: true) ? Store.PutSnapshotAsync(set, id, body, ct) : Task.FromResult(BackupStoreResult.Forbidden);

    /// <summary>Deletes the data of sets the server no longer keeps at HQ (deleted, dropped after 30 days).</summary>
    public void Sweep() => Store.DeleteSetsExcept(backup.HqSets().ToHashSet());
}
