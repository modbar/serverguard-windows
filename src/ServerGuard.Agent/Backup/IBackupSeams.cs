using ServerGuard.Agent.ResetJoin;
using ServerGuard.Core.Backup;

namespace ServerGuard.Agent.Backup;

/// <summary>A shadow copy of the volumes the users' folders are on: files are read from it, so open and locked files are consistent.</summary>
public interface IBackupShadow : IAsyncDisposable
{
    /// <summary>The path of a live file inside the shadow copy.</summary>
    string Map(string path);
}

/// <summary>The PC's side of a backup or restore (Windows: WindowsBackupFiles).</summary>
public interface IBackupFiles
{
    Task<IReadOnlyList<UserProfile>> ProfilesAsync(CancellationToken ct);
    /// <param name="volumes">Roots such as C:\ and D:\.</param>
    Task<IBackupShadow> OpenShadowAsync(IReadOnlyList<string> volumes, CancellationToken ct);
    /// <summary>Every file under the folder, recursively, with its path relative to it. Folders it cannot read are passed over.</summary>
    IEnumerable<(string RelPath, long Size, DateTimeOffset MtimeUtc)> EnumerateFiles(string folder);
    Stream OpenRead(string path);
    /// <summary>On mains power, or a battery at 40 % or more.</summary>
    bool PowerOk();
}

/// <summary>Where a restore writes: never over an existing file.</summary>
public interface IRestoreTarget
{
    bool Exists(string path);
    /// <summary>Makes the folder a restore writes into, SYSTEM and Administrators only. False when it was there already, or turned out not to be
    /// this service's own (a user's folder or junction planted under that name): never written into.</summary>
    bool TryCreateRoot(string path);
    /// <summary>Creates the file (and its folders) and fills it; on failure the file is deleted and the error rethrown.</summary>
    Task CreateAsync(string path, DateTimeOffset mtimeUtc, Func<Stream, CancellationToken, Task> write, CancellationToken ct);
    /// <summary>The SID to give a user's folder on this PC: the backed-up one when this PC knows it, else the account of the same name here (a
    /// local account's SID exists only on the PC it was made on), else null.</summary>
    string? SidOnThisPc(string sid, string user);
    /// <summary>Only the user (their SID), SYSTEM and Administrators may open the folder.</summary>
    Task SecureUserFolderAsync(string path, string sid, CancellationToken ct);
}

/// <summary>The set's store, on the branch DP or at HQ.</summary>
public interface IBackupStoreClient
{
    Task<bool> HasBlobAsync(string id, CancellationToken ct);
    /// <param name="write">Writes the encrypted blob, exactly <paramref name="length"/> bytes.</param>
    /// <exception cref="BackupStoreFullException">507.</exception>
    Task PutBlobAsync(string id, long length, Func<Stream, CancellationToken, Task> write, CancellationToken ct);
    Task PutSnapshotAsync(SnapshotEnvelope envelope, CancellationToken ct);
    Task<IReadOnlyList<(Guid Id, DateTimeOffset Received)>> ListSnapshotsAsync(CancellationToken ct);
    Task<SnapshotEnvelope?> GetSnapshotAsync(Guid id, CancellationToken ct);
    Task<Stream> GetBlobAsync(string id, CancellationToken ct);
}

/// <summary>The store is over its quota or below 10 GB free (507).</summary>
public sealed class BackupStoreFullException(string message) : Exception(message);

/// <summary>The store no longer takes this set (403/404 for the set): it moved home, was deleted, or the ticket expired.</summary>
public sealed class BackupStoreGoneException(string message) : Exception(message);
