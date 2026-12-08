namespace ServerGuard.Core.Backup;

/// <summary>Plain-text (but authenticated) archive header: lets ServerGuard list archives without decrypting them.</summary>
public sealed record ArchiveHeader(
    int Format, Guid BackupId, Guid VaultId, Guid JobId, string JobName, string Host, DateTimeOffset CreatedUtc, string AppVersion);

public sealed record ArchiveEntry(string Path, long Size, string Sha256, DateTimeOffset Modified);

/// <summary>Encrypted table of contents written at the end of the archive.</summary>
public sealed record ArchiveManifest(
    Guid BackupId,
    string HeaderSha256,
    long ChunkCount,
    long CompressedBytes,
    long TotalBytes,
    IReadOnlyList<ArchiveEntry> Entries,
    IReadOnlyList<string> Warnings,
    DateTimeOffset CompletedUtc);

public sealed record ArchiveVerification(bool Valid, int FilesChecked, long BytesChecked, string? Error);

public sealed record RestoreResult(int FilesRestored, long BytesRestored, IReadOnlyList<string> Errors);

public sealed class ArchiveCorruptException(string message) : Exception(message);
