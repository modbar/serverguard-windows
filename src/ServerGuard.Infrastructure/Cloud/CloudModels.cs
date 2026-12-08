namespace ServerGuard.Infrastructure.Cloud;

public enum CloudKind { S3, GoogleDrive, Dropbox, OneDrive }

/// <summary>
/// A cloud backup destination. Secrets (SecretKey, ClientSecret, RefreshToken) are stored DPAPI-encrypted and never returned.
/// S3-compatible storage (AWS, Wasabi, Backblaze B2, MinIO...) supports Object Lock: archives cannot be deleted or
/// changed until the retention date, not even with the access key (protection against ransomware and insiders).
/// </summary>
public sealed record CloudTarget
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public string Name { get; init; } = "";
    public CloudKind Kind { get; init; }
    public bool Enabled { get; init; } = true;

    // S3-compatible
    public string? Endpoint { get; init; }          // e.g. https://s3.eu-central-1.amazonaws.com, https://s3.wasabisys.com
    public string? Region { get; init; }
    public string? Bucket { get; init; }
    public string? AccessKey { get; init; }
    public string? SecretKey { get; init; }
    public int ObjectLockDays { get; init; }        // 0 = no lock headers
    public string ObjectLockMode { get; init; } = "COMPLIANCE";
    public bool PathStyle { get; init; } = true;

    // OAuth providers (Google Drive, Dropbox, OneDrive): the admin registers their own app and supplies the ids.
    public string? ClientId { get; init; }
    public string? ClientSecret { get; init; }
    public string? RefreshToken { get; init; }
    public string? AccountName { get; init; }

    public string Folder { get; init; } = "ServerGuard Backups";
    public int KeepLast { get; init; } = 14;
}

public sealed record RemoteFile(string Id, string Name, long Size, DateTimeOffset? Modified);

public sealed record ConnectStart(string? VerificationUrl, string? UserCode, string? AuthorizeUrl, string Instructions);

public interface ICloudProvider
{
    Task TestAsync(CancellationToken ct);
    Task<RemoteFile> UploadAsync(string localPath, string name, Action<string>? log, CancellationToken ct);
    Task<IReadOnlyList<RemoteFile>> ListAsync(CancellationToken ct);
    Task DeleteAsync(RemoteFile file, CancellationToken ct);
    Task DownloadAsync(RemoteFile file, string localPath, CancellationToken ct);
}

public sealed class CloudException(string message) : Exception(message);
