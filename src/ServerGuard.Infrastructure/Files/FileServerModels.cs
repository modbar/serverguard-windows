namespace ServerGuard.Infrastructure.Files;

public enum AccessLevel { Read, Modify, FullControl }

public sealed record SharePermission(string Identity, AccessLevel Level);

public sealed record ShareInfo(
    string Name, string Path, string? Description, bool AccessBased, bool Encrypted, int CurrentUsers, bool IsSystem);

public sealed record NewShareRequest(
    string Name, string Path, string? Description, bool AccessBased = true, bool Encrypt = false,
    IReadOnlyList<SharePermission>? Permissions = null);

public sealed record UpdateShareRequest(string? Description, bool? AccessBased, bool? Encrypt);

public sealed record AclEntry(string Identity, string Sid, string Rights, string Type, bool Inherited, string AppliesTo);

public sealed record FolderAcl(string Path, string? Owner, bool InheritanceEnabled, IReadOnlyList<AclEntry> Entries);

public sealed record OpenFileInfo(string FileId, string Path, string? User, string? Computer, int Locks);

public sealed record SessionInfo(string SessionId, string? User, string? Computer, int OpenFiles, long Seconds);

public sealed record QuotaInfo(string Path, long LimitBytes, long UsageBytes, bool SoftLimit, string? Description);

public sealed record NewQuotaRequest(string Path, long LimitBytes, bool SoftLimit, string? Description);

public sealed record ScreenInfo(string Path, IReadOnlyList<string> Groups, bool Active);

public sealed record NewScreenRequest(string Path, bool BlockRansomware = true, bool BlockExecutables = false);

public sealed record FsrmStatus(bool? Installed, bool ModuleAvailable);
