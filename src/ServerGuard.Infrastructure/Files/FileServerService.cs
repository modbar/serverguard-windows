using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;

namespace ServerGuard.Infrastructure.Files;

/// <summary>
/// SMB shares (SmbShare module), NTFS permissions (.NET ACL APIs), open files / sessions and
/// FSRM quotas + file screening (FileServerResourceManager module).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class FileServerService(IPowerShellExecutor ps)
{
    public const string RansomwareGroup = "ServerGuard - Ransomware";
    public const string ExecutablesGroup = "ServerGuard - Executables";

    /// <summary>Extensions and ransom-note names used by common ransomware families.</summary>
    public static readonly string[] RansomwarePatterns =
    [
        "*.locky", "*.zepto", "*.odin", "*.thor", "*.aesir", "*.zzzzz", "*.cerber", "*.cerber2", "*.cerber3", "*.crypt", "*.crypted",
        "*.cryptolocker", "*.crypz", "*.cryp1", "*.encrypted", "*.enc", "*.locked", "*.lock", "*.wncry", "*.wnry", "*.wcry", "*.wncryt",
        "*.micro", "*.crysis", "*.dharma", "*.wallet", "*.onion", "*.ryk", "*.ryuk", "*.conti", "*.lockbit", "*.basta", "*.hive",
        "*.akira", "*.royal", "*.blackcat", "*.phobos", "*.makop", "*.stop", "*.djvu", "*.ecc", "*.ezz", "*.exx", "*.vvv", "*.xyz",
        "*.aaa", "*.abc", "*.ccc", "*.r5a", "*.xtbl", "*.ttt", "*.coverton", "*.vault", "*.petya", "*.sage", "*.globe",
        "*DECRYPT_INSTRUCTION*", "*HOW_TO_DECRYPT*", "*HOW-TO-DECRYPT*", "*HELP_DECRYPT*", "*DECRYPT-FILES*", "*RECOVER-FILES*",
        "*RECOVERY_KEY*", "*_HELP_instructions*", "*README_FOR_DECRYPT*", "*restore_files_*", "*!!!README!!!*", "*_readme_.txt",
        "*-DECRYPT.txt", "*-RECOVER-*", "*How_To_Restore*",
    ];

    public static readonly string[] ExecutablePatterns =
        ["*.exe", "*.com", "*.scr", "*.pif", "*.bat", "*.cmd", "*.ps1", "*.vbs", "*.vbe", "*.js", "*.jse", "*.wsf", "*.hta", "*.msi", "*.cpl"];

    private static readonly HashSet<string> SystemShares = new(StringComparer.OrdinalIgnoreCase) { "NETLOGON", "SYSVOL", "print$" };

    private async Task<PsResult> Run(PsCommand cmd, CancellationToken ct)
    {
        var r = await ps.InvokeAsync(cmd, ct);
        r.EnsureSuccess();
        return r;
    }

    // ---------------- validation ----------------

    public static string ShareName(string? name)
    {
        var n = (name ?? "").Trim();
        if (!ShareNameRegex().IsMatch(n)) throw new DirectoryValidationException("Share name: 1-80 characters, no \\ / : * ? \" < > | [ ] = ; , +");
        return n;
    }

    public static string LocalPath(string? path)
    {
        var p = (path ?? "").Trim();
        if (!LocalPathRegex().IsMatch(p) || p.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0 || p.Any(char.IsControl))
            throw new DirectoryValidationException(@"Folder must be a full local path like D:\Shares\Sales.");
        var full = Path.GetFullPath(p).TrimEnd('\\');
        if (full.Length <= 3) throw new DirectoryValidationException("Do not share a whole drive; use a folder.");
        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (full.StartsWith(windir, StringComparison.OrdinalIgnoreCase) ||
            full.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase))
            throw new DirectoryValidationException("System folders cannot be shared.");
        return full;
    }

    // ---------------- shares ----------------

    public async Task<IReadOnlyList<ShareInfo>> GetSharesAsync(CancellationToken ct = default)
    {
        var r = await Run(PsCommand.Of("Get-SmbShare"), ct);
        return r.Objects.Select(o =>
        {
            var name = o.Req("Name");
            return new ShareInfo(name, o.Req("Path"), o.Str("Description"),
                string.Equals(o.Str("FolderEnumerationMode"), "AccessBased", StringComparison.OrdinalIgnoreCase),
                o.Bool("EncryptData"), o.Int("CurrentUsers") ?? 0,
                o.Bool("Special") || name.EndsWith('$') || SystemShares.Contains(name));
        }).OrderBy(s => s.IsSystem).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// Creates the folder (if needed) with a secure NTFS baseline and shares it. Share-level access is
    /// "Authenticated Users: Change, Administrators: Full"; the real control is NTFS (Microsoft best practice).
    /// Access-based enumeration hides folders a user cannot open.
    /// </summary>
    public async Task CreateShareAsync(NewShareRequest req, CancellationToken ct = default)
    {
        var name = ShareName(req.Name);
        var path = LocalPath(req.Path);
        var grants = (req.Permissions ?? []).Where(p => !string.IsNullOrWhiteSpace(p.Identity)).ToList();
        foreach (var g in grants) NtfsPermissions.Resolve(g.Identity); // validate before touching anything

        var existed = Directory.Exists(path);
        Directory.CreateDirectory(path);
        if (!existed || grants.Count > 0) NtfsPermissions.ApplyShareBaseline(path, grants);

        var cmd = PsCommand.Of("New-SmbShare")
            .With("Name", name).With("Path", path)
            .With("FullAccess", new[] { NtfsPermissions.Name(NtfsPermissions.Administrators) })
            .With("ChangeAccess", new[] { NtfsPermissions.Name(NtfsPermissions.AuthenticatedUsers) })
            .With("FolderEnumerationMode", req.AccessBased ? "AccessBased" : "Unrestricted")
            .With("EncryptData", req.Encrypt);
        if (DirectoryValidation.Optional(req.Description) is { } d) cmd.With("Description", d);
        await Run(cmd, ct);
    }

    public async Task UpdateShareAsync(string name, UpdateShareRequest req, CancellationToken ct = default)
    {
        var cmd = PsCommand.Of("Set-SmbShare").With("Name", ShareName(name)).With("Force", true);
        if (req.Description is not null) cmd.With("Description", req.Description.Trim());
        if (req.AccessBased is { } abe) cmd.With("FolderEnumerationMode", abe ? "AccessBased" : "Unrestricted");
        if (req.Encrypt is { } enc) cmd.With("EncryptData", enc);
        await Run(cmd, ct);
    }

    /// <summary>Stops sharing; the folder and its files are left untouched.</summary>
    public async Task RemoveShareAsync(string name, CancellationToken ct = default)
    {
        var n = ShareName(name);
        if (n.EndsWith('$') || SystemShares.Contains(n)) throw new DirectoryValidationException("System shares cannot be removed.");
        await Run(PsCommand.Of("Remove-SmbShare").With("Name", n).With("Force", true), ct);
    }

    public async Task<string> SharePathAsync(string name, CancellationToken ct = default)
    {
        var r = await Run(PsCommand.Of("Get-SmbShare").With("Name", ShareName(name)), ct);
        return r.Objects.FirstOrDefault()?.Str("Path") ?? throw new DirectoryValidationException($"Share '{name}' not found.");
    }

    /// <summary>The share's root folder, refusing system shares (C$, ADMIN$, SYSVOL...) and drive roots.</summary>
    public async Task<string> ShareRootAsync(string share, CancellationToken ct = default)
    {
        var n = ShareName(share);
        var info = (await GetSharesAsync(ct)).FirstOrDefault(s => s.Name.Equals(n, StringComparison.OrdinalIgnoreCase))
            ?? throw new DirectoryValidationException($"Share '{n}' not found.");
        if (info.IsSystem) throw new DirectoryValidationException("Permissions of system shares are not managed here.");
        return LocalPath(info.Path);
    }

    /// <summary>A folder inside a share; <paramref name="path"/> is relative to the share's root (empty = the root).</summary>
    public async Task<string> FolderAsync(string share, string? path, CancellationToken ct = default) =>
        FolderPath.Resolve(await ShareRootAsync(share, ct), path);

    public async Task<FolderList> GetFoldersAsync(string share, string? path, CancellationToken ct = default)
    {
        var root = await ShareRootAsync(share, ct);
        return FileErrors.Translate(() => NtfsPermissions.ListFolders(root, FolderPath.Resolve(root, path)));
    }

    public async Task<FolderAcl> GetPermissionsAsync(string share, string? path = null, CancellationToken ct = default)
    {
        var full = await FolderAsync(share, path, ct);
        return FileErrors.Translate(() => NtfsPermissions.Read(full));
    }

    /// <summary>At the share's root a plain grant; deeper down, the folders above also get a "see the path" rule.</summary>
    public async Task GrantAsync(string share, string? path, SharePermission grant, CancellationToken ct = default)
    {
        var root = await ShareRootAsync(share, ct);
        var full = FolderPath.Resolve(root, path);
        FileErrors.Translate(() =>
        {
            if (full.Equals(root, StringComparison.OrdinalIgnoreCase)) NtfsPermissions.Grant(full, grant);
            else NtfsPermissions.GrantWithPath(root, full, grant);
        });
    }

    public async Task RevokeAsync(string share, string? path, string identity, CancellationToken ct = default)
    {
        var full = await FolderAsync(share, path, ct);
        FileErrors.Translate(() => NtfsPermissions.Revoke(full, identity));
    }

    public async Task RevokePathAsync(string share, string? path, string identity, CancellationToken ct = default)
    {
        var full = await FolderAsync(share, path, ct);
        FileErrors.Translate(() => NtfsPermissions.RevokePath(full, identity));
    }

    public async Task SetInheritanceAsync(string share, string? path, bool enabled, CancellationToken ct = default)
    {
        var root = await ShareRootAsync(share, ct);
        FileErrors.Translate(() => NtfsPermissions.SetInheritance(root, FolderPath.Resolve(root, path), enabled));
    }

    public static string AuditTarget(string share, string? path) =>
        string.IsNullOrWhiteSpace(path) ? share : $"{share}\\{path.Trim('\\', '/')}";

    // ---------------- who is connected ----------------

    public async Task<IReadOnlyList<SessionInfo>> GetSessionsAsync(CancellationToken ct = default)
    {
        var r = await Run(PsCommand.Of("Get-SmbSession"), ct);
        return r.Objects.Select(o => new SessionInfo(o.Req("SessionId"), o.Str("ClientUserName"), o.Str("ClientComputerName"),
            o.Int("NumOpens") ?? 0, long.TryParse(o.Str("SecondsExists"), out var s) ? s : 0)).ToList();
    }

    public async Task<IReadOnlyList<OpenFileInfo>> GetOpenFilesAsync(CancellationToken ct = default)
    {
        var r = await Run(PsCommand.Of("Get-SmbOpenFile"), ct);
        return r.Objects.Select(o => new OpenFileInfo(o.Req("FileId"), o.Req("Path"), o.Str("ClientUserName"), o.Str("ClientComputerName"),
            o.Int("Locks") ?? 0)).OrderBy(f => f.Path, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public Task CloseFileAsync(string fileId, CancellationToken ct = default) =>
        Run(PsCommand.Of("Close-SmbOpenFile").With("FileId", ParseId(fileId)).With("Force", true), ct);

    public Task CloseSessionAsync(string sessionId, CancellationToken ct = default) =>
        Run(PsCommand.Of("Close-SmbSession").With("SessionId", ParseId(sessionId)).With("Force", true), ct);

    private static ulong ParseId(string id) =>
        ulong.TryParse(id, out var v) ? v : throw new DirectoryValidationException("Invalid id.");

    // ---------------- ransomware response ----------------

    /// <summary>Users with open files under <paramref name="path"/> (the canary itself first).</summary>
    public async Task<IReadOnlyList<string>> UsersWithOpenFilesAsync(string path, string? exactFile, CancellationToken ct = default)
    {
        var open = await GetOpenFilesAsync(ct);
        var onFile = open.Where(f => exactFile is not null && f.Path.Equals(exactFile, StringComparison.OrdinalIgnoreCase)).Select(f => f.User);
        var underShare = open.Where(f => f.Path.StartsWith(path, StringComparison.OrdinalIgnoreCase)).Select(f => f.User);
        return onFile.Concat(underShare).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Denies a user on every non-system share and drops their SMB sessions (reversible with UnblockUserAsync).</summary>
    public async Task<IReadOnlyList<string>> BlockUserAsync(string user, CancellationToken ct = default)
    {
        var done = new List<string>();
        foreach (var share in (await GetSharesAsync(ct)).Where(s => !s.IsSystem))
        {
            var r = await ps.InvokeAsync(PsCommand.Of("Block-SmbShareAccess").With("Name", share.Name).With("AccountName", new[] { user }).With("Force", true), ct);
            if (r.Success) done.Add(share.Name);
        }
        await ps.InvokeAsync(PsCommand.Of("Close-SmbSession").With("ClientUserName", user).With("Force", true), ct);
        return done;
    }

    /// <summary>Closes every SMB session of a user (they can reconnect unless blocked).</summary>
    public async Task DisconnectUserAsync(string user, CancellationToken ct = default)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Close-SmbSession").With("ClientUserName", user).With("Force", true), ct);
        r.EnsureSuccess();
    }

    /// <summary>Closes every SMB session from one computer (an IP address, as Get-SmbSession shows it).</summary>
    public async Task DisconnectComputerAsync(string computer, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(computer) || computer.Any(c => !(char.IsLetterOrDigit(c) || c is '.' or ':' or '-' or '[' or ']' or '%')))
            throw new DirectoryValidationException("Invalid computer address.");
        var r = await ps.InvokeAsync(PsCommand.Of("Close-SmbSession").With("ClientComputerName", computer).With("Force", true), ct);
        // No session from that computer is not an error.
        if (!r.Success && r.Errors.All(e => !e.Contains("No MSFT_SmbSession", StringComparison.OrdinalIgnoreCase))) r.EnsureSuccess();
    }

    public async Task UnblockUserAsync(string user, CancellationToken ct = default)
    {
        foreach (var share in (await GetSharesAsync(ct)).Where(s => !s.IsSystem))
            await ps.InvokeAsync(PsCommand.Of("Unblock-SmbShareAccess").With("Name", share.Name).With("AccountName", new[] { user }).With("Force", true), ct);
    }

    // ---------------- FSRM ----------------

    private const string Fsrm = "FileServerResourceManager";

    public async Task<FsrmStatus> GetFsrmStatusAsync(CancellationToken ct = default)
    {
        var feature = await ps.InvokeAsync(PsCommand.Of("Get-WindowsFeature").With("Name", "FS-Resource-Manager")
            .FromModule("ServerManager").InWindowsPowerShell(), ct);
        var module = await ps.InvokeAsync(PsCommand.Of("Get-Module").Switch("ListAvailable").With("Name", Fsrm), ct);
        return new FsrmStatus(feature.Success && feature.Objects.Count > 0 ? feature.Objects[0].Bool("Installed") : null, module.Objects.Count > 0);
    }

    public Task<PsResult> InstallFsrmAsync(CancellationToken ct = default) =>
        ps.InvokeAsync(PsCommand.Of("Install-WindowsFeature").With("Name", "FS-Resource-Manager").Switch("IncludeManagementTools")
            .FromModule("ServerManager").InWindowsPowerShell().WithTimeout(TimeSpan.FromMinutes(30)), ct);

    public async Task<IReadOnlyList<QuotaInfo>> GetQuotasAsync(CancellationToken ct = default)
    {
        var r = await Run(PsCommand.Of("Get-FsrmQuota").FromModule(Fsrm), ct);
        return r.Objects.Select(o => new QuotaInfo(o.Req("Path"), Long(o.Str("Size")), Long(o.Str("Usage")), o.Bool("SoftLimit"), o.Str("Description")))
            .OrderBy(q => q.Path, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task SetQuotaAsync(NewQuotaRequest req, CancellationToken ct = default)
    {
        var path = LocalPath(req.Path);
        if (req.LimitBytes < 1024 * 1024) throw new DirectoryValidationException("Quota must be at least 1 MB.");
        var existing = await ps.InvokeAsync(PsCommand.Of("Get-FsrmQuota").FromModule(Fsrm).With("Path", path), ct);
        var cmd = PsCommand.Of(existing.Success && existing.Objects.Count > 0 ? "Set-FsrmQuota" : "New-FsrmQuota").FromModule(Fsrm)
            .With("Path", path).With("Size", (ulong)req.LimitBytes).With("SoftLimit", req.SoftLimit);
        if (DirectoryValidation.Optional(req.Description) is { } d) cmd.With("Description", d);
        await Run(cmd, ct);
    }

    public Task RemoveQuotaAsync(string path, CancellationToken ct = default) =>
        Run(PsCommand.Of("Remove-FsrmQuota").FromModule(Fsrm).With("Path", LocalPath(path)).With("Confirm", false), ct);

    public async Task<IReadOnlyList<ScreenInfo>> GetScreensAsync(CancellationToken ct = default)
    {
        var r = await Run(PsCommand.Of("Get-FsrmFileScreen").FromModule(Fsrm), ct);
        return r.Objects.Select(o => new ScreenInfo(o.Req("Path"), o.List("IncludeGroup"), o.Bool("Active")))
            .OrderBy(s => s.Path, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Active (blocking) screen. The ServerGuard file groups are created or refreshed in the same session.</summary>
    public static IReadOnlyList<PsCommand> ScreenCommands(NewScreenRequest req, bool ransomwareGroupExists, bool executablesGroupExists)
    {
        var path = LocalPath(req.Path);
        if (!req.BlockRansomware && !req.BlockExecutables) throw new DirectoryValidationException("Choose what to block.");
        var batch = new List<PsCommand>();
        var groups = new List<string>();
        if (req.BlockRansomware)
        {
            batch.Add(PsCommand.Of(ransomwareGroupExists ? "Set-FsrmFileGroup" : "New-FsrmFileGroup").FromModule(Fsrm)
                .With("Name", RansomwareGroup).With("IncludePattern", RansomwarePatterns));
            groups.Add(RansomwareGroup);
        }
        if (req.BlockExecutables)
        {
            batch.Add(PsCommand.Of(executablesGroupExists ? "Set-FsrmFileGroup" : "New-FsrmFileGroup").FromModule(Fsrm)
                .With("Name", ExecutablesGroup).With("IncludePattern", ExecutablePatterns));
            groups.Add(ExecutablesGroup);
        }
        batch.Add(PsCommand.Of("New-FsrmFileScreen").FromModule(Fsrm).With("Path", path).With("IncludeGroup", groups.ToArray())
            .With("Active", true).With("Description", "Created by ServerGuard"));
        return batch;
    }

    public async Task AddScreenAsync(NewScreenRequest req, CancellationToken ct = default)
    {
        var groups = await ps.InvokeAsync(PsCommand.Of("Get-FsrmFileGroup").FromModule(Fsrm), ct);
        var names = groups.Objects.Select(o => o.Str("Name")).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var r = await ps.InvokeSequenceAsync(ScreenCommands(req, names.Contains(RansomwareGroup), names.Contains(ExecutablesGroup)), ct);
        r.EnsureSuccess();
    }

    public Task RemoveScreenAsync(string path, CancellationToken ct = default) =>
        Run(PsCommand.Of("Remove-FsrmFileScreen").FromModule(Fsrm).With("Path", LocalPath(path)).With("Confirm", false), ct);

    private static long Long(string? s) => long.TryParse(s, out var v) ? v : 0;

    [GeneratedRegex(@"^[^\\/:*?""<>|\[\]=;,+]{1,80}$")]
    private static partial Regex ShareNameRegex();

    [GeneratedRegex(@"^[A-Za-z]:\\")]
    private static partial Regex LocalPathRegex();
}
