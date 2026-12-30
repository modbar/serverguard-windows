using System.Globalization;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Crypto;

namespace ServerGuard.Agent.Backup;

/// <summary>Restores a snapshot into C:\Restored-yyyy-MM-dd\{user}\{folder}\…, a folder this restore makes itself (" (2)" when the name is
/// taken), never over a file that is there. The tree is SYSTEM and Administrators only while it fills; each user gets their own folder only
/// once its files are in. A file that fails (changed in the store) is counted and the rest go on.</summary>
public static class BackupRestoreRunner
{
    public const string Root = @"C:\";

    public static string DayFolder(DateTimeOffset now) => Path.Combine(Root, "Restored-" + now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));

    public static string TargetPath(string root, string user, string folder, string rel, Func<string, bool> exists)
    {
        var path = Path.Combine(root, user, folder, rel);
        if (!exists(path)) return path;
        var dir = Path.GetDirectoryName(path)!;
        var name = Path.GetFileNameWithoutExtension(path);
        var ext = Path.GetExtension(path);
        for (var n = 2; ; n++)
        {
            var next = Path.Combine(dir, $"{name} ({n}){ext}");
            if (!exists(next)) return next;
        }
    }

    /// <summary>A single plain name (user, folder) or a relative path that stays inside its folder.</summary>
    private static bool Safe(string part, bool allowSubfolders)
    {
        if (string.IsNullOrWhiteSpace(part) || Path.IsPathRooted(part) || part.Contains(':') || part.IndexOfAny(Path.GetInvalidPathChars()) >= 0) return false;
        var segments = part.Split('\\', '/');
        if (!allowSubfolders && segments.Length != 1) return false;
        return segments.All(s => s.Length > 0 && s != "." && s != "..");
    }

    public static async Task<(bool Ok, string Summary)> RunAsync(BackupRestoreOrder order, RestoreAccess access, IRestoreTarget target,
        IBackupStoreClient store, DateTimeOffset now, CancellationToken ct)
    {
        var key = Convert.FromBase64String(access.Key);
        SnapshotEnvelope? envelope;
        try { envelope = await store.GetSnapshotAsync(order.SnapshotId, ct); }
        catch (Exception ex) when (ex is HttpRequestException or BackupStoreGoneException or IOException) { return (false, "The backup cannot be read: " + ex.Message); }
        if (envelope is null) return (false, "The snapshot is no longer in the backup (older than the retention).");
        BackupSnapshot snapshot;
        try { snapshot = BranchBackupFormat.OpenSnapshot(envelope, key); }
        catch (BackupTamperedException) { return (false, "The snapshot was changed in the store; nothing was restored."); }

        var items = snapshot.Items.Where(i => order.User is null || i.User.Equals(order.User, StringComparison.OrdinalIgnoreCase)).ToList();
        string? root = null;
        for (var n = 1; n <= 100 && root is null; n++)
        {
            var candidate = n == 1 ? DayFolder(now) : $"{DayFolder(now)} ({n})";
            try { if (target.TryCreateRoot(candidate)) root = candidate; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return (false, $"Could not make {candidate}: {ex.Message}"); }
        }
        if (root is null) return (false, $"Could not make a new folder for the restore: {DayFolder(now)} … (100) are all taken.");
        int done = 0, failed = 0;
        Dictionary<string, string> users = new(StringComparer.OrdinalIgnoreCase); // user folder → SID, given rights after the files
        foreach (var item in items)
        {
            ct.ThrowIfCancellationRequested();
            if (!Safe(item.User, false) || !Safe(item.Folder, false) || !Safe(item.Path, true) || !BranchBackupFormat.IsId(item.BlobId)) { failed++; continue; }
            try
            {
                var path = TargetPath(root, item.User, item.Folder, item.Path, target.Exists);
                await target.CreateAsync(path, item.MtimeUtc, async (output, c) =>
                {
                    await using var blob = await store.GetBlobAsync(item.BlobId, c);
                    await BranchBackupFormat.DecryptAsync(blob, output, key, item.BlobId, c);
                }, ct);
                done++;
                users.TryAdd(Path.Combine(root, item.User), item.Sid);
            }
            catch (Exception ex) when (ex is BackupTamperedException or IOException or UnauthorizedAccessException or HttpRequestException
                                       or BackupStoreGoneException or KeyNotFoundException)
            {
                failed++;
            }
        }
        var unsecured = 0;
        List<string> noAccount = [];
        foreach (var (folder, sid) in users)
        {
            if (target.SidOnThisPc(sid, Path.GetFileName(folder)) is not { } here) { noAccount.Add(Path.GetFileName(folder)); continue; }
            try { await target.SecureUserFolderAsync(folder, here, ct); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { unsecured++; }
        }
        var where = order.User is null ? root : Path.Combine(root, order.User);
        var summary = $"Restored {done} file{(done == 1 ? "" : "s")} from {snapshot.Machine} ({snapshot.CreatedUtc:yyyy-MM-dd HH:mm} UTC) to {where}"
            + (failed > 0 ? $"; {failed} failed." : ".")
            + (unsecured > 0 ? $" {unsecured} user folder(s) could not be opened to their user: an administrator can give the rights." : "")
            + string.Concat(noAccount.Select(u => $" {u} has no account on this PC: an administrator can give the rights to {Path.Combine(root, u)}."));
        return (failed == 0 && unsecured == 0 && noAccount.Count == 0, summary);
    }
}
