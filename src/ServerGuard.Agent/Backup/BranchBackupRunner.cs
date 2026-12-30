using System.Security.Cryptography;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Distribution;

namespace ServerGuard.Agent.Backup;

/// <summary>One night's backup of the users' Desktop, Documents and Downloads: read from a shadow copy, unchanged files reuse their blob,
/// new content is encrypted on the PC and sent once, and the snapshot goes last (a run cut short leaves no snapshot, only blobs the next
/// run reuses).</summary>
public static class BranchBackupRunner
{
    /// <summary>Real users only: local and domain accounts (S-1-5-21-…) and Entra ID accounts (S-1-12-1-…).</summary>
    public static bool IsUserSid(string sid) =>
        sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) || sid.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase);

    /// <summary>The night a moment belongs to: after midnight in a window that crosses it, still the evening before.</summary>
    public static DateOnly NightOf(BackupPlan plan, DateTimeOffset localNow)
    {
        var day = DateOnly.FromDateTime(localNow.DateTime);
        var t = TimeOnly.FromDateTime(localNow.DateTime);
        return plan.WindowStart > plan.WindowEnd && t < plan.WindowEnd ? day.AddDays(-1) : day;
    }

    /// <summary>Inside the window, at least StartMinute minutes into it, and not run yet this night.</summary>
    public static bool Due(BackupPlan plan, DateTimeOffset localNow, DateOnly? lastRunNight)
    {
        var t = TimeOnly.FromDateTime(localNow.DateTime);
        if (!DpRules.InWindow(t, plan.WindowStart, plan.WindowEnd)) return false;
        var into = (t - plan.WindowStart).TotalMinutes; // TimeOnly subtraction wraps around midnight
        return into >= plan.StartMinute && lastRunNight != NightOf(plan, localNow);
    }

    public static async Task<BackupDoneReport> RunAsync(BackupPlan plan, BackupSnapshot? last, IBackupFiles files, IBackupStoreClient store, string machine,
        DateTimeOffset now, CancellationToken ct)
    {
        BackupDoneReport Fail(string error, bool full = false, int skipped = 0) => new(plan.SetId, null, now, 0, 0, 0, skipped, error, full);
        if (!files.PowerOk()) return Fail("On battery below 40 %: the backup waits for the charger.");
        var key = Convert.FromBase64String(plan.Key);
        var skip = plan.SkipExtensions.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var previous = (last?.Items ?? []).GroupBy(Index, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var folders = (await files.ProfilesAsync(ct)).Where(p => IsUserSid(p.Sid))
            .SelectMany(p => p.Folders.Select(f => (Profile: p, Name: f.Key, Path: f.Value.TrimEnd('\\'))))
            .Where(f => !f.Path.StartsWith(@"\\", StringComparison.Ordinal) && Path.IsPathRooted(f.Path)) // never a server share over the branch link
            .ToList();
        var volumes = folders.Select(f => Path.GetPathRoot(f.Path)!.ToUpperInvariant()).Distinct().ToList();

        List<BackupItem> items = [];
        HashSet<string> sent = new(StringComparer.OrdinalIgnoreCase);
        int skipped = 0;
        long bytes = 0, newBytes = 0;
        try
        {
            await using var shadow = await files.OpenShadowAsync(volumes, ct);
            foreach (var (profile, name, folder) in folders)
            {
                foreach (var (rel, size, mtime) in files.EnumerateFiles(shadow.Map(folder)))
                {
                    ct.ThrowIfCancellationRequested();
                    if (size > plan.MaxFileBytes || skip.Contains(Path.GetExtension(rel))) { skipped++; continue; }
                    var probe = new BackupItem(profile.User, profile.Sid, name, rel, size, mtime, "");
                    string blob;
                    if (previous.TryGetValue(Index(probe), out var old) && old.Size == size && old.MtimeUtc == mtime && BranchBackupFormat.IsId(old.BlobId))
                        blob = old.BlobId; // unchanged: not read again
                    else
                    {
                        var path = shadow.Map(Path.Combine(folder, rel));
                        try
                        {
                            string sha;
                            await using (var s = files.OpenRead(path)) sha = Convert.ToHexString(await SHA256.HashDataAsync(s, ct)).ToLowerInvariant();
                            blob = BranchBackupFormat.BlobId(key, sha);
                            if (!sent.Contains(blob) && !await store.HasBlobAsync(blob, ct))
                            {
                                await store.PutBlobAsync(blob, BranchBackupFormat.EncryptedLength(size), async (output, c) =>
                                {
                                    await using var s = files.OpenRead(path);
                                    await BranchBackupFormat.EncryptAsync(s, output, key, blob, c);
                                }, ct);
                                newBytes += size;
                            }
                            sent.Add(blob);
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            skipped++; // locked or gone: next night
                            continue;
                        }
                    }
                    items.Add(probe with { BlobId = blob });
                    bytes += size;
                }
            }
            var snapshot = new BackupSnapshot(Guid.NewGuid(), now, machine, items);
            await store.PutSnapshotAsync(BranchBackupFormat.SealSnapshot(snapshot, key), ct);
            return new BackupDoneReport(plan.SetId, snapshot.Id, now, items.Count, bytes, newBytes, skipped, null, false);
        }
        catch (BackupStoreFullException ex) { return Fail("The backup store is full: " + ex.Message, full: true, skipped); }
        catch (BackupStoreGoneException ex) { return Fail(ex.Message, skipped: skipped); }
        catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException or InvalidOperationException
                                   or System.Security.Cryptography.CryptographicException)
        {
            return Fail(ex.Message, skipped: skipped);
        }
    }

    private static string Index(BackupItem i) => $"{i.Sid}|{i.Folder}|{i.Path}";
}
