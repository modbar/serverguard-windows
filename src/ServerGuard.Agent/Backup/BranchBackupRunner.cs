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
        DateTimeOffset now, CancellationToken ct, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        delay ??= Task.Delay;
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
                            if (!sent.Contains(blob) && !await Busy(() => store.HasBlobAsync(blob, ct), delay, ct))
                            {
                                await Busy(async () =>
                                {
                                    await store.PutBlobAsync(blob, BranchBackupFormat.EncryptedLength(size), async (output, c) =>
                                    {
                                        await using var s = new ExactLength(files.OpenRead(path), size, sha);
                                        await BranchBackupFormat.EncryptAsync(s, output, key, blob, c);
                                    }, ct);
                                    return true;
                                }, delay, ct);
                                newBytes += size;
                            }
                            sent.Add(blob);
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException || FileProblem(ex))
                        {
                            skipped++; // locked, gone, changed while sent or refused: this file next night, the rest go on
                            continue;
                        }
                    }
                    items.Add(probe with { BlobId = blob });
                    bytes += size;
                }
            }
            var snapshot = new BackupSnapshot(Guid.NewGuid(), now, machine, items);
            var envelope = BranchBackupFormat.SealSnapshot(snapshot, key);
            await Busy(async () => { await store.PutSnapshotAsync(envelope, ct); return true; }, delay, ct);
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

    /// <summary>The store is busy (503: the DP's transfer slots, 429): wait and try again, 15 s doubling up to 4 min, then give up.</summary>
    private static async Task<T> Busy<T>(Func<Task<T>> call, Func<TimeSpan, CancellationToken, Task> delay, CancellationToken ct)
    {
        for (var wait = TimeSpan.FromSeconds(15); ; wait *= 2)
        {
            try { return await call(); }
            catch (HttpRequestException ex) when (ex.StatusCode is System.Net.HttpStatusCode.ServiceUnavailable or System.Net.HttpStatusCode.TooManyRequests
                                                  && wait <= TimeSpan.FromMinutes(4))
            {
                await delay(wait, ct);
            }
        }
    }

    /// <summary>One file's trouble, not the night's: the store refused that blob (400), or the file changed while it was sent (no shadow copy;
    /// HttpClient wraps what the body threw).</summary>
    private static bool FileProblem(Exception ex)
    {
        if (ex is HttpRequestException { StatusCode: System.Net.HttpStatusCode.BadRequest }) return true;
        for (var e = ex; e is not null; e = e.InnerException) if (e is FileChangedException) return true;
        return false;
    }

    private sealed class FileChangedException(string message) : IOException(message);

    /// <summary>Exactly the size and content the file had when hashed: the blob's length went out first and its id names that content, so a
    /// file that grew, shrank or changed since (no shadow copy) is refused before the end marker, which cuts the upload short.</summary>
    private sealed class ExactLength(Stream inner, long size, string sha) : Stream
    {
        private long _read;
        private bool _checked;
        private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => size;
        public override long Position { get => _read; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer)
        {
            var n = inner.Read(buffer);
            _hash.AppendData(buffer[..n]);
            return Count(n, buffer.Length);
        }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            var n = await inner.ReadAsync(buffer, ct);
            _hash.AppendData(buffer.Span[..n]);
            return Count(n, buffer.Length);
        }
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
        private int Count(int n, int asked)
        {
            _read += n;
            if (_read > size || (n == 0 && asked > 0 && _read < size)) throw new FileChangedException("The file changed while it was being backed up.");
            if (n == 0 && asked > 0 && !_checked)
            {
                _checked = true;
                if (!Convert.ToHexString(_hash.GetHashAndReset()).Equals(sha, StringComparison.OrdinalIgnoreCase))
                    throw new FileChangedException("The file changed while it was being backed up.");
            }
            return n;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) { inner.Dispose(); _hash.Dispose(); } base.Dispose(disposing); }
        public override async ValueTask DisposeAsync() { await inner.DisposeAsync(); _hash.Dispose(); await base.DisposeAsync(); }
    }
}
