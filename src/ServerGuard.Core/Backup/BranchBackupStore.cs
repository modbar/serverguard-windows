using System.Text.Json;

namespace ServerGuard.Core.Backup;

/// <summary>HTTP-like answers of the store (the DP and HQ send them as status codes).</summary>
public enum BackupStoreResult { Ok = 200, Created = 201, Bad = 400, Forbidden = 403, NotFound = 404, Exists = 409, TooLarge = 413, Full = 507 }

public static class BranchBackupRules
{
    public const long FreeFloorBytes = 10L << 30;
    /// <summary>One snapshot's envelope at most (compressed, about 150 bytes a file: some 400,000 files).</summary>
    public const int MaxSnapshotBytes = 64 << 20;
    public const int DefaultRetentionDays = 14;
    public static readonly TimeSpan TicketLife = TimeSpan.FromHours(6);
    public static readonly TimeSpan DropAfter = TimeSpan.FromDays(30);
    public static readonly TimeSpan NoBackupAlertAfter = TimeSpan.FromDays(3);

    /// <summary>The DP ticket scope (in DpTickets' sha slot): rw for the set's owner, ro for a restore order.</summary>
    public static string Scope(Guid set, bool write) => $"backup:{set:N}:{(write ? "rw" : "ro")}";
}

public static class BackupRetention
{
    /// <summary>Every snapshot the store received in the last <paramref name="days"/> days, and the newest one. By the store's own receive
    /// time, so a burst of new snapshots from a hostile PC cannot push the history out.</summary>
    public static IReadOnlySet<Guid> Keep(IReadOnlyList<(Guid Id, DateTimeOffset Received)> snapshots, DateTimeOffset now, int days)
    {
        var keep = snapshots.Where(s => s.Received >= now.AddDays(-days)).Select(s => s.Id).ToHashSet();
        if (snapshots.Count > 0) keep.Add(snapshots.MaxBy(s => s.Received).Id);
        return keep;
    }
}

/// <summary>A branch backup store on disk: {root}\{set}\blobs\{id} and {root}\{set}\snapshots\{id}.json. Ids are write-once. The store
/// cannot read anything: blobs and snapshots are encrypted by the PC; only the blob ids a snapshot uses are plain.</summary>
/// One instance per store for its whole life (its lock and its byte count); quota and retention are read when used, so settings can change.
public sealed class BranchBackupStore(string root, Func<DateTimeOffset> now, Func<long> freeBytes, Func<long> quotaBytes, Func<int> retentionDays)
{
    public BranchBackupStore(string root, Func<DateTimeOffset> now, Func<long> freeBytes, long quotaBytes, int retentionDays = BranchBackupRules.DefaultRetentionDays)
        : this(root, now, freeBytes, () => quotaBytes, () => retentionDays) { }

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly Lock _lock = new();
    /// <summary>Bytes per set, counted once and then kept up to date: walking a store of a branch's files on every PUT doesn't finish.</summary>
    private Dictionary<Guid, long>? _used;
    /// <summary>A .partial older than this is a crash's leftover; a younger one may be a PUT still running.</summary>
    private static readonly TimeSpan PartialLeftover = TimeSpan.FromHours(1);

    public string Root { get; } = root;

    private Dictionary<Guid, long> UsedBySet() { lock (_lock) return _used ??= Scan(); }
    private long Used() { lock (_lock) return UsedBySet().Values.Sum(); }
    private void Count(Guid set, long delta)
    {
        lock (_lock) if (_used is not null) _used[set] = _used.GetValueOrDefault(set) + delta;
    }

    private Dictionary<Guid, long> Scan()
    {
        Dictionary<Guid, long> used = [];
        foreach (var set in Sets())
        {
            long bytes = 0;
            foreach (var f in System.IO.Directory.EnumerateFiles(SetDir(set), "*", SearchOption.AllDirectories))
            {
                if (!f.EndsWith(".partial", StringComparison.Ordinal)) { bytes += new FileInfo(f).Length; continue; }
                if (DateTime.UtcNow - File.GetLastWriteTimeUtc(f) > PartialLeftover)
                    try { File.Delete(f); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
            used[set] = bytes;
        }
        return used;
    }

    private void Delete(Guid set, string file)
    {
        try
        {
            var length = new FileInfo(file).Length;
            File.Delete(file);
            Count(set, -length);
        }
        catch (FileNotFoundException) { }
    }

    private string SetDir(Guid set) => Path.Combine(Root, set.ToString("N"));
    private string BlobPath(Guid set, string id) => Path.Combine(SetDir(set), "blobs", id.ToLowerInvariant());
    private string SnapshotPath(Guid set, Guid id) => Path.Combine(SetDir(set), "snapshots", id.ToString("N") + ".json");

    public bool HasBlob(Guid set, string id) => BranchBackupFormat.IsId(id) && File.Exists(BlobPath(set, id));

    public Stream? OpenBlob(Guid set, string id) =>
        HasBlob(set, id) ? new FileStream(BlobPath(set, id), FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20, useAsync: true) : null;

    /// <summary>Each set is sure of its share of the quota (the quota over the sets in the store). A set may go past its share only into
    /// space no other set needs for its own share, so one runaway or hostile PC cannot leave the others without room.</summary>
    private BackupStoreResult Room(Guid set, long length)
    {
        if (freeBytes() - length < BranchBackupRules.FreeFloorBytes) return BackupStoreResult.Full;
        lock (_lock)
        {
            var used = UsedBySet();
            var quota = quotaBytes();
            var total = used.Values.Sum();
            if (total + length > quota) return BackupStoreResult.Full;
            var share = quota / Math.Max(1, used.Count + (used.ContainsKey(set) ? 0 : 1));
            var mine = used.GetValueOrDefault(set);
            if (mine + length <= share) return BackupStoreResult.Ok;
            var othersNeed = used.Where(u => u.Key != set).Sum(u => Math.Max(0, share - u.Value));
            return total + length + othersNeed <= quota ? BackupStoreResult.Ok : BackupStoreResult.Full;
        }
    }

    public async Task<BackupStoreResult> PutBlobAsync(Guid set, string id, Stream body, long length, CancellationToken ct)
    {
        if (!BranchBackupFormat.IsId(id) || length < 0) return BackupStoreResult.Bad;
        var path = BlobPath(set, id);
        if (File.Exists(path)) return BackupStoreResult.Exists;
        if (Room(set, length) == BackupStoreResult.Full) return BackupStoreResult.Full;
        System.IO.Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var partial = path + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            long written;
            await using (var f = new FileStream(partial, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20, useAsync: true))
            {
                await body.CopyToAsync(f, 1 << 20, ct);
                written = f.Length;
            }
            if (written != length) return BackupStoreResult.Bad;
            lock (_lock)
            {
                if (File.Exists(path)) return BackupStoreResult.Exists;
                File.Move(partial, path);
                Count(set, length);
                File.SetLastWriteTimeUtc(path, now().UtcDateTime); // the store's receive time, for the pruning of unused blobs
            }
            return BackupStoreResult.Created;
        }
        finally
        {
            if (File.Exists(partial)) File.Delete(partial);
        }
    }

    public async Task<BackupStoreResult> PutSnapshotAsync(Guid set, Guid id, Stream body, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        for (int n; (n = await body.ReadAsync(chunk, ct)) > 0;)
        {
            if (buffer.Length + n > BranchBackupRules.MaxSnapshotBytes) return BackupStoreResult.TooLarge; // never buffer without end
            buffer.Write(chunk, 0, n);
        }
        SnapshotEnvelope? env;
        try { env = JsonSerializer.Deserialize<SnapshotEnvelope>(buffer.ToArray(), Json); }
        catch (JsonException) { return BackupStoreResult.Bad; }
        if (env is null || env.Id != id || env.BlobIds is null || env.BlobIds.Any(b => !BranchBackupFormat.IsId(b))) return BackupStoreResult.Bad;
        var path = SnapshotPath(set, id);
        lock (_lock)
        {
            if (File.Exists(path)) return BackupStoreResult.Exists;
            if (Room(set, buffer.Length) == BackupStoreResult.Full) return BackupStoreResult.Full;
            System.IO.Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path, buffer.ToArray());
            var received = path[..^".json".Length] + ".received";
            File.WriteAllText(received, now().ToString("O"));
            Count(set, buffer.Length + new FileInfo(received).Length);
            Prune(set);
        }
        return BackupStoreResult.Created;
    }

    public IReadOnlyList<(Guid Id, DateTimeOffset Received, long Bytes)> Snapshots(Guid set)
    {
        var dir = Path.Combine(SetDir(set), "snapshots");
        if (!System.IO.Directory.Exists(dir)) return [];
        List<(Guid, DateTimeOffset, long)> list = [];
        foreach (var f in System.IO.Directory.GetFiles(dir, "*.json"))
        {
            if (!Guid.TryParseExact(Path.GetFileNameWithoutExtension(f), "N", out var id)) continue;
            var received = File.Exists(f[..^5] + ".received") && DateTimeOffset.TryParse(File.ReadAllText(f[..^5] + ".received"), out var r) ? r : DateTimeOffset.MinValue;
            list.Add((id, received, new FileInfo(f).Length));
        }
        return [.. list.OrderBy(s => s.Item2)];
    }

    public Stream? OpenSnapshot(Guid set, Guid id) => File.Exists(SnapshotPath(set, id)) ? File.OpenRead(SnapshotPath(set, id)) : null;

    private void Prune(Guid set)
    {
        var all = Snapshots(set);
        var days = retentionDays();
        var keep = BackupRetention.Keep([.. all.Select(s => (s.Id, s.Received))], now(), days);
        HashSet<string> used = new(StringComparer.OrdinalIgnoreCase);
        foreach (var s in all)
        {
            var path = SnapshotPath(set, s.Id);
            if (!keep.Contains(s.Id))
            {
                Delete(set, path);
                Delete(set, path[..^5] + ".received");
                continue;
            }
            if (JsonSerializer.Deserialize<SnapshotEnvelope>(File.ReadAllBytes(path), Json) is { } env) used.UnionWith(env.BlobIds);
        }
        var blobs = Path.Combine(SetDir(set), "blobs");
        if (!System.IO.Directory.Exists(blobs)) return;
        var cutoff = now().AddDays(-days).UtcDateTime;
        foreach (var b in System.IO.Directory.GetFiles(blobs))
        {
            var name = Path.GetFileName(b);
            // Unused and older than the retention: a run in progress (its snapshot not sent yet) only uses fresh blobs.
            if (BranchBackupFormat.IsId(name) && !used.Contains(name) && File.GetLastWriteTimeUtc(b) < cutoff) Delete(set, b);
        }
    }

    public long SetBytes(Guid set) => System.IO.Directory.Exists(SetDir(set))
        ? System.IO.Directory.EnumerateFiles(SetDir(set), "*", SearchOption.AllDirectories).Sum(f => new FileInfo(f).Length) : 0;

    public IReadOnlyList<Guid> Sets() => System.IO.Directory.Exists(Root)
        ? [.. System.IO.Directory.GetDirectories(Root).Select(d => Guid.TryParseExact(Path.GetFileName(d), "N", out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty)]
        : [];

    public void DeleteSetsExcept(IReadOnlySet<Guid> keep)
    {
        foreach (var set in Sets().Where(s => !keep.Contains(s)))
            try { System.IO.Directory.Delete(SetDir(set), recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* in use: next time */ }
            finally { lock (_lock) _used = null; } // counted again on the next PUT
    }

    public long BytesUsed() => Used();
}
