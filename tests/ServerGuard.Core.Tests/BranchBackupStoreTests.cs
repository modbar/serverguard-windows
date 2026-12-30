using System.Text;
using System.Text.Json;
using ServerGuard.Core.Backup;

namespace ServerGuard.Core.Tests;

/// <summary>The store a branch backup set lives in (on the DP and at HQ): write-once ids, 507 when full, retention by the store's own
/// receive time, and unused blobs deleted.</summary>
public sealed class BranchBackupStoreTests : IDisposable
{
    private const long Gb = 1L << 30;
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sg-bb-" + Guid.NewGuid().ToString("N"));
    private DateTimeOffset _now = new(2026, 12, 30, 23, 0, 0, TimeSpan.Zero);
    private long _free = 500 * Gb;
    private static readonly Guid Set = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static string Id(char c) => new(c, 64);

    private BranchBackupStore Store(long quota = 100 * Gb) => new(_root, () => _now, () => _free, quota);

    public void Dispose()
    {
        try { System.IO.Directory.Delete(_root, true); } catch (IOException) { }
    }

    private static MemoryStream Bytes(string s) => new(Encoding.UTF8.GetBytes(s));

    private static MemoryStream Envelope(Guid id, params string[] blobs) =>
        new(JsonSerializer.SerializeToUtf8Bytes(new SnapshotEnvelope(id, blobs, "cGF5bG9hZA=="), new JsonSerializerOptions(JsonSerializerDefaults.Web)));

    private static string Read(Stream? s)
    {
        Assert.NotNull(s);
        using var r = new StreamReader(s!);
        return r.ReadToEnd();
    }

    [Fact]
    public async Task Store_PutGet_RoundTrip()
    {
        var store = Store();
        Assert.False(store.HasBlob(Set, Id('a')));
        Assert.Equal(BackupStoreResult.Created, await store.PutBlobAsync(Set, Id('a'), Bytes("hello"), 5, default));
        Assert.True(store.HasBlob(Set, Id('a')));
        Assert.Equal("hello", Read(store.OpenBlob(Set, Id('a'))));
        Assert.Null(store.OpenBlob(Set, Id('b')));
        Assert.Equal(5, store.SetBytes(Set));
    }

    [Fact]
    public async Task Store_WriteOnce_BlobExists_409_Unchanged()
    {
        var store = Store();
        await store.PutBlobAsync(Set, Id('a'), Bytes("good"), 4, default);
        Assert.Equal(BackupStoreResult.Exists, await store.PutBlobAsync(Set, Id('a'), Bytes("evil"), 4, default));
        Assert.Equal("good", Read(store.OpenBlob(Set, Id('a'))));
    }

    [Fact]
    public async Task Store_WriteOnce_SnapshotExists_409()
    {
        var store = Store();
        var snap = Guid.NewGuid();
        Assert.Equal(BackupStoreResult.Created, await store.PutSnapshotAsync(Set, snap, Envelope(snap), default));
        Assert.Equal(BackupStoreResult.Exists, await store.PutSnapshotAsync(Set, snap, Envelope(snap, Id('e')), default));
        Assert.DoesNotContain(Id('e'), Read(store.OpenSnapshot(Set, snap)));
    }

    [Fact]
    public async Task Store_SnapshotIdMismatch_400()
    {
        var store = Store();
        Assert.Equal(BackupStoreResult.Bad, await store.PutSnapshotAsync(Set, Guid.NewGuid(), Envelope(Guid.NewGuid()), default));
        Assert.Equal(BackupStoreResult.Bad, await store.PutSnapshotAsync(Set, Guid.NewGuid(), Bytes("not json"), default));
    }

    [Fact]
    public async Task Store_OverQuota_507()
    {
        var store = Store(quota: 10);
        Assert.Equal(BackupStoreResult.Created, await store.PutBlobAsync(Set, Id('a'), Bytes("12345678"), 8, default));
        Assert.Equal(BackupStoreResult.Full, await store.PutBlobAsync(Set, Id('b'), Bytes("12345678"), 8, default));
        Assert.False(store.HasBlob(Set, Id('b')));
    }

    [Fact]
    public async Task Store_BelowFreeFloor_507()
    {
        _free = 10 * Gb + 3;
        Assert.Equal(BackupStoreResult.Full, await Store().PutBlobAsync(Set, Id('a'), Bytes("12345678"), 8, default));
    }

    [Fact]
    public async Task Store_LengthMismatch_400_NothingKept()
    {
        var store = Store();
        Assert.Equal(BackupStoreResult.Bad, await store.PutBlobAsync(Set, Id('a'), Bytes("123"), 8, default));
        Assert.False(store.HasBlob(Set, Id('a')));
    }

    [Fact]
    public void Retention_KeepsDaysAndNewest()
    {
        var now = _now;
        var old1 = (Guid.NewGuid(), now.AddDays(-30));
        var old2 = (Guid.NewGuid(), now.AddDays(-20));
        var recent = (Guid.NewGuid(), now.AddDays(-3));
        var keep = BackupRetention.Keep([old1, old2, recent], now, 14);
        Assert.Equal([recent.Item1], keep);
        // Nothing recent: the newest is kept anyway.
        Assert.Equal([old2.Item1], BackupRetention.Keep([old1, old2], now, 14));
    }

    [Fact]
    public void Retention_Burst_KeepsHistory()
    {
        var now = _now;
        List<(Guid, DateTimeOffset)> all = [.. Enumerable.Range(0, 5).Select(i => (Guid.NewGuid(), now.AddDays(-10 - i * 0.1)))];
        all.AddRange(Enumerable.Range(0, 20).Select(i => (Guid.NewGuid(), now.AddMinutes(-i))));
        Assert.Equal(25, BackupRetention.Keep(all, now, 14).Count);
    }

    [Fact]
    public async Task Store_Prune_DeletesUnusedBlobsOnly()
    {
        var store = Store();
        await store.PutBlobAsync(Set, Id('a'), Bytes("a"), 1, default);
        await store.PutBlobAsync(Set, Id('b'), Bytes("b"), 1, default);
        await store.PutBlobAsync(Set, Id('d'), Bytes("d"), 1, default); // never in a snapshot
        var old = Guid.NewGuid();
        await store.PutSnapshotAsync(Set, old, Envelope(old, Id('a'), Id('b')), default);
        _now = _now.AddDays(20);
        await store.PutBlobAsync(Set, Id('c'), Bytes("c"), 1, default); // tonight's run, its snapshot not sent yet
        var fresh = Guid.NewGuid();
        await store.PutSnapshotAsync(Set, fresh, Envelope(fresh, Id('b')), default);

        Assert.Equal([fresh], store.Snapshots(Set).Select(s => s.Id));
        Assert.False(store.HasBlob(Set, Id('a')));
        Assert.True(store.HasBlob(Set, Id('b')));
        Assert.True(store.HasBlob(Set, Id('c')));  // new and unused: a run in progress may need it
        Assert.False(store.HasBlob(Set, Id('d'))); // unused and older than the retention
    }

    [Fact]
    public async Task Store_DeleteSetsExcept()
    {
        var store = Store();
        var other = Guid.NewGuid();
        await store.PutBlobAsync(Set, Id('a'), Bytes("a"), 1, default);
        await store.PutBlobAsync(other, Id('a'), Bytes("a"), 1, default);
        store.DeleteSetsExcept(new HashSet<Guid> { Set });
        Assert.Equal([Set], store.Sets());
        Assert.Equal(1, store.BytesUsed());
    }

    [Fact]
    public async Task Store_BadIds_400()
    {
        var store = Store();
        Assert.Equal(BackupStoreResult.Bad, await store.PutBlobAsync(Set, @"..\..\x", Bytes("a"), 1, default));
        Assert.Equal(BackupStoreResult.Bad, await store.PutBlobAsync(Set, new string('g', 64), Bytes("a"), 1, default));
        Assert.Null(store.OpenBlob(Set, @"..\x"));
        Assert.False(store.HasBlob(Set, "../x"));
    }

    [Fact]
    public async Task Store_Snapshot_Large_Accepted_OverCap_413()
    {
        var store = Store();
        var big = new SnapshotEnvelope(Guid.NewGuid(), [], new string('A', 10 << 20)); // 10 MB: once a DP refused anything over 4
        var bytes = JsonSerializer.SerializeToUtf8Bytes(big, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.Equal(BackupStoreResult.Created, await store.PutSnapshotAsync(Set, big.Id, new MemoryStream(bytes), default));
        var tooBig = new MemoryStream(new byte[(64 << 20) + 1]);
        Assert.Equal((BackupStoreResult)413, await store.PutSnapshotAsync(Set, Guid.NewGuid(), tooBig, default));
    }

    [Fact]
    public async Task Store_ManyBlobs_NoRescanPerPut_QuotaStillHolds()
    {
        // A branch's first night is one blob per file: the space check must not walk the whole store on every PUT.
        var store = Store(quota: 2000 * 8 + 8);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        for (var i = 0; i < 2000; i++)
            Assert.Equal(BackupStoreResult.Created, await store.PutBlobAsync(Set, i.ToString("x64"), Bytes("12345678"), 8, default));
        watch.Stop();
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(30), $"2000 PUTs took {watch.Elapsed.TotalSeconds:F1} s");
        Assert.Equal(BackupStoreResult.Full, await store.PutBlobAsync(Set, "f".PadLeft(64, 'f'), Bytes("123456789"), 9, default));
        Assert.Equal(2000L * 8, store.BytesUsed());
        store.DeleteSetsExcept(new HashSet<Guid>()); // the space comes back
        Assert.Equal(BackupStoreResult.Created, await store.PutBlobAsync(Set, "f".PadLeft(64, 'f'), Bytes("123456789"), 9, default));
    }

    private static MemoryStream Zeros(int n) => new(new byte[n]);

    [Fact]
    public async Task Store_OnePc_CannotTakeTheOtherPcsShare()
    {
        // Two sets, 1000 bytes: each is sure of 500. A runaway PC may use free space beyond its share, never the other PC's share.
        var store = Store(quota: 1000);
        var other = Guid.NewGuid();
        Assert.Equal(BackupStoreResult.Created, await store.PutBlobAsync(Set, Id('a'), Zeros(100), 100, default));
        Assert.Equal(BackupStoreResult.Created, await store.PutBlobAsync(other, Id('a'), Zeros(100), 100, default));
        Assert.Equal(BackupStoreResult.Full, await store.PutBlobAsync(Set, Id('b'), Zeros(450), 450, default)); // 550: into the other's 400
        Assert.Equal(BackupStoreResult.Created, await store.PutBlobAsync(Set, Id('b'), Zeros(350), 350, default)); // 450: its own share
        Assert.Equal(BackupStoreResult.Created, await store.PutBlobAsync(other, Id('b'), Zeros(400), 400, default)); // the other still fits
    }

    [Fact]
    public async Task Store_OnePc_MayUseFreeSpaceBeyondItsShare()
    {
        var store = Store(quota: 1000);
        var other = Guid.NewGuid();
        await store.PutBlobAsync(other, Id('a'), Zeros(500), 500, default); // the other PC has its whole share
        Assert.Equal(BackupStoreResult.Created, await store.PutBlobAsync(Set, Id('a'), Zeros(500), 500, default));
        Assert.Equal(BackupStoreResult.Full, await store.PutBlobAsync(Set, Id('b'), Zeros(1), 1, default)); // the quota still holds
    }

    [Fact]
    public async Task Store_LeftoverPartial_DeletedWhenCounted_FreshOneKept()
    {
        var blobs = Path.Combine(_root, Set.ToString("N"), "blobs");
        System.IO.Directory.CreateDirectory(blobs);
        var old = Path.Combine(blobs, Id('a') + ".0123.partial");
        var fresh = Path.Combine(blobs, Id('b') + ".4567.partial");
        File.WriteAllBytes(old, new byte[10]);
        File.WriteAllBytes(fresh, new byte[10]);
        File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddDays(-2)); // a crash's leftover
        var store = Store();
        Assert.Equal(0, store.BytesUsed());
        Assert.False(File.Exists(old));
        Assert.True(File.Exists(fresh)); // may be a PUT still running
    }
}
