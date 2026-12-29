using System.Security.Cryptography;
using ServerGuard.Agent.Distribution;
using ServerGuard.Core.Distribution;

namespace ServerGuard.Core.Tests;

public sealed class DistributionPointAgentTests : IDisposable
{
    private const long Gb = 1L << 30;
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sg-dpa-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { System.IO.Directory.Delete(_root, true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    private static string Sha(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();

    /// <summary>Serves bytes by SHA-256 from memory, from the requested offset; can corrupt one file.</summary>
    private sealed class FakeSource : IDpSource
    {
        public Dictionary<string, byte[]> Files { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<(string Sha, long Offset)> Calls { get; } = [];
        public string? Corrupt { get; set; }
        public string? Fail { get; set; }

        public async Task DownloadAsync(string sha, string target, long offset, CancellationToken ct)
        {
            Calls.Add((sha, offset));
            if (sha == Fail) throw new HttpRequestException("HQ unreachable");
            var bytes = Files[sha];
            if (sha == Corrupt) bytes = [.. bytes.Select(b => (byte)(b ^ 0xFF))];
            await using var f = new FileStream(target, FileMode.Append);
            await f.WriteAsync(bytes.AsMemory((int)offset), ct);
        }
    }

    private (FakeSource Source, List<DpContentItem> Wanted) Content(params int[] sizes)
    {
        var src = new FakeSource();
        List<DpContentItem> wanted = [];
        foreach (var (size, i) in sizes.Select((s, i) => (s, i)))
        {
            var b = Enumerable.Repeat((byte)(i + 1), size).ToArray();
            var sha = Sha(b);
            src.Files[sha] = b;
            wanted.Add(new(sha, size, DpContentKinds.Package, "p" + i));
        }
        return (src, wanted);
    }

    private Task<DpStateReport> Pass(DpStore store, IReadOnlyList<DpContentItem> wanted, IDpSource src, long quota = 100 * Gb, Func<bool>? inWindow = null) =>
        DpSync.RunPassAsync(store, wanted, quota, () => 500 * Gb, src, inWindow ?? (() => true), DateTimeOffset.UnixEpoch, default);

    [Fact]
    public async Task Sync_DownloadsMissing_InOrder()
    {
        var store = new DpStore(_root);
        var (src, wanted) = Content(10, 20, 30);
        var r = await Pass(store, wanted, src);
        Assert.Equal(wanted.Select(w => w.Sha256), src.Calls.Select(c => c.Sha));
        Assert.Equal(3, r.Held.Count);
        Assert.Null(r.LastError);
        Assert.Equal(60, r.BytesUsed);
        Assert.True(File.Exists(store.ContentPath(wanted[1].Sha256)));
        // a second pass downloads nothing
        src.Calls.Clear();
        await Pass(store, wanted, src);
        Assert.Empty(src.Calls);
    }

    [Fact]
    public async Task Sync_ResumesPartial()
    {
        var store = new DpStore(_root);
        var (src, wanted) = Content(100);
        var sha = wanted[0].Sha256;
        System.IO.Directory.CreateDirectory(Path.GetDirectoryName(store.PartialPath(sha))!);
        File.WriteAllBytes(store.PartialPath(sha), src.Files[sha][..50]);
        var r = await Pass(store, wanted, src);
        Assert.Equal([(sha, 50L)], src.Calls);
        Assert.Contains(sha, r.Held);
        Assert.False(File.Exists(store.PartialPath(sha)));
    }

    [Fact]
    public async Task Sync_HashMismatch_DeletesPartial()
    {
        var store = new DpStore(_root);
        var (src, wanted) = Content(10, 20);
        src.Corrupt = wanted[0].Sha256;
        var r = await Pass(store, wanted, src);
        Assert.DoesNotContain(wanted[0].Sha256, r.Held);
        Assert.Contains(wanted[1].Sha256, r.Held);
        Assert.False(File.Exists(store.PartialPath(wanted[0].Sha256)));
        Assert.False(File.Exists(store.ContentPath(wanted[0].Sha256)));
        Assert.NotNull(r.LastError);
    }

    [Fact]
    public async Task Sync_DownloadError_Reported_OthersContinue()
    {
        var store = new DpStore(_root);
        var (src, wanted) = Content(10, 20);
        src.Fail = wanted[0].Sha256;
        var r = await Pass(store, wanted, src);
        Assert.Contains("HQ unreachable", r.LastError);
        Assert.Contains(wanted[1].Sha256, r.Held);
    }

    [Fact]
    public async Task Sync_DeletesUnwanted()
    {
        var store = new DpStore(_root);
        var (src, wanted) = Content(10, 20);
        await Pass(store, wanted, src);
        var r = await Pass(store, wanted.Take(1).ToList(), src);
        Assert.Equal([wanted[0].Sha256], r.Held);
        Assert.False(File.Exists(store.ContentPath(wanted[1].Sha256)));
    }

    [Fact]
    public async Task Sync_StopsWhenWindowCloses()
    {
        var store = new DpStore(_root);
        var (src, wanted) = Content(10, 20, 30);
        var r = await Pass(store, wanted, src, inWindow: () => src.Calls.Count < 1);
        Assert.Single(src.Calls);
        Assert.Single(r.Held);
        Assert.Null(r.LastError);
    }

    [Fact]
    public async Task Sync_NeverPastQuota()
    {
        var store = new DpStore(_root);
        var (src, wanted) = Content(20, 20);
        var r = await Pass(store, wanted, src, quota: 30);
        Assert.Single(r.Held);
    }

    [Fact]
    public void Store_IgnoresForeignFiles()
    {
        var store = new DpStore(_root);
        System.IO.Directory.CreateDirectory(Path.Combine(_root, "content"));
        File.WriteAllText(Path.Combine(_root, "content", "readme.txt"), "x");
        Assert.Empty(store.Held());
    }

    [Fact]
    public async Task ThrottledCopy_WaitsAtLimit()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var waited = TimeSpan.Zero;
        using var from = new MemoryStream(new byte[5_000_000]);
        using var to = new MemoryStream();
        await ThrottledCopy.CopyAsync(from, to, 20, clock, (d, _) => { waited += d; clock.Now += d; return Task.CompletedTask; }, default);
        Assert.Equal(5_000_000, to.Length);
        // 20 Mbit/s = 2.5 MB/s: 5 MB takes about 2 seconds
        Assert.InRange(waited.TotalSeconds, 1.9, 2.1);
    }

    [Fact]
    public async Task ThrottledCopy_Zero_NoDelay()
    {
        var calls = 0;
        using var from = new MemoryStream(new byte[1_000_000]);
        using var to = new MemoryStream();
        await ThrottledCopy.CopyAsync(from, to, 0, TimeProvider.System, (_, _) => { calls++; return Task.CompletedTask; }, default);
        Assert.Equal(1_000_000, to.Length);
        Assert.Equal(0, calls);
    }
}
