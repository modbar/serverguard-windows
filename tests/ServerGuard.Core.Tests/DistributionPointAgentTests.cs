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

    // ---------------- serving ----------------

    private static readonly DateTimeOffset Now = new(2026, 12, 29, 10, 0, 0, TimeSpan.Zero);
    private readonly string _key = DpTickets.NewKey();

    private (DpStore Store, string Sha) Held(int size = 1000)
    {
        var store = new DpStore(_root);
        store.EnsureFolders();
        var bytes = Enumerable.Range(0, size).Select(i => (byte)i).ToArray();
        var sha = Sha(bytes);
        File.WriteAllBytes(store.ContentPath(sha), bytes);
        return (store, sha);
    }

    private string T(string sha) => DpTickets.Issue(_key, Guid.NewGuid(), sha, Now.AddHours(6));

    [Theory]
    [InlineData("/sg-dp/content/abc")]
    [InlineData("/sg-dp/other")]
    [InlineData("/sg-dp/content/../../windows")]
    public void Handler_BadPath_404(string path)
    {
        var (store, _) = Held();
        Assert.Equal(404, DpRequestHandler.Decide(path, "x", null, _key, store, Now).Status);
    }

    [Fact]
    public void Handler_BadTicket_403()
    {
        var (store, sha) = Held();
        Assert.Equal(403, DpRequestHandler.Decide($"/sg-dp/content/{sha}", null, null, _key, store, Now).Status);
        Assert.Equal(403, DpRequestHandler.Decide($"/sg-dp/content/{sha}", T(new string('c', 64)), null, _key, store, Now).Status);
        Assert.Equal(403, DpRequestHandler.Decide($"/sg-dp/content/{sha}", DpTickets.Issue(DpTickets.NewKey(), Guid.NewGuid(), sha, Now.AddHours(1)), null, _key, store, Now).Status);
    }

    [Fact]
    public void Handler_NotHeld_404()
    {
        var (store, _) = Held();
        var other = new string('d', 64);
        Assert.Equal(404, DpRequestHandler.Decide($"/sg-dp/content/{other}", T(other), null, _key, store, Now).Status);
    }

    [Fact]
    public void Handler_Ok_200()
    {
        var (store, sha) = Held(1000);
        var r = DpRequestHandler.Decide($"/sg-dp/content/{sha.ToUpperInvariant()}", T(sha), null, _key, store, Now);
        Assert.Equal(200, r.Status);
        Assert.Equal(store.ContentPath(sha), r.File);
        Assert.Equal((0L, 999L), (r.From, r.To));
    }

    [Theory]
    [InlineData("bytes=100-", 100, 999)]
    [InlineData("bytes=100-199", 100, 199)]
    [InlineData("bytes=900-5000", 900, 999)]
    public void Handler_Range_206(string range, long from, long to)
    {
        var (store, sha) = Held(1000);
        var r = DpRequestHandler.Decide($"/sg-dp/content/{sha}", T(sha), range, _key, store, Now);
        Assert.Equal(206, r.Status);
        Assert.Equal((from, (long?)to), (r.From, r.To));
    }

    [Theory]
    [InlineData("bytes=1000-")]
    [InlineData("bytes=200-100")]
    [InlineData("bytes=-100")]
    [InlineData("items=1-2")]
    [InlineData("bytes=1-2,4-5")]
    public void Handler_BadRange_416(string range)
    {
        var (store, sha) = Held(1000);
        Assert.Equal(416, DpRequestHandler.Decide($"/sg-dp/content/{sha}", T(sha), range, _key, store, Now).Status);
    }

    private static int FreePort()
    {
        var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        l.Start();
        var port = ((System.Net.IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private DpAgentSettings Settings(int port) => new(Guid.NewGuid(), "D:", 100 * Gb, new(22, 0), new(6, 0), 0, port, _key, ["127.0.0.0/8"]);

    [Fact]
    public async Task Server_ServesFile_WithRange()
    {
        var (store, sha) = Held(1000);
        var port = FreePort();
        using var server = new DpServer(() => Settings(port), store, TimeProvider.System);
        server.Start($"http://localhost:{port}/sg-dp/");
        using var http = new HttpClient();
        using var req = new HttpRequestMessage(HttpMethod.Get, $"http://localhost:{port}/sg-dp/content/{sha}");
        req.Headers.Add("X-SG-Ticket", DpTickets.Issue(_key, Guid.NewGuid(), sha, DateTimeOffset.UtcNow.AddHours(1)));
        req.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(500, null);
        using var res = await http.SendAsync(req);
        Assert.Equal(System.Net.HttpStatusCode.PartialContent, res.StatusCode);
        var body = await res.Content.ReadAsByteArrayAsync();
        Assert.Equal(Enumerable.Range(500, 500).Select(i => (byte)i), body);
        using var bad = await http.GetAsync($"http://localhost:{port}/sg-dp/content/{sha}");
        Assert.Equal(System.Net.HttpStatusCode.Forbidden, bad.StatusCode);
    }

    [Fact]
    public async Task Server_FifthConcurrent_Gets503()
    {
        var (store, sha) = Held(1000);
        var port = FreePort();
        var release = new TaskCompletionSource();
        var entered = 0;
        using var server = new DpServer(() => Settings(port), store, TimeProvider.System, async (from, to, ct) =>
        {
            Interlocked.Increment(ref entered);
            await release.Task.WaitAsync(ct);
            await from.CopyToAsync(to, ct);
        });
        server.Start($"http://localhost:{port}/sg-dp/");
        using var http = new HttpClient();
        Task<HttpResponseMessage> Get()
        {
            var req = new HttpRequestMessage(HttpMethod.Get, $"http://localhost:{port}/sg-dp/content/{sha}");
            req.Headers.Add("X-SG-Ticket", DpTickets.Issue(_key, Guid.NewGuid(), sha, DateTimeOffset.UtcNow.AddHours(1)));
            return http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
        }
        var four = Enumerable.Range(0, 4).Select(_ => Get()).ToList();
        for (var i = 0; i < 200 && Volatile.Read(ref entered) < 4; i++) await Task.Delay(25);
        Assert.Equal(4, Volatile.Read(ref entered));
        using (var fifth = await Get())
            Assert.Equal(System.Net.HttpStatusCode.ServiceUnavailable, fifth.StatusCode);
        release.SetResult();
        foreach (var t in four)
            using (var r = await t)
                Assert.Equal(System.Net.HttpStatusCode.OK, r.StatusCode);
    }
}
