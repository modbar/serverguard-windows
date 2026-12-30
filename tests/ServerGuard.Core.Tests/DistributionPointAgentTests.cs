using System.Security.Cryptography;
using ServerGuard.Agent.Distribution;
using ServerGuard.Core.Distribution;
using ServerGuard.Core.Backup;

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
        /// <summary>Writes half the file, then hangs until cancelled (a big file still coming when the window ends).</summary>
        public string? Hang { get; set; }
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task DownloadAsync(string sha, string target, long offset, CancellationToken ct)
        {
            Calls.Add((sha, offset));
            if (sha == Fail) throw new HttpRequestException("HQ unreachable");
            if (sha == Hang)
            {
                await using (var part = new FileStream(target, FileMode.Append)) await part.WriteAsync(Files[sha].AsMemory(0, Files[sha].Length / 2), ct);
                Started.TrySetResult();
                await Task.Delay(Timeout.Infinite, ct);
            }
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

    // ---------------- the DP role on the PC ----------------

    [Fact]
    public void BindArgs_Shape()
    {
        var a = DpHost.BindArgs(8531, "ABCDEF0123");
        Assert.Equal(["http", "add", "sslcert", "ipport=0.0.0.0:8531", "certhash=ABCDEF0123", $"appid={DpHost.AppId}"], a);
    }

    [Fact]
    public void FirewallArgs_LimitsToSubnets()
    {
        var a = DpHost.FirewallArgs(8531, ["192.168.20.0/24", "192.168.21.0/24"]);
        Assert.Equal(["advfirewall", "firewall", "add", "rule", $"name={DpHost.RuleName}", "dir=in", "action=allow", "protocol=TCP",
            "localport=8531", "remoteip=192.168.20.0/24,192.168.21.0/24"], a);
    }

    private sealed class FakeHost : IDpHost
    {
        public List<string> Calls { get; } = [];
        public string? ApplyError { get; set; }
        public bool CertFails { get; set; }
        public Func<DpAgentSettings?>? ServerSettings { get; private set; }
        public string EnsureCertificate()
        {
            Calls.Add("cert");
            return CertFails ? throw new CryptographicException("Keyset does not exist") : "THUMB";
        }
        public Task<string?> ApplyAsync(int port, IReadOnlyList<string> subnets, string thumbprint, string folder, CancellationToken ct)
        {
            Calls.Add($"apply {port} {string.Join(',', subnets)} {thumbprint}");
            System.IO.Directory.CreateDirectory(folder);
            return Task.FromResult(ApplyError);
        }
        public Task RemoveAsync(int port, string? folder, CancellationToken ct)
        {
            Calls.Add($"remove {port} {(folder is null ? "keep" : "folder")}");
            if (folder is not null && System.IO.Directory.Exists(folder)) System.IO.Directory.Delete(folder, true);
            return Task.CompletedTask;
        }
        public Func<BranchBackupStore?>? ServerBackup { get; private set; }
        public void StartServer(string prefix, DpStore store, Func<DpAgentSettings?> settings, Func<BranchBackupStore?> backup)
        {
            Calls.Add("start " + prefix);
            ServerSettings = settings;
            ServerBackup = backup;
        }
        public void StopServer() => Calls.Add("stop");
        public long FreeBytes(string folder) => 500 * Gb;
    }

    private TimeOnly _localTime = new(23, 0);

    private DistributionPointManager Manager(FakeHost host, string? folder = null) =>
        new(host, Path.Combine(_root, "state"), _ => folder ?? Path.Combine(_root, "dp"), () => _localTime, () => DateTimeOffset.UnixEpoch,
            TimeSpan.FromMilliseconds(10));

    private DpAgentSettings S(int port = 8531, params string[] subnets) =>
        new(Guid.NewGuid(), "D:", 100 * Gb, new(22, 0), new(6, 0), 0, port, _key, subnets.Length == 0 ? ["192.168.20.0/24"] : subnets);

    private static Task<IReadOnlyList<DpContentItem>> NoContent(CancellationToken _) => Task.FromResult<IReadOnlyList<DpContentItem>>([]);

    [Fact]
    public async Task Manager_SettingsArrive_AppliesStartsSyncsReports()
    {
        var host = new FakeHost();
        var m = Manager(host);
        var (src, wanted) = Content(10);
        DpStateReport? sent = null;
        await m.RunOnceAsync(S(), _ => Task.FromResult<IReadOnlyList<DpContentItem>>(wanted), src, (r, _) => { sent = r; return Task.CompletedTask; }, default);
        Assert.Equal(["cert", "apply 8531 192.168.20.0/24 THUMB", "start https://+:8531/sg-dp/"], host.Calls);
        Assert.NotNull(sent);
        Assert.Equal("THUMB", sent.Thumbprint);
        Assert.Equal([wanted[0].Sha256], sent.Held);
        Assert.NotNull(host.ServerSettings!());
        // the same settings again: nothing re-applied
        host.Calls.Clear();
        await m.RunOnceAsync(S(), NoContent, src, (_, _) => Task.CompletedTask, default);
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("apply", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Manager_PortChange_Reapplies()
    {
        var host = new FakeHost();
        var m = Manager(host);
        await m.RunOnceAsync(S(8531), NoContent, new FakeSource(), (_, _) => Task.CompletedTask, default);
        host.Calls.Clear();
        await m.RunOnceAsync(S(8600), NoContent, new FakeSource(), (_, _) => Task.CompletedTask, default);
        Assert.Contains("remove 8531 keep", host.Calls);
        Assert.Contains("apply 8600 192.168.20.0/24 THUMB", host.Calls);
        Assert.Contains("start https://+:8600/sg-dp/", host.Calls);
    }

    [Fact]
    public async Task Manager_ApplyFails_ReportsError_NoServer()
    {
        var host = new FakeHost { ApplyError = "netsh failed" };
        var m = Manager(host);
        DpStateReport? sent = null;
        await m.RunOnceAsync(S(), NoContent, new FakeSource(), (r, _) => { sent = r; return Task.CompletedTask; }, default);
        Assert.Equal("netsh failed", sent!.LastError);
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("start", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Manager_SettingsGone_RemovesRole()
    {
        var host = new FakeHost();
        var folder = Path.Combine(_root, "dp");
        await Manager(host, folder).RunOnceAsync(S(), NoContent, new FakeSource(), (_, _) => Task.CompletedTask, default);
        Assert.True(System.IO.Directory.Exists(folder));
        host.Calls.Clear();
        // a new manager (agent restarted) still knows it was a DP; one "none" from the server may be a hiccup: it waits for a second
        var m = Manager(host, folder);
        await m.RunOnceAsync(null, NoContent, new FakeSource(), (_, _) => Task.CompletedTask, default);
        Assert.Empty(host.Calls);
        Assert.True(System.IO.Directory.Exists(folder));
        await m.RunOnceAsync(null, NoContent, new FakeSource(), (_, _) => Task.CompletedTask, default);
        Assert.Equal(["stop", "remove 8531 folder"], host.Calls);
        Assert.False(System.IO.Directory.Exists(folder));
        host.Calls.Clear();
        await m.RunOnceAsync(null, NoContent, new FakeSource(), (_, _) => Task.CompletedTask, default);
        Assert.Empty(host.Calls);
    }

    [Fact]
    public async Task Manager_NullThenSettings_KeepsRole()
    {
        var host = new FakeHost();
        var m = Manager(host);
        await m.RunOnceAsync(S(), NoContent, new FakeSource(), (_, _) => Task.CompletedTask, default);
        await m.RunOnceAsync(null, NoContent, new FakeSource(), (_, _) => Task.CompletedTask, default);
        await m.RunOnceAsync(S(), NoContent, new FakeSource(), (_, _) => Task.CompletedTask, default);
        await m.RunOnceAsync(null, NoContent, new FakeSource(), (_, _) => Task.CompletedTask, default);
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("remove", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Manager_CertFails_ReportsError()
    {
        var host = new FakeHost { CertFails = true };
        DpStateReport? sent = null;
        await Manager(host).RunOnceAsync(S(), NoContent, new FakeSource(), (r, _) => { sent = r; return Task.CompletedTask; }, default);
        Assert.Contains("Keyset", sent!.LastError);
        Assert.NotNull(sent.LastSyncUtc); // counts as a failed pass on the server
    }

    [Fact]
    public async Task Manager_WindowEnds_MidFile_StopsAndKeepsPartial()
    {
        var host = new FakeHost();
        var folder = Path.Combine(_root, "dp");
        var m = Manager(host, folder);
        var (src, wanted) = Content(1000);
        src.Hang = wanted[0].Sha256;
        DpStateReport? sent = null;
        var run = m.RunOnceAsync(S(), _ => Task.FromResult<IReadOnlyList<DpContentItem>>(wanted), src, (r, _) => { sent = r; return Task.CompletedTask; }, default);
        await src.Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        _localTime = new TimeOnly(7, 0); // working hours
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Empty(sent!.Held);
        Assert.Null(sent.LastError);
        Assert.Equal(500, new FileInfo(new DpStore(folder).PartialPath(wanted[0].Sha256)).Length);
    }

    [Fact]
    public async Task Manager_SettingsChange_DuringPass_StopsPass_AndHeartbeats()
    {
        var host = new FakeHost();
        var m = Manager(host);
        var (src, wanted) = Content(10, 1000);
        src.Hang = wanted[1].Sha256;
        List<DpStateReport> sent = [];
        var settings = S();
        var run = m.RunOnceAsync(settings, _ => Task.FromResult<IReadOnlyList<DpContentItem>>(wanted), src, (r, _) => { sent.Add(r); return Task.CompletedTask; }, default);
        await src.Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        // the 5-minute poll while the pass runs: same settings → a heartbeat with what it holds so far
        Assert.False(await m.PollDuringPassAsync(settings with { }, (r, _) => { sent.Add(r); return Task.CompletedTask; }, default));
        Assert.Equal([wanted[0].Sha256], sent[^1].Held);
        Assert.False(run.IsCompleted);
        // new settings (e.g. a new ticket key): the pass stops so the next poll applies them
        Assert.True(await m.PollDuringPassAsync(settings with { TicketKey = DpTickets.NewKey() }, (r, _) => { sent.Add(r); return Task.CompletedTask; }, default));
        await run.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Manager_OutsideWindow_NoSync()
    {
        var host = new FakeHost();
        var m = new DistributionPointManager(host, Path.Combine(_root, "state"), _ => Path.Combine(_root, "dp"), () => new TimeOnly(12, 0), () => DateTimeOffset.UnixEpoch);
        var (src, wanted) = Content(10);
        DpStateReport? sent = null;
        await m.RunOnceAsync(S(), _ => Task.FromResult<IReadOnlyList<DpContentItem>>(wanted), src, (r, _) => { sent = r; return Task.CompletedTask; }, default);
        Assert.Empty(src.Calls);
        Assert.Empty(sent!.Held);
        Assert.Null(sent.LastSyncUtc);
    }

    // ---------------- branch PCs: DP first, then HQ ----------------

    private sealed class FakeDp(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(request);
            return Task.FromResult(answer(request));
        }
    }

    private sealed record Run(SourceOutcome Outcome, bool HqUsed, List<DpFallbackReport> Fallbacks, byte[]? File);

    private async Task<Run> Download(HttpMessageHandler? dp, byte[] content, bool withSource = true)
    {
        var sha = Sha(content);
        var target = Path.Combine(_root, "dl", "file.msi");
        System.IO.Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var hq = false;
        List<DpFallbackReport> fallbacks = [];
        var outcome = await new SourceDownloader(dp).DownloadAsync(
            withSource ? [new PackageSource($"https://192.168.20.11:8531/sg-dp/content/{sha}", "TICKET", "THUMB")] : null, sha, target,
            async ct => { hq = true; await File.WriteAllBytesAsync(target, content, ct); },
            r => { fallbacks.Add(r); return Task.CompletedTask; }, default);
        return new(outcome, hq, fallbacks, File.Exists(target) ? File.ReadAllBytes(target) : null);
    }

    private static readonly byte[] Body = [1, 2, 3, 4, 5];

    [Fact]
    public async Task Download_NoSources_UsesHq()
    {
        var r = await Download(new FakeDp(_ => throw new InvalidOperationException("not called")), Body, withSource: false);
        Assert.Equal(SourceOutcome.Hq, r.Outcome);
        Assert.True(r.HqUsed);
        Assert.Empty(r.Fallbacks);
    }

    [Fact]
    public async Task Download_Dp200_HashOk_NoHq()
    {
        var dp = new FakeDp(_ => new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new ByteArrayContent(Body) });
        var r = await Download(dp, Body);
        Assert.Equal(SourceOutcome.Dp, r.Outcome);
        Assert.False(r.HqUsed);
        Assert.Equal(Body, r.File);
        Assert.Equal("TICKET", Assert.Single(dp.Requests).Headers.GetValues("X-SG-Ticket").Single());
    }

    [Fact]
    public async Task Download_DpHashBad_FallsBackToHq_Reports()
    {
        var r = await Download(new FakeDp(_ => new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new ByteArrayContent([9, 9]) }), Body);
        Assert.Equal(SourceOutcome.Hq, r.Outcome);
        Assert.True(r.HqUsed);
        Assert.Equal(Body, r.File);
        Assert.Contains("SHA-256", Assert.Single(r.Fallbacks).Reason);
    }

    [Fact]
    public async Task Download_Dp403_FallsBackToHq()
    {
        var r = await Download(new FakeDp(_ => new HttpResponseMessage(System.Net.HttpStatusCode.Forbidden)), Body);
        Assert.Equal(SourceOutcome.Hq, r.Outcome);
        Assert.Contains("403", Assert.Single(r.Fallbacks).Reason);
    }

    [Fact]
    public async Task Download_DpConnectFails_FallsBackToHq()
    {
        var r = await Download(new FakeDp(_ => throw new HttpRequestException("No connection could be made")), Body);
        Assert.Equal(SourceOutcome.Hq, r.Outcome);
        Assert.Contains("No connection", Assert.Single(r.Fallbacks).Reason);
    }

    [Fact]
    public async Task Download_Dp503_Busy_NoHq()
    {
        var r = await Download(new FakeDp(_ => new HttpResponseMessage(System.Net.HttpStatusCode.ServiceUnavailable)), Body);
        Assert.Equal(SourceOutcome.Busy, r.Outcome);
        Assert.False(r.HqUsed);
        Assert.Empty(r.Fallbacks);
    }

    [Fact]
    public void Download_WrongThumbprint_FallsBackToHq()
    {
        using var rsa = RSA.Create(2048);
        using var cert = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(1));
        Assert.True(SourceDownloader.ThumbprintMatches(cert, cert.Thumbprint.ToLowerInvariant()));
        Assert.False(SourceDownloader.ThumbprintMatches(cert, new string('A', 40)));
        Assert.False(SourceDownloader.ThumbprintMatches(null, cert.Thumbprint));
    }

    [Fact]
    public async Task Manager_BackupStore_OneInstance_FollowsSettings()
    {
        // One store for all requests (its lock and its byte count), reading the quota as the server changes it.
        var host = new FakeHost();
        var m = Manager(host);
        var (src, _) = Content(1);
        await m.RunOnceAsync(S() with { BackupQuotaBytes = 50 * Gb }, NoContent, src, (_, _) => Task.CompletedTask, default);
        var first = host.ServerBackup!();
        Assert.NotNull(first);
        Assert.Same(first, host.ServerBackup!());
        await m.RunOnceAsync(S() with { BackupQuotaBytes = 0 }, NoContent, src, (_, _) => Task.CompletedTask, default);
        Assert.Null(host.ServerBackup!()); // backups switched off on this DP
    }
}
