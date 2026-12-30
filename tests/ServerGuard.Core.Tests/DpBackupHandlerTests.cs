using System.Text;
using System.Text.Json;
using ServerGuard.Agent.Distribution;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Distribution;

namespace ServerGuard.Core.Tests;

/// <summary>The distribution point serving branch backup sets at /sg-dp/backup/{set}/: rw tickets for the owner, ro for restores,
/// write-once, 507 when full; the manager deletes sets the server no longer lists.</summary>
public sealed class DpBackupHandlerTests : IDisposable
{
    private const long Gb = 1L << 30;
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sg-dpb-" + Guid.NewGuid().ToString("N"));
    private readonly string _key = DpTickets.NewKey();
    private readonly DateTimeOffset _now = new(2026, 12, 30, 23, 0, 0, TimeSpan.Zero);
    private static readonly Guid Set = Guid.Parse("aaaaaaaa-1111-2222-3333-444444444444");
    private static readonly Guid Other = Guid.Parse("bbbbbbbb-1111-2222-3333-444444444444");
    private static string Id(char c) => new(c, 64);

    public void Dispose()
    {
        try { System.IO.Directory.Delete(_root, true); } catch (IOException) { }
    }

    private string Ticket(Guid set, bool write) => DpTickets.Issue(_key, Guid.NewGuid(), BranchBackupRules.Scope(set, write), _now.AddHours(6));

    private BranchBackupStore Store(long quota = 100 * Gb) => new(Path.Combine(_root, "backup"), () => _now, () => 500 * Gb, quota);

    private DpBackupRequest Parse(string method, string path, string? ticket) => DpBackupHandler.Parse(method, path, ticket, _key, _now, [Set, Other]);

    private static async Task<(int Status, string Body)> Serve(DpBackupRequest r, BranchBackupStore store, string body = "")
    {
        var bytes = Encoding.UTF8.GetBytes(body);
        using var output = new MemoryStream();
        var status = await DpBackupHandler.ServeAsync(r, new MemoryStream(bytes), bytes.Length, store, output, default);
        return (status, Encoding.UTF8.GetString(output.ToArray()));
    }

    [Fact]
    public async Task DpBackup_RwTicket_PutBlob_201()
    {
        var r = Parse("PUT", $"/sg-dp/backup/{Set:N}/blobs/{Id('a')}", Ticket(Set, true));
        Assert.Equal(200, r.Status);
        Assert.True(r.Write);
        var store = Store();
        Assert.Equal(201, (await Serve(r, store, "hello")).Status);
        Assert.Equal(409, (await Serve(r, store, "other")).Status);
        var get = Parse("GET", $"/sg-dp/backup/{Set:N}/blobs/{Id('a')}", Ticket(Set, false));
        Assert.Equal((200, "hello"), await Serve(get, store));
    }

    [Fact]
    public async Task DpBackup_ReadOnlyTicket_CannotPut()
    {
        Assert.Equal(403, Parse("PUT", $"/sg-dp/backup/{Set:N}/blobs/{Id('a')}", Ticket(Set, false)).Status);
        var snap = Guid.NewGuid();
        Assert.Equal(403, Parse("PUT", $"/sg-dp/backup/{Set:N}/snapshots/{snap:N}", Ticket(Set, false)).Status);
        Assert.Equal(200, Parse("GET", $"/sg-dp/backup/{Set:N}/snapshots/{snap:N}", Ticket(Set, false)).Status);
        Assert.False(Store().HasBlob(Set, Id('a')));
        await Task.CompletedTask;
    }

    [Fact]
    public void DpBackup_OtherSetTicket_403()
    {
        Assert.Equal(403, Parse("GET", $"/sg-dp/backup/{Set:N}/blobs/{Id('a')}", Ticket(Other, true)).Status);
        Assert.Equal(403, Parse("GET", $"/sg-dp/backup/{Set:N}/blobs/{Id('a')}", null).Status);
        Assert.Equal(403, Parse("GET", $"/sg-dp/backup/{Set:N}/blobs/{Id('a')}", "garbage").Status);
        var expired = DpTickets.Issue(_key, Guid.NewGuid(), BranchBackupRules.Scope(Set, true), _now.AddMinutes(-1));
        Assert.Equal(403, Parse("GET", $"/sg-dp/backup/{Set:N}/blobs/{Id('a')}", expired).Status);
        // A set the server no longer lists for this DP.
        var gone = Guid.NewGuid();
        Assert.Equal(403, Parse("GET", $"/sg-dp/backup/{gone:N}/blobs/{Id('a')}", Ticket(gone, true)).Status);
    }

    [Fact]
    public async Task DpBackup_Head_Exists_200_Missing_404()
    {
        var store = Store();
        await store.PutBlobAsync(Set, Id('a'), new MemoryStream([1]), 1, default);
        Assert.Equal(200, (await Serve(Parse("HEAD", $"/sg-dp/backup/{Set:N}/blobs/{Id('a')}", Ticket(Set, true)), store)).Status);
        Assert.Equal(404, (await Serve(Parse("HEAD", $"/sg-dp/backup/{Set:N}/blobs/{Id('b')}", Ticket(Set, true)), store)).Status);
        Assert.Equal(404, (await Serve(Parse("GET", $"/sg-dp/backup/{Set:N}/blobs/{Id('b')}", Ticket(Set, true)), store)).Status);
    }

    [Fact]
    public async Task DpBackup_ListSnapshots()
    {
        var store = Store();
        var snap = Guid.NewGuid();
        var env = JsonSerializer.Serialize(new SnapshotEnvelope(snap, [Id('a')], "cA=="), new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.Equal(201, (await Serve(Parse("PUT", $"/sg-dp/backup/{Set:N}/snapshots/{snap:N}", Ticket(Set, true)), store, env)).Status);
        var (status, body) = await Serve(Parse("GET", $"/sg-dp/backup/{Set:N}/snapshots", Ticket(Set, false)), store);
        Assert.Equal(200, status);
        Assert.Contains(snap.ToString(), body);
        var one = await Serve(Parse("GET", $"/sg-dp/backup/{Set:N}/snapshots/{snap:N}", Ticket(Set, false)), store);
        Assert.Equal((200, env), one);
    }

    [Fact]
    public void DpBackup_BadPath_400()
    {
        var t = Ticket(Set, true);
        Assert.Equal(400, Parse("GET", $"/sg-dp/backup/{Set:N}/blobs/..%5Cx", t).Status);
        Assert.Equal(400, Parse("GET", $"/sg-dp/backup/{Set:N}/blobs/{new string('g', 64)}", t).Status);
        Assert.Equal(400, Parse("GET", "/sg-dp/backup/not-a-guid/blobs/" + Id('a'), t).Status);
        Assert.Equal(400, Parse("GET", $"/sg-dp/backup/{Set:N}/other", t).Status);
        Assert.Equal(400, Parse("GET", $"/sg-dp/backup/{Set:N}/snapshots/xyz", t).Status);
        Assert.Equal(405, Parse("DELETE", $"/sg-dp/backup/{Set:N}/blobs/{Id('a')}", t).Status);
        Assert.Equal(405, Parse("PUT", $"/sg-dp/backup/{Set:N}/snapshots", t).Status);
    }

    [Fact]
    public async Task DpBackup_Full_507()
    {
        var r = Parse("PUT", $"/sg-dp/backup/{Set:N}/blobs/{Id('a')}", Ticket(Set, true));
        Assert.Equal(507, (await Serve(r, Store(quota: 2), "hello")).Status);
    }

    [Fact]
    public async Task Manager_DeletesUnlistedSets()
    {
        var folder = Path.Combine(_root, "dp");
        var store = new BranchBackupStore(Path.Combine(folder, "backup"), () => _now, () => 500 * Gb, 100 * Gb);
        await store.PutBlobAsync(Set, Id('a'), new MemoryStream([1, 2, 3]), 3, default);
        await store.PutBlobAsync(Other, Id('a'), new MemoryStream([1]), 1, default);
        var host = new Host();
        var m = new DistributionPointManager(host, Path.Combine(_root, "state"), _ => folder, () => new TimeOnly(12, 0), () => _now);
        var s = new DpAgentSettings(Guid.NewGuid(), "D:", 100 * Gb, new(22, 0), new(6, 0), 0, 8531, _key, ["192.168.20.0/24"], 100 * Gb, [Set]);
        DpStateReport? sent = null;
        await m.RunOnceAsync(s, _ => Task.FromResult<IReadOnlyList<DpContentItem>>([]), new NoSource(), (r, _) => { sent = r; return Task.CompletedTask; }, default);
        Assert.Equal([Set], store.Sets());
        var state = Assert.Single(sent!.Backup!);
        Assert.Equal(Set, state.SetId);
        Assert.Equal(3, state.Bytes);
        Assert.Equal(0, state.Snapshots);
        Assert.NotNull(host.Backup);
    }

    private sealed class NoSource : IDpSource
    {
        public Task DownloadAsync(string sha, string target, long offset, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class Host : IDpHost
    {
        public Func<BranchBackupStore?>? Backup { get; private set; }
        public string EnsureCertificate() => "THUMB";
        public Task<string?> ApplyAsync(int port, IReadOnlyList<string> subnets, string thumbprint, string folder, CancellationToken ct)
        {
            System.IO.Directory.CreateDirectory(folder);
            return Task.FromResult<string?>(null);
        }
        public Task RemoveAsync(int port, string? folder, CancellationToken ct) => Task.CompletedTask;
        public void StartServer(string prefix, DpStore store, Func<DpAgentSettings?> settings, Func<BranchBackupStore?> backup) => Backup = backup;
        public void StopServer() { }
        public long FreeBytes(string folder) => 500 * Gb;
    }

    [Fact]
    public async Task DpBackup_Snapshot10MB_Accepted()
    {
        var id = Guid.NewGuid();
        var body = JsonSerializer.Serialize(new SnapshotEnvelope(id, [], new string('A', 10 << 20)), new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var r = Parse("PUT", $"/sg-dp/backup/{Set:N}/snapshots/{id:N}", Ticket(Set, true));
        Assert.Equal(201, (await Serve(r, Store(), body)).Status);
    }
}
