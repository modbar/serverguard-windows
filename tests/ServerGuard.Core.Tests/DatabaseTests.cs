using System.IO.Compression;
using System.Runtime.Versioning;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Activity;
using ServerGuard.Core.Auditing;
using ServerGuard.Infrastructure.Activity;
using ServerGuard.Infrastructure.Auditing;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Platform.Standby;

namespace ServerGuard.Core.Tests;

public sealed class TempDir : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "sg-db-" + Guid.NewGuid().ToString("N"));
    public TempDir() => System.IO.Directory.CreateDirectory(Path);
    public string File(params string[] parts) => System.IO.Path.Combine([Path, .. parts]);
    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { System.IO.Directory.Delete(Path, true); } catch (IOException) { }
    }
}

public class SqliteAuditLogTests : IDisposable
{
    private readonly TempDir _dir = new();
    private string Legacy => _dir.File("audit", "audit.jsonl");
    private SgDatabase Db() => new(SgDatabase.PathIn(_dir.Path));
    private SqliteAuditLog NewLog() => new(Db(), Options.Create(new AuditOptions { FilePath = Legacy }), TimeProvider.System);

    [Fact]
    public async Task Persists_pages_and_continues_chain_across_instances()
    {
        for (var i = 0; i < 5; i++) await NewLog().AppendAsync(new AuditEvent("a", $"act{i}", null, null, true));
        var log = NewLog();
        Assert.Equal([1L, 2L, 3L, 4L, 5L], (await log.ReadAsync()).Select(e => e.Sequence));
        Assert.Equal([3L, 4L], (await log.ReadAsync(3, 2)).Select(e => e.Sequence));
        Assert.True((await log.VerifyAsync()).IsValid);
    }

    [Fact]
    public async Task Imports_legacy_jsonl_and_keeps_the_chain()
    {
        var file = new FileAuditLog(Options.Create(new AuditOptions { FilePath = Legacy }), TimeProvider.System);
        await file.AppendAsync(new AuditEvent("a", "old.one", "x", null, true));
        await file.AppendAsync(new AuditEvent("a", "old.two", "y", null, false));

        var log = NewLog();
        var next = await log.AppendAsync(new AuditEvent("a", "new.three", null, null, true));
        Assert.Equal(3, next.Sequence);
        Assert.Equal(["old.one", "old.two", "new.three"], (await log.ReadAsync()).Select(e => e.Action));
        Assert.True((await log.VerifyAsync()).IsValid);
        Assert.False(File.Exists(Legacy));
        Assert.True(File.Exists(Legacy + ".imported"));
    }

    [Fact]
    public async Task Detects_edited_and_deleted_rows()
    {
        var log = NewLog();
        await log.AppendAsync(new AuditEvent("a", "user.delete", "jdoe", null, true));
        await log.AppendAsync(new AuditEvent("a", "gpo.link", "OU=HR", null, true));
        await log.AppendAsync(new AuditEvent("a", "share.create", "HR", null, true));

        using (var c = new SqliteConnection($"Data Source={SgDatabase.PathIn(_dir.Path)}"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE audit SET entry = replace(entry, 'jdoe', 'someone-else') WHERE seq = 1";
            cmd.ExecuteNonQuery();
        }
        var edited = await NewLog().VerifyAsync();
        Assert.False(edited.IsValid);
        Assert.Equal(1, edited.BrokenAtSequence);

        using (var c = new SqliteConnection($"Data Source={SgDatabase.PathIn(_dir.Path)}"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE audit SET entry = replace(entry, 'someone-else', 'jdoe') WHERE seq = 1; DELETE FROM audit WHERE seq = 2;";
            cmd.ExecuteNonQuery();
        }
        var gap = await NewLog().VerifyAsync();
        Assert.False(gap.IsValid);
        Assert.Equal(3, gap.BrokenAtSequence);
    }

    public void Dispose() => _dir.Dispose();
}

[Collection("JsonFile")]
public class DatabaseStorageTests : IDisposable
{
    private readonly TempDir _dir = new();
    private readonly string _previous = JsonFile.DataDirectory;

    public DatabaseStorageTests() => JsonFile.DataDirectory = _dir.Path;

    [Fact]
    public void Activity_imports_old_day_files_once()
    {
        var day = DateTimeOffset.UtcNow.AddDays(-2);
        System.IO.Directory.CreateDirectory(_dir.File("activity"));
        File.WriteAllLines(_dir.File("activity", $"{day.UtcDateTime:yyyyMMdd}.ndjson"), [
            $$"""{"at":"{{day:O}}","kind":"web","user":"CORP\\sara","target":"https://old.example/a","machine":"PC01"}""",
            "not json",
            $$"""{"at":"{{day.AddMinutes(1):O}}","kind":"bogus","user":"x","target":"y"}""",
        ]);

        var store = new ActivityStore(TimeProvider.System, NullLogger<ActivityStore>.Instance);
        var found = store.Query(new ActivityQuery(day.AddHours(-1), DateTimeOffset.UtcNow));
        Assert.Single(found);
        Assert.Equal("https://old.example/a", found[0].Target);
        Assert.Empty(System.IO.Directory.GetFiles(_dir.File("activity"), "*.ndjson"));
        Assert.Single(System.IO.Directory.GetFiles(_dir.File("activity", "imported"), "*.ndjson"));

        // A second store (next start) does not import again.
        Assert.Single(new ActivityStore(TimeProvider.System, NullLogger<ActivityStore>.Instance).Query(new ActivityQuery(day.AddHours(-1), DateTimeOffset.UtcNow)));
        var usage = store.Usage();
        Assert.Equal(1, usage.Days);
        Assert.Equal(day.UtcDateTime.Date, usage.Oldest);
        Assert.True(usage.Bytes > 0);
    }

    [Fact]
    public void Activity_search_treats_wildcards_literally()
    {
        var store = new ActivityStore(TimeProvider.System, NullLogger<ActivityStore>.Instance);
        var now = DateTimeOffset.UtcNow;
        store.Append([
            new ActivityEvent(now, ActivityKinds.Web, @"CORP\a_b", "https://x.example/100%", Machine: "PC01"),
            new ActivityEvent(now, ActivityKinds.Web, @"CORP\axb", "https://x.example/1000", Machine: "PC02"),
        ]);
        var q = new ActivityQuery(now.AddMinutes(-1), now.AddMinutes(1));
        Assert.Single(store.Query(q with { User = "a_b" }));
        Assert.Single(store.Query(q with { Text = "100%" }));
        Assert.Equal(2, store.Query(q with { Text = "x.EXAMPLE" }).Count);
        Assert.Equal(2, store.Scan(now.AddMinutes(-1), now.AddMinutes(1), ActivityKinds.Web).Count());
    }

    [Fact]
    public async Task Snapshot_copies_a_live_database_consistently()
    {
        var db = new SgDatabase();
        var log = new SqliteAuditLog(db, Options.Create(new AuditOptions { FilePath = _dir.File("audit", "audit.jsonl") }), TimeProvider.System);
        await log.AppendAsync(new AuditEvent("a", "one", null, null, true));
        await log.AppendAsync(new AuditEvent("a", "two", null, null, true));

        using var open = db.Open(); // a connection stays open while the snapshot is taken
        var copy = _dir.File("copy", "snap.db");
        Assert.True(SgDatabase.Snapshot(db.FilePath, copy));
        Assert.False(SgDatabase.Snapshot(_dir.File("nope.db"), _dir.File("x.db")));

        var restored = new SqliteAuditLog(new SgDatabase(copy), Options.Create(new AuditOptions { FilePath = _dir.File("none.jsonl") }), TimeProvider.System);
        Assert.Equal(2, (await restored.ReadAsync()).Count);
        Assert.True((await restored.VerifyAsync()).IsValid);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public async Task Standby_package_carries_a_database_snapshot_not_the_wal()
    {
        var log = new SqliteAuditLog(new SgDatabase(), Options.Create(new AuditOptions { FilePath = _dir.File("audit", "audit.jsonl") }), TimeProvider.System);
        await log.AppendAsync(new AuditEvent("a", "one", null, null, true));
        JsonFile.Save(JsonFile.PathOf("join", "branches.json"), new[] { "x" });

        using var zip = new ZipArchive(new MemoryStream(StandbyService.Package(_dir.Path)));
        var names = zip.Entries.Select(e => e.FullName).ToList();
        Assert.Contains("db/serverguard.db", names);
        Assert.Contains("join/branches.json", names);
        Assert.DoesNotContain(names, n => n.EndsWith("-wal") || n.EndsWith("-shm"));
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }
}
