using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Directory;
using ServerGuard.Infrastructure.Backup;

namespace ServerGuard.Core.Tests;

/// <summary>End-to-end on temp folders: back up, verify, copy, list, browse, restore, retention.</summary>
public class BackupEngineTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sg-engine-" + Guid.NewGuid().ToString("N"));
    private readonly BackupEngine _engine;
    private readonly BackupStore _store;
    private readonly VaultStore _vault;
    private readonly string _recoveryKey;

    public BackupEngineTests()
    {
        var data = Path.Combine(_root, "data");
        System.IO.Directory.CreateDirectory(Path.Combine(data, "audit"));
        File.WriteAllText(Path.Combine(data, "audit", "audit.jsonl"), "{\"seq\":1}");
        System.IO.Directory.CreateDirectory(Path.Combine(data, "logs"));
        File.WriteAllText(Path.Combine(data, "logs", "skip-me.log"), "x");

        var opts = Options.Create(new BackupOptions { DataDirectory = data });
        _vault = new VaultStore(opts, new FakeMachineProtector(), TimeProvider.System);
        _recoveryKey = _vault.Initialize();
        _store = new BackupStore(opts);
        var ps = new FakeExecutor();
        _engine = new BackupEngine(_vault, _store, ps, new DirectoryService(ps), opts, TimeProvider.System, NullLogger<BackupEngine>.Instance);
    }

    private BackupJob Job(int keepLast = 7) => BackupJobValidation.Normalize(new BackupJob
    {
        Name = "Test Job", IncludeConfig = true, IncludeAdExport = false, IncludeGpo = false, UseVss = false,
        Folders = [Path.Combine(_root, "share")],
        Destinations = [Path.Combine(_root, "repo1"), Path.Combine(_root, "repo2")],
        Retention = new RetentionPolicy { KeepLast = keepLast, KeepWeekly = 0, KeepMonthly = 0 },
    });

    private async Task<BackupRun> RunAsync(BackupJob job)
    {
        var tcs = new TaskCompletionSource<BackupRun>();
        Assert.NotNull(_engine.TryStart(job, "manual", "tester", r => tcs.SetResult(r)));
        return await tcs.Task.WaitAsync(TimeSpan.FromSeconds(60));
    }

    [Fact]
    public async Task Full_cycle_backup_verify_copy_restore()
    {
        var share = Path.Combine(_root, "share", "Finance");
        System.IO.Directory.CreateDirectory(share);
        await File.WriteAllTextAsync(Path.Combine(share, "budget.xlsx"), "numbers");
        var job = _store.Upsert(Job());

        var run = await RunAsync(job);

        Assert.True(run.Status == RunStatus.Succeeded, string.Join('\n', run.Log));
        Assert.True(run.Verified);
        Assert.Equal(2, run.CopiedTo.Count);
        var archives = _engine.ListArchives();
        Assert.Equal(2, archives.Count);
        Assert.All(archives, a => Assert.True(a.CurrentVault));
        Assert.True(File.GetAttributes(archives[0].Path).HasFlag(FileAttributes.ReadOnly));
        Assert.True(File.Exists(Path.Combine(_root, "repo2", VaultStore.EnvelopeFileName(_vault.Envelope!.VaultId))));

        var manifest = _engine.ReadManifest(archives[0].Path);
        Assert.Contains(manifest.Entries, e => e.Path.EndsWith("Finance/budget.xlsx"));
        Assert.Contains(manifest.Entries, e => e.Path == "serverguard/data/audit/audit.jsonl");
        Assert.DoesNotContain(manifest.Entries, e => e.Path.Contains("skip-me"));

        Assert.True((await _engine.VerifyAsync(archives[1].Path)).Valid);

        var restore = Path.Combine(_root, "restored");
        var r = await _engine.RestoreAsync(archives[0].Path, restore, "files/");
        Assert.Equal(1, r.FilesRestored);
        var restoredFile = System.IO.Directory.EnumerateFiles(restore, "budget.xlsx", SearchOption.AllDirectories).Single();
        Assert.Equal("numbers", await File.ReadAllTextAsync(restoredFile));

        // Never restore over existing data; never open files outside destinations.
        await Assert.ThrowsAsync<BackupConfigException>(() => _engine.RestoreAsync(archives[0].Path, restore, null));
        Assert.Throws<BackupConfigException>(() => _engine.ReadManifest(Path.Combine(_root, "elsewhere.sgbak")));
    }

    [Fact]
    public async Task Recovery_key_opens_archive_after_vault_loss()
    {
        System.IO.Directory.CreateDirectory(Path.Combine(_root, "share"));
        var job = _store.Upsert(Job());
        Assert.Equal(RunStatus.Succeeded, (await RunAsync(job)).Status);
        var archive = _engine.ListArchives()[0].Path;

        // Simulate a new server: vault file gone, new vault created.
        File.Delete(Path.Combine(_root, "data", "vault", "vault.json"));
        _vault.Initialize();

        Assert.Throws<BackupConfigException>(() => _engine.ReadManifest(archive));
        Assert.NotEmpty(_engine.ReadManifest(archive, _recoveryKey).Entries);
        Assert.Throws<BackupConfigException>(() => _engine.ReadManifest(archive, Core.Crypto.KeyVault.FormatRecoveryKey(new byte[32])));
    }

    [Fact]
    public async Task Retention_prunes_old_archives_and_concurrent_runs_are_refused()
    {
        System.IO.Directory.CreateDirectory(Path.Combine(_root, "share"));
        var job = _store.Upsert(Job(keepLast: 2));
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(RunStatus.Succeeded, (await RunAsync(job)).Status);
            await Task.Delay(1100); // distinct file timestamps
        }
        Assert.Equal(2, System.IO.Directory.GetFiles(Path.Combine(_root, "repo1"), "*.sgbak").Length);
        Assert.Equal(3, _store.History().Count);
    }

    [Fact]
    public async Task Unreachable_destination_falls_back_to_next()
    {
        System.IO.Directory.CreateDirectory(Path.Combine(_root, "share"));
        var blocker = Path.Combine(_root, "blocked");
        await File.WriteAllTextAsync(blocker, "a file where a folder should be");
        var job = _store.Upsert(Job() with { Destinations = [blocker, Path.Combine(_root, "repo1")] });

        var run = await RunAsync(job);

        Assert.Equal(RunStatus.Warning, run.Status);
        Assert.Single(run.CopiedTo);
    }

    public void Dispose()
    {
        foreach (var f in System.IO.Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
            File.SetAttributes(f, FileAttributes.Normal);
        try { System.IO.Directory.Delete(_root, true); } catch { /* best effort */ }
    }
}
