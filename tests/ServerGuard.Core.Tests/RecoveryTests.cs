using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Directory;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Cloud;
using ServerGuard.Infrastructure.Recovery;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class RecoveryTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sg-dr-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly FakeMachineProtector _protector = new();

    public RecoveryTests() => JsonFile.DataDirectory = Path.Combine(_root, "data");

    private (BackupEngine Engine, BackupStore Store, VaultStore Vault, RecoveryService Recovery, CloudService Cloud) Build()
    {
        var opts = Options.Create(new BackupOptions { DataDirectory = Path.Combine(_root, "data") });
        var vault = new VaultStore(opts, _protector, TimeProvider.System);
        var store = new BackupStore(opts);
        var ps = new FakeExecutor();
        var cloud = new CloudService(new SecretBox(_protector), NullLogger<CloudService>.Instance);
        var engine = new BackupEngine(vault, store, ps, new DirectoryService(ps), opts, TimeProvider.System, NullLogger<BackupEngine>.Instance, cloud);
        var recovery = new RecoveryService(vault, store, engine, cloud, _protector, opts, TimeProvider.System, NullLogger<RecoveryService>.Instance);
        return (engine, store, vault, recovery, cloud);
    }

    private async Task<BackupRun> BackupAsync(BackupEngine engine, BackupStore store)
    {
        System.IO.Directory.CreateDirectory(Path.Combine(_root, "share"));
        await File.WriteAllTextAsync(Path.Combine(_root, "share", "a.txt"), "payroll");
        System.IO.Directory.CreateDirectory(Path.Combine(_root, "data", "security"));
        await File.WriteAllTextAsync(Path.Combine(_root, "data", "security", "settings.json"), "{\"autoBlock\":false}");
        var job = store.Upsert(BackupJobValidation.Normalize(new BackupJob
        {
            Name = "Nightly", IncludeAdExport = false, IncludeGpo = false, UseVss = false,
            Folders = [Path.Combine(_root, "share")], Destinations = [Path.Combine(_root, "usb")],
        }));
        var tcs = new TaskCompletionSource<BackupRun>();
        Assert.NotNull(engine.TryStart(job, "manual", "t", r => tcs.SetResult(r)));
        return await tcs.Task.WaitAsync(TimeSpan.FromSeconds(60));
    }

    [Fact]
    public async Task New_server_rebinds_vault_with_recovery_key_and_reads_old_archives()
    {
        var (engine, store, vault, recovery, _) = Build();
        var key = vault.Initialize();
        Assert.Equal(RunStatus.Succeeded, (await BackupAsync(engine, store)).Status);
        var archive = System.IO.Directory.GetFiles(Path.Combine(_root, "usb"), "*.sgbak").Single();

        // Disaster: the whole data folder (vault included) is gone.
        System.IO.Directory.Delete(Path.Combine(_root, "data"), true);
        Assert.Throws<BackupConfigException>(() => recovery.Rebind(Path.Combine(_root, "usb"), Core.Crypto.KeyVault.FormatRecoveryKey(new byte[32]), false));
        recovery.Rebind(Path.Combine(_root, "usb"), key, false);

        Assert.True((await recovery.VerifyAnyAsync(archive, null)).Valid);
        var dest = Path.Combine(_root, "restored");
        var r = await recovery.ExtractAnyAsync(archive, dest, "files/", null, stripPrefix: true);
        Assert.Equal(1, r.FilesRestored);
        Assert.Equal("payroll", await File.ReadAllTextAsync(System.IO.Directory.GetFiles(dest, "a.txt", SearchOption.AllDirectories).Single()));
        Assert.False(System.IO.Directory.Exists(Path.Combine(dest, "files")));   // prefix stripped

        // Platform settings come back (vault/secrets excluded).
        var restored = await recovery.RestorePlatformAsync(archive, null);
        Assert.Contains("security", restored);
        Assert.Contains("autoBlock", await File.ReadAllTextAsync(Path.Combine(_root, "data", "security", "settings.json")));
    }

    [Fact]
    public async Task Restore_test_and_readiness()
    {
        var (engine, store, vault, recovery, _) = Build();
        vault.Initialize();
        Assert.Equal(0, recovery.Evaluate(null).Checks.Count(c => c.Key == "restoreTest" && c.Ok));
        await BackupAsync(engine, store);

        var tests = await recovery.RunRestoreTestsAsync();
        Assert.True(Assert.Single(tests).Passed, tests[0].Error);

        recovery.RecordRecoveryKeyCheck();
        var ready = recovery.Evaluate(domainControllers: 1);
        Assert.True(ready.Checks.Single(c => c.Key == "restoreTest").Ok);
        Assert.True(ready.Checks.Single(c => c.Key == "recentBackup").Ok);
        Assert.False(ready.Checks.Single(c => c.Key == "secondDc").Ok);
        Assert.False(ready.Checks.Single(c => c.Key == "immutable").Ok);
        Assert.InRange(ready.Score, 30, 80);
    }

    [Fact]
    public void Cloud_targets_keep_secrets_server_side()
    {
        var (_, _, _, _, cloud) = Build();
        var t = cloud.Save(new CloudTarget { Name = "Wasabi", Kind = CloudKind.S3, Bucket = "sg", AccessKey = "AKIA", SecretKey = "super-secret",
            Endpoint = "https://s3.wasabisys.com", ObjectLockDays = 30 });
        var json = JsonSerializer.Serialize(cloud.ListMasked());
        Assert.DoesNotContain("super-secret", json);
        Assert.Contains("\"connected\":true", json);
        Assert.DoesNotContain("super-secret", File.ReadAllText(Path.Combine(_root, "data", "cloud", "targets.json")));

        // Saving again without the secret keeps it.
        cloud.Save(t with { SecretKey = null, Name = "Wasabi EU" });
        Assert.NotNull(cloud.Get(t.Id)!.SecretKey);
        Assert.Throws<CloudException>(() => cloud.Save(new CloudTarget { Name = "x", Kind = CloudKind.S3, Bucket = "b", AccessKey = "a", Endpoint = "http://insecure" }));
        Assert.Throws<CloudException>(() => cloud.Save(new CloudTarget { Name = "x", Kind = CloudKind.Dropbox }));
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try
        {
            foreach (var f in System.IO.Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
            System.IO.Directory.Delete(_root, true);
        }
        catch { /* best effort */ }
    }
}
