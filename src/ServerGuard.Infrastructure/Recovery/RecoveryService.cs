using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Crypto;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Cloud;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Recovery;

public sealed record RestoreTest(Guid JobId, string JobName, string Archive, DateTimeOffset TestedUtc, bool Passed, int Files, long Bytes, string? Error);

public sealed record ReadinessCheck(string Key, bool Ok, string? Detail);

public sealed record Readiness(int Score, IReadOnlyList<ReadinessCheck> Checks);

/// <summary>
/// Disaster recovery: re-binding the encryption vault on a new server with the Recovery Key, periodic restore tests,
/// a readiness score (3-2-1-1-0 rule), and restoring the platform's own settings from an archive.
/// </summary>
public sealed class RecoveryService(
    VaultStore vault, BackupStore store, BackupEngine engine, CloudService cloud, IMachineKeyProtector protector,
    IOptions<BackupOptions> options, TimeProvider clock, ILogger<RecoveryService> logger)
{
    private sealed record State(DateTimeOffset? LastRecoveryKeyCheckUtc, List<RestoreTest> Tests);

    private readonly string _file = JsonFile.PathOf("recovery", "state.json");
    private State Load() => JsonFile.Load<State>(_file) ?? new State(null, []);

    public void RecordRecoveryKeyCheck() => JsonFile.Save(_file, Load() with { LastRecoveryKeyCheckUtc = clock.GetUtcNow() });

    public IReadOnlyList<RestoreTest> Tests() => Load().Tests;

    // ---------------- vault re-bind (new server) ----------------

    /// <summary>
    /// Re-creates this server's vault from an envelope file found in a backup folder (USB, NAS, downloaded from cloud)
    /// and the offline Recovery Key. Afterwards old archives open normally and new backups continue the same vault.
    /// </summary>
    public Guid Rebind(string folderOrFile, string recoveryKey, bool force)
    {
        var candidates = File.Exists(folderOrFile) ? [folderOrFile]
            : Directory.Exists(folderOrFile) ? Directory.GetFiles(folderOrFile, "serverguard-vault-*.json")
            : throw new BackupConfigException("Folder or file not found.");
        if (candidates.Length == 0) throw new BackupConfigException("No serverguard-vault-*.json file in that folder. It is stored next to the archives.");

        foreach (var path in candidates)
        {
            var env = VaultStore.ReadEnvelope(path);
            if (env is null) continue;
            byte[] master;
            try { master = KeyVault.UnlockWithRecoveryKey(env, recoveryKey); }
            catch (Exception ex) when (ex is CryptographicException or FormatException) { continue; }
            try
            {
                var current = vault.Envelope;
                if (current is not null && current.VaultId != env.VaultId && !force)
                    throw new BackupConfigException("This server already has a different encryption key. Use force to replace it (the old one is kept as a .bak file).");
                var rebound = KeyVault.RebindToMachine(env, master, protector);
                var vaultFile = options.Value.VaultFile;
                Directory.CreateDirectory(Path.GetDirectoryName(vaultFile)!);
                if (File.Exists(vaultFile)) File.Copy(vaultFile, $"{vaultFile}.{clock.GetUtcNow():yyyyMMddHHmmss}.bak");
                File.WriteAllBytes(vaultFile + ".tmp", VaultStore.SerializeEnvelope(rebound));
                File.Move(vaultFile + ".tmp", vaultFile, overwrite: true);
                RecordRecoveryKeyCheck();
                logger.LogWarning("Vault {VaultId} re-bound to this machine from {Path}", env.VaultId, path);
                return env.VaultId;
            }
            finally { CryptographicOperations.ZeroMemory(master); }
        }
        throw new BackupConfigException("The Recovery Key does not open any vault file in that folder.");
    }

    // ---------------- restore tests ----------------

    /// <summary>Full decrypt + hash check of the newest archive of every job, plus a real extraction of its settings part.</summary>
    public async Task<IReadOnlyList<RestoreTest>> RunRestoreTestsAsync(CancellationToken ct = default)
    {
        var results = new List<RestoreTest>();
        var archives = engine.ListArchives().Where(a => a.Error is null && a.CurrentVault).ToList();
        foreach (var job in store.Jobs())
        {
            var newest = archives.Where(a => a.JobId == job.Id).OrderByDescending(a => a.CreatedUtc).FirstOrDefault();
            if (newest is null) continue;
            var temp = Path.Combine(Path.GetTempPath(), "sg-restore-test-" + Guid.NewGuid().ToString("N"));
            try
            {
                var v = await engine.VerifyAsync(newest.Path, null, ct);
                string? error = v.Valid ? null : v.Error;
                if (v.Valid)
                {
                    var r = await engine.RestoreAsync(newest.Path, temp, "serverguard/", null, ct);
                    var jobFile = Path.Combine(temp, "serverguard", "job.json");
                    if (r.FilesRestored == 0 || !File.Exists(jobFile) || JsonSerializer.Deserialize<BackupJob>(File.ReadAllText(jobFile), JsonFile.Options) is null)
                        error = "Extraction test failed (job definition not readable).";
                }
                results.Add(new RestoreTest(job.Id, job.Name, newest.FileName, clock.GetUtcNow(), error is null, v.FilesChecked, v.BytesChecked, error));
            }
            catch (Exception ex) when (ex is BackupConfigException or IOException or ArchiveCorruptException or UnauthorizedAccessException)
            {
                results.Add(new RestoreTest(job.Id, job.Name, newest.FileName, clock.GetUtcNow(), false, 0, 0, ex.Message));
            }
            finally
            {
                try { if (Directory.Exists(temp)) Directory.Delete(temp, true); } catch (IOException) { }
            }
        }
        var s = Load();
        JsonFile.Save(_file, s with { Tests = [.. results, .. s.Tests.Take(100 - results.Count)] });
        return results;
    }

    // ---------------- readiness ----------------

    public Readiness Evaluate(int? domainControllers)
    {
        var now = clock.GetUtcNow();
        var s = Load();
        var jobs = store.Jobs().Where(j => j.Enabled).ToList();
        var history = store.History();
        var lastOk = history.Where(r => r.Status is RunStatus.Succeeded or RunStatus.Warning).Select(r => r.StartedUtc).DefaultIfEmpty().Max();
        var targets = jobs.SelectMany(j => j.CloudTargets).Distinct().Select(cloud.Get).OfType<CloudTarget>().ToList();
        var lastTest = s.Tests.Where(t => t.Passed).Select(t => t.TestedUtc).DefaultIfEmpty().Max();

        var checks = new List<ReadinessCheck>
        {
            new("vault", vault.Envelope is not null, vault.Status().Fingerprint),
            new("recoveryKey", s.LastRecoveryKeyCheckUtc is { } k && now - k < TimeSpan.FromDays(180), s.LastRecoveryKeyCheckUtc?.ToString("u")),
            new("scheduled", jobs.Any(j => j.Schedule.Kind != ScheduleKind.Manual), $"{jobs.Count} job(s)"),
            new("recentBackup", lastOk != default && now - lastOk < TimeSpan.FromHours(48), lastOk == default ? null : lastOk.ToString("u")),
            new("platform", jobs.Any(j => j.IncludeConfig), null),
            new("systemState", jobs.Any(j => j.IncludeSystemState), null),
            new("twoCopies", jobs.Any(j => j.Destinations.Count + j.CloudTargets.Count >= 2), null),
            new("offsite", jobs.Any(j => j.Destinations.Any(d => d.StartsWith(@"\\", StringComparison.Ordinal)) || j.CloudTargets.Count > 0), null),
            new("immutable", targets.Any(t => t.Kind == CloudKind.S3 && t.ObjectLockDays > 0), null),
            new("restoreTest", lastTest != default && now - lastTest < TimeSpan.FromDays(35), lastTest == default ? null : lastTest.ToString("u")),
            new("secondDc", domainControllers is >= 2, domainControllers?.ToString()),
        };
        return new Readiness((int)Math.Round(100.0 * checks.Count(c => c.Ok) / checks.Count), checks);
    }

    // ---------------- any archive (USB / NAS / downloaded), used by the DR command line ----------------

    public async Task<ArchiveVerification> VerifyAnyAsync(string archivePath, string? recoveryKey, CancellationToken ct = default)
    {
        var key = engine.KeyForArchive(archivePath, recoveryKey);
        try
        {
            await using var s = File.OpenRead(archivePath);
            return await SgArchive.VerifyAsync(s, key, ct);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public async Task<RestoreResult> ExtractAnyAsync(string archivePath, string destination, string? prefix, string? recoveryKey, bool stripPrefix, CancellationToken ct = default)
    {
        if (Directory.Exists(destination) && Directory.EnumerateFileSystemEntries(destination).Any())
            throw new BackupConfigException("The restore folder must be new or empty.");
        var key = engine.KeyForArchive(archivePath, recoveryKey);
        try
        {
            Directory.CreateDirectory(destination);
            await using var s = File.OpenRead(archivePath);
            return await SgArchive.ExtractAsync(s, key, destination, string.IsNullOrWhiteSpace(prefix) ? null : prefix, ct, stripPrefix);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    // ---------------- platform settings restore (CLI, service stopped) ----------------

    private static readonly string[] NotRestored = ["vault", "secrets", "dp-keys", "logs", "runtime", "staging", "restore"];

    /// <summary>
    /// Puts ServerGuard's own state (jobs, history, audit log, security settings, cloud targets, agents...) back into the
    /// data folder. Machine-bound secrets (MFA, cloud tokens, notification passwords) cannot move to a new machine and must
    /// be entered again; the encryption vault is restored with Rebind.
    /// </summary>
    public async Task<IReadOnlyList<string>> RestorePlatformAsync(string archivePath, string? recoveryKey, CancellationToken ct = default)
    {
        var temp = Path.Combine(Path.GetTempPath(), "sg-platform-" + Guid.NewGuid().ToString("N"));
        try
        {
            await ExtractAnyAsync(archivePath, temp, "serverguard/data/", recoveryKey, stripPrefix: true, ct);
            var data = options.Value.DataDirectory;
            var backup = Path.Combine(data, $"pre-restore-{clock.GetUtcNow():yyyyMMddHHmmss}");
            var restored = new List<string>();
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); // release the database file so its folder can be swapped
            foreach (var dir in Directory.GetDirectories(temp))
            {
                var name = Path.GetFileName(dir);
                if (NotRestored.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
                var target = Path.Combine(data, name);
                if (Directory.Exists(target))
                {
                    Directory.CreateDirectory(backup);
                    Directory.Move(target, Path.Combine(backup, name));
                }
                Directory.Move(dir, target);
                restored.Add(name);
            }
            return restored;
        }
        finally
        {
            try { if (Directory.Exists(temp)) Directory.Delete(temp, true); } catch (IOException) { }
        }
    }
}
