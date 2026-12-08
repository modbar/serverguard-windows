using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Crypto;

namespace ServerGuard.Infrastructure.Backup;

public sealed class BackupOptions
{
    public string DataDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ServerGuard");

    public string VaultFile => Path.Combine(DataDirectory, "vault", "vault.json");
    public string JobsFile => Path.Combine(DataDirectory, "backup", "jobs.json");
    public string HistoryFile => Path.Combine(DataDirectory, "backup", "history.json");
    public string StagingDirectory => Path.Combine(DataDirectory, "staging");
}

public sealed record VaultStatus(bool Initialized, Guid? VaultId, DateTimeOffset? CreatedUtc, string? Fingerprint);

/// <summary>The backup encryption vault (master key wrapped by DPAPI + by the offline Recovery Key).</summary>
public sealed class VaultStore(IOptions<BackupOptions> options, IMachineKeyProtector protector, TimeProvider clock)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly string _path = options.Value.VaultFile;
    private readonly Lock _gate = new();

    public KeyEnvelope? Envelope
    {
        get
        {
            if (!File.Exists(_path)) return null;
            return JsonSerializer.Deserialize<KeyEnvelope>(File.ReadAllBytes(_path), Json);
        }
    }

    public VaultStatus Status() => Envelope is { } e
        ? new VaultStatus(true, e.VaultId, e.CreatedUtc, e.RecoveryKeyFingerprint)
        : new VaultStatus(false, null, null, null);

    /// <summary>Creates the vault once. Returns the Recovery Key, which is never stored and shown only this time.</summary>
    public string Initialize()
    {
        lock (_gate)
        {
            if (File.Exists(_path)) throw new BackupConfigException("The encryption vault already exists.");
            var result = KeyVault.Create(protector, clock);
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var tmp = _path + ".tmp";
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(result.Envelope, Json));
            File.Move(tmp, _path);
            return result.RecoveryKey;
        }
    }

    /// <summary>Unlocks with DPAPI. Caller must zero the returned key.</summary>
    public byte[] UnlockMasterKey() =>
        KeyVault.UnlockWithMachine(Envelope ?? throw new BackupConfigException("Create the encryption key first (Backups page)."), protector);

    public bool CheckRecoveryKey(string recoveryKey)
    {
        var e = Envelope ?? throw new BackupConfigException("The encryption vault does not exist yet.");
        try
        {
            CryptographicOperations.ZeroMemory(KeyVault.UnlockWithRecoveryKey(e, recoveryKey));
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return false;
        }
    }

    /// <summary>Envelope copy stored next to archives: useless without DPAPI on this server or the Recovery Key.</summary>
    public static string EnvelopeFileName(Guid vaultId) => $"serverguard-vault-{vaultId:N}.json";

    public static byte[] SerializeEnvelope(KeyEnvelope e) => JsonSerializer.SerializeToUtf8Bytes(e, Json);

    public static KeyEnvelope? ReadEnvelope(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<KeyEnvelope>(File.ReadAllBytes(path), Json) : null;
}

/// <summary>Jobs, schedule bookkeeping and run history as JSON files (small, human-inspectable).</summary>
public sealed class BackupStore(IOptions<BackupOptions> options)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() },
    };
    private readonly BackupOptions _o = options.Value;
    private readonly Lock _gate = new();
    private const int MaxHistory = 500;

    private sealed record JobsFile(List<BackupJob> Jobs, Dictionary<Guid, DateTimeOffset> LastScheduled);

    private JobsFile LoadJobs() => File.Exists(_o.JobsFile)
        ? JsonSerializer.Deserialize<JobsFile>(File.ReadAllBytes(_o.JobsFile), Json) ?? new([], [])
        : new([], []);

    private static void Save<T>(string path, T value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(value, Json));
        File.Move(tmp, path, overwrite: true);
    }

    public IReadOnlyList<BackupJob> Jobs()
    {
        lock (_gate) return LoadJobs().Jobs;
    }

    public BackupJob? Job(Guid id) => Jobs().FirstOrDefault(j => j.Id == id);

    public BackupJob Upsert(BackupJob job)
    {
        lock (_gate)
        {
            var f = LoadJobs();
            if (f.Jobs.Any(j => j.Id != job.Id && j.Name.Equals(job.Name, StringComparison.OrdinalIgnoreCase)))
                throw new BackupConfigException($"A job named '{job.Name}' already exists.");
            f.Jobs.RemoveAll(j => j.Id == job.Id);
            f.Jobs.Add(job);
            Save(_o.JobsFile, f with { Jobs = [.. f.Jobs.OrderBy(j => j.Name)] });
            return job;
        }
    }

    public bool Delete(Guid id)
    {
        lock (_gate)
        {
            var f = LoadJobs();
            var removed = f.Jobs.RemoveAll(j => j.Id == id) > 0;
            f.LastScheduled.Remove(id);
            Save(_o.JobsFile, f);
            return removed;
        }
    }

    public DateTimeOffset? LastScheduled(Guid id)
    {
        lock (_gate) return LoadJobs().LastScheduled.TryGetValue(id, out var v) ? v : null;
    }

    public void SetLastScheduled(Guid id, DateTimeOffset when)
    {
        lock (_gate)
        {
            var f = LoadJobs();
            f.LastScheduled[id] = when;
            Save(_o.JobsFile, f);
        }
    }

    public IReadOnlyList<BackupRun> History()
    {
        lock (_gate)
            return File.Exists(_o.HistoryFile)
                ? JsonSerializer.Deserialize<List<BackupRun>>(File.ReadAllBytes(_o.HistoryFile), Json) ?? []
                : [];
    }

    public void AddRun(BackupRun run)
    {
        lock (_gate)
        {
            var all = History().Where(r => r.Id != run.Id).Prepend(run with { Log = run.Log.TakeLast(400).ToList() })
                .Take(MaxHistory).ToList();
            Save(_o.HistoryFile, all);
        }
    }
}
