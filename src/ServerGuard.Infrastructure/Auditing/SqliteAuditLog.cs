using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Auditing;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Auditing;

/// <summary>
/// The hash-chained audit log in the embedded database. Records are stored exactly as sealed (the "entry" column is
/// the full JSON), so the chain verifies the same way it did in audit.jsonl, and editing a row in the database is
/// still detected. Pages are read by sequence number instead of re-reading the whole log.
/// On first use an existing audit.jsonl is imported unchanged and renamed to audit.jsonl.imported.
/// </summary>
public sealed class SqliteAuditLog : IAuditLog
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly SgDatabase _db;
    private readonly string _legacyFile;
    private readonly TimeProvider _clock;
    private readonly ILogger _logger;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private AuditEntry? _last;
    private bool _loaded;

    public SqliteAuditLog(SgDatabase db, IOptions<AuditOptions> legacy, TimeProvider clock, ILogger<SqliteAuditLog>? logger = null)
    {
        _db = db;
        _legacyFile = legacy.Value.FilePath;
        _clock = clock;
        _logger = (ILogger?)logger ?? NullLogger.Instance;
    }

    public async Task<AuditEntry> AppendAsync(AuditEvent evt, CancellationToken ct = default)
    {
        await _lock.WaitAsync(ct);
        try
        {
            EnsureLoaded();
            var entry = AuditChain.Next(_last, evt, _clock.GetUtcNow());
            using var c = _db.Open();
            Insert(c, null, entry);
            _last = entry;
            return entry;
        }
        finally { _lock.Release(); }
    }

    public async Task<IReadOnlyList<AuditEntry>> ReadAsync(long fromSequence = 1, int take = 500, CancellationToken ct = default)
    {
        await EnsureLoadedAsync(ct);
        using var c = _db.Open();
        using var cmd = SgDatabase.Command(c, "SELECT entry FROM audit WHERE seq >= $from ORDER BY seq LIMIT $take", null,
            ("$from", fromSequence), ("$take", Math.Max(0, take)));
        return Read(cmd);
    }

    public async Task<ChainVerification> VerifyAsync(CancellationToken ct = default)
    {
        await EnsureLoadedAsync(ct);
        using var c = _db.Open();
        using var cmd = SgDatabase.Command(c, "SELECT seq, entry FROM audit ORDER BY seq");
        return AuditChain.Verify(Stream(cmd));
    }

    private static IEnumerable<AuditEntry> Stream(Microsoft.Data.Sqlite.SqliteCommand cmd)
    {
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var e = JsonSerializer.Deserialize<AuditEntry>(r.GetString(1), Json) ?? throw new InvalidDataException("Corrupt audit record.");
            // The row key is part of the evidence: a row moved to another seq must not verify.
            yield return e.Sequence == r.GetInt64(0) ? e : e with { Sequence = r.GetInt64(0) };
        }
    }

    private static List<AuditEntry> Read(Microsoft.Data.Sqlite.SqliteCommand cmd)
    {
        var list = new List<AuditEntry>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(JsonSerializer.Deserialize<AuditEntry>(r.GetString(0), Json) ?? throw new InvalidDataException("Corrupt audit record."));
        return list;
    }

    private async Task EnsureLoadedAsync(CancellationToken ct)
    {
        if (_loaded) return;
        await _lock.WaitAsync(ct);
        try { EnsureLoaded(); } finally { _lock.Release(); }
    }

    /// <summary>Caller holds the lock.</summary>
    private void EnsureLoaded()
    {
        if (_loaded) return;
        using var c = _db.Open();
        ImportLegacy(c);
        using var cmd = SgDatabase.Command(c, "SELECT entry FROM audit ORDER BY seq DESC LIMIT 1");
        _last = Read(cmd).FirstOrDefault();
        _loaded = true;
    }

    private void ImportLegacy(Microsoft.Data.Sqlite.SqliteConnection c)
    {
        if (!File.Exists(_legacyFile)) return;
        var count = Convert.ToInt64(SgDatabase.Scalar(c, "SELECT COUNT(*) FROM audit"));
        if (count > 0)
        {
            _logger.LogWarning("Audit log: {File} still exists next to a non-empty database; leaving it untouched.", _legacyFile);
            return;
        }
        var imported = 0;
        using (var tx = c.BeginTransaction())
        {
            foreach (var line in File.ReadLines(_legacyFile))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var e = JsonSerializer.Deserialize<AuditEntry>(line, Json) ?? throw new InvalidDataException("Corrupt audit record.");
                Insert(c, tx, e);
                imported++;
            }
            tx.Commit();
        }
        File.Move(_legacyFile, _legacyFile + ".imported", overwrite: true);
        _logger.LogInformation("Audit log: imported {Count} record(s) from {File} into the database.", imported, _legacyFile);
    }

    private static void Insert(Microsoft.Data.Sqlite.SqliteConnection c, Microsoft.Data.Sqlite.SqliteTransaction? tx, AuditEntry e) =>
        SgDatabase.Exec(c, "INSERT INTO audit(seq, at, actor, action, target, success, entry) VALUES($s, $at, $actor, $action, $target, $ok, $entry)", tx,
            ("$s", e.Sequence), ("$at", e.TimestampUtc.UtcDateTime.ToString("O")), ("$actor", e.Actor), ("$action", e.Action),
            ("$target", e.Target), ("$ok", e.Success ? 1 : 0), ("$entry", JsonSerializer.Serialize(e, Json)));
}
