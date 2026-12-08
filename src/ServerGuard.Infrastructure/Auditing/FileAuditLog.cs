using System.Text.Json;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Auditing;

namespace ServerGuard.Infrastructure.Auditing;

public sealed class AuditOptions
{
    public string FilePath { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ServerGuard", "audit", "audit.jsonl");
}

/// <summary>
/// Append-only, hash-chained audit log stored as JSON Lines.
/// (Will be mirrored to SQL + shipped to syslog/SIEM in later phases; the chain makes tampering detectable either way.)
/// </summary>
public sealed class FileAuditLog : IAuditLog
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly string _path;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private AuditEntry? _last;
    private bool _loaded;

    public FileAuditLog(IOptions<AuditOptions> options, TimeProvider clock)
    {
        _path = options.Value.FilePath;
        _clock = clock;
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
    }

    public async Task<AuditEntry> AppendAsync(AuditEvent evt, CancellationToken ct = default)
    {
        await _lock.WaitAsync(ct);
        try
        {
            if (!_loaded)
            {
                _last = (await ReadAllAsync(ct)).LastOrDefault();
                _loaded = true;
            }
            var entry = AuditChain.Next(_last, evt, _clock.GetUtcNow());
            await using (var fs = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.Read))
            await using (var writer = new StreamWriter(fs))
            {
                await writer.WriteLineAsync(JsonSerializer.Serialize(entry, Json));
                await writer.FlushAsync(ct);
                fs.Flush(flushToDisk: true);
            }
            _last = entry;
            return entry;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<IReadOnlyList<AuditEntry>> ReadAsync(long fromSequence = 1, int take = 500, CancellationToken ct = default) =>
        [.. (await ReadAllAsync(ct)).Where(e => e.Sequence >= fromSequence).Take(take)];

    public async Task<ChainVerification> VerifyAsync(CancellationToken ct = default) =>
        AuditChain.Verify(await ReadAllAsync(ct));

    private async Task<List<AuditEntry>> ReadAllAsync(CancellationToken ct)
    {
        if (!File.Exists(_path)) return [];
        var list = new List<AuditEntry>();
        await using var fs = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var reader = new StreamReader(fs);
        while (await reader.ReadLineAsync(ct) is { } line)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            list.Add(JsonSerializer.Deserialize<AuditEntry>(line, Json)
                     ?? throw new InvalidDataException("Corrupt audit record."));
        }
        return list;
    }
}
