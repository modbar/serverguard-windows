using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using ServerGuard.Infrastructure.Files;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Security;

public sealed record Canary(string Share, string SharePath, string Path, string Sha256, DateTimeOffset CreatedUtc);

public sealed record CanaryTrip(Canary Canary, string Change, DateTimeOffset At);

/// <summary>
/// Ransomware early warning: hidden decoy files in each share root. Nobody has a reason to open them, so any change,
/// rename or deletion is treated as ransomware activity (watched live + verified by hash every minute).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class CanaryService(FileServerService files, TimeProvider clock, ILogger<CanaryService> logger) : IDisposable
{
    public const string Prefix = "!ServerGuard-canary";
    private static readonly (string Ext, byte[] Magic)[] Kinds =
    [
        (".docx", [0x50, 0x4B, 0x03, 0x04]), (".xlsx", [0x50, 0x4B, 0x03, 0x04]), (".pdf", "%PDF-1.7\n"u8.ToArray()),
    ];

    private readonly string _file = JsonFile.PathOf("security", "canaries.json");
    private readonly ConcurrentDictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _debounce = new(StringComparer.OrdinalIgnoreCase);

    public event Action<CanaryTrip>? Tripped;

    public IReadOnlyList<Canary> List() => JsonFile.Load<List<Canary>>(_file) ?? [];

    /// <summary>Places decoys in every non-system share (or refreshes them) and starts watching.</summary>
    public async Task<IReadOnlyList<Canary>> DeployAsync(CancellationToken ct = default)
    {
        var shares = (await files.GetSharesAsync(ct)).Where(s => !s.IsSystem && Directory.Exists(s.Path)).ToList();
        var list = new List<Canary>();
        foreach (var share in shares)
        {
            foreach (var (ext, magic) in Kinds)
            {
                var path = Path.Combine(share.Path, Prefix + ext);
                if (File.Exists(path)) File.SetAttributes(path, FileAttributes.Normal);
                var content = magic.Concat(RandomNumberGenerator.GetBytes(4096)).ToArray();
                await File.WriteAllBytesAsync(path, content, ct);
                File.SetAttributes(path, FileAttributes.Hidden | FileAttributes.ReadOnly);
                list.Add(new Canary(share.Name, share.Path, path, Convert.ToHexString(SHA256.HashData(content)), clock.GetUtcNow()));
            }
        }
        JsonFile.Save(_file, list);
        StartWatching();
        return list;
    }

    public void Remove()
    {
        StopWatching();
        foreach (var c in List())
        {
            try
            {
                if (File.Exists(c.Path)) { File.SetAttributes(c.Path, FileAttributes.Normal); File.Delete(c.Path); }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { logger.LogWarning(ex, "Could not delete canary {Path}", c.Path); }
        }
        JsonFile.Save(_file, new List<Canary>());
    }

    public void StartWatching()
    {
        StopWatching();
        foreach (var root in List().Select(c => c.SharePath).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(root)) continue;
            var w = new FileSystemWatcher(root, Prefix + ".*")
            {
                IncludeSubdirectories = false,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.Attributes,
                InternalBufferSize = 64 * 1024,
            };
            w.Changed += (_, e) => OnEvent(e.FullPath, "modified");
            w.Deleted += (_, e) => OnEvent(e.FullPath, "deleted");
            w.Renamed += (_, e) => OnEvent(e.OldFullPath, $"renamed to {Path.GetFileName(e.FullPath)}");
            w.EnableRaisingEvents = true;
            _watchers[root] = w;
        }
    }

    private void StopWatching()
    {
        foreach (var w in _watchers.Values) w.Dispose();
        _watchers.Clear();
    }

    private void OnEvent(string path, string change)
    {
        var canary = List().FirstOrDefault(c => c.Path.Equals(path, StringComparison.OrdinalIgnoreCase));
        if (canary is null) return;
        // An attribute-only change with identical content is not ransomware (e.g. backup software clearing the archive bit).
        if (change == "modified" && File.Exists(path) && Hash(path) == canary.Sha256) return;
        Fire(canary, change);
    }

    /// <summary>Hash check of every decoy (catches changes missed while the watcher was not running).</summary>
    public void Verify()
    {
        foreach (var c in List())
        {
            if (!File.Exists(c.Path)) Fire(c, "deleted");
            else if (Hash(c.Path) is { } h && h != c.Sha256) Fire(c, "modified");
        }
    }

    private void Fire(Canary canary, string change)
    {
        var now = clock.GetUtcNow();
        if (_debounce.TryGetValue(canary.Path, out var last) && now - last < TimeSpan.FromMinutes(5)) return;
        _debounce[canary.Path] = now;
        logger.LogCritical("Ransomware canary {Path} was {Change}", canary.Path, change);
        Tripped?.Invoke(new CanaryTrip(canary, change, now));
    }

    private static string? Hash(string path)
    {
        try
        {
            using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexString(SHA256.HashData(s));
        }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    public void Dispose() => StopWatching();
}
