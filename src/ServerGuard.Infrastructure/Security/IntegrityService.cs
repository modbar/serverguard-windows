using System.Security.Cryptography;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Security;

public sealed record FimEntry(string Path, long Size, string Hash, DateTimeOffset Modified);

public sealed record FimChange(string Path, string Change, DateTimeOffset DetectedUtc);

public sealed record FimStatus(DateTimeOffset? BaselineUtc, int Files, IReadOnlyList<string> Paths, IReadOnlyList<FimChange> Changes, DateTimeOffset? LastCheckUtc);

/// <summary>
/// File integrity monitoring: hashes critical files (hosts, logon scripts, ServerGuard itself, admin-chosen paths)
/// and reports added / modified / deleted files until an admin accepts the new state.
/// </summary>
public sealed class IntegrityService(SecuritySettingsStore settings, TimeProvider clock)
{
    private sealed record Baseline(DateTimeOffset CreatedUtc, List<FimEntry> Entries, List<FimChange> Changes, DateTimeOffset? LastCheckUtc);

    private const int MaxFiles = 20_000;
    private const long MaxHashBytes = 256L * 1024 * 1024;
    private readonly string _file = JsonFile.PathOf("security", "integrity.json");
    private readonly Lock _gate = new();

    public static IReadOnlyList<string> DefaultPaths()
    {
        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var list = new List<string> { Path.Combine(windir, @"System32\drivers\etc") };
        var scripts = Path.Combine(windir, @"SYSVOL\domain\scripts");
        if (Directory.Exists(scripts)) list.Add(scripts);
        var install = Path.GetDirectoryName(Environment.ProcessPath);
        if (install is not null && File.Exists(Path.Combine(install, "ServerGuard.exe"))) list.Add(install);
        return list;
    }

    public IReadOnlyList<string> Paths() => DefaultPaths().Concat(settings.Get().IntegrityPaths).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    public FimStatus Status()
    {
        var b = JsonFile.Load<Baseline>(_file);
        return new FimStatus(b?.CreatedUtc, b?.Entries.Count ?? 0, Paths(), b?.Changes ?? [], b?.LastCheckUtc);
    }

    public FimStatus Rebaseline()
    {
        lock (_gate)
        {
            JsonFile.Save(_file, new Baseline(clock.GetUtcNow(), Scan(Paths()), [], clock.GetUtcNow()));
            return Status();
        }
    }

    /// <summary>Returns the NEW changes found by this check (already-reported ones are not repeated).</summary>
    public IReadOnlyList<FimChange> Check()
    {
        lock (_gate)
        {
            var b = JsonFile.Load<Baseline>(_file);
            if (b is null) { Rebaseline(); return []; }
            var now = clock.GetUtcNow();
            var current = Scan(Paths()).ToDictionary(e => e.Path, StringComparer.OrdinalIgnoreCase);
            var old = b.Entries.ToDictionary(e => e.Path, StringComparer.OrdinalIgnoreCase);
            var changes = new List<FimChange>();
            foreach (var (path, e) in current)
            {
                if (!old.TryGetValue(path, out var o)) changes.Add(new FimChange(path, "added", now));
                else if (o.Hash != e.Hash || o.Size != e.Size) changes.Add(new FimChange(path, "modified", now));
            }
            foreach (var path in old.Keys.Where(p => !current.ContainsKey(p))) changes.Add(new FimChange(path, "deleted", now));

            var known = b.Changes.Select(c => (c.Path.ToLowerInvariant(), c.Change)).ToHashSet();
            var fresh = changes.Where(c => !known.Contains((c.Path.ToLowerInvariant(), c.Change))).ToList();
            JsonFile.Save(_file, b with { Changes = [.. b.Changes, .. fresh], LastCheckUtc = now });
            return fresh;
        }
    }

    private static List<FimEntry> Scan(IEnumerable<string> roots)
    {
        var list = new List<FimEntry>();
        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var root in roots)
        {
            IEnumerable<string> files = File.Exists(root) ? [root] : Directory.Exists(root) ? Directory.EnumerateFiles(root, "*", opts) : [];
            foreach (var f in files)
            {
                if (list.Count >= MaxFiles) return list;
                try
                {
                    var info = new FileInfo(f);
                    string hash;
                    if (info.Length > MaxHashBytes) hash = $"size-time:{info.Length}:{info.LastWriteTimeUtc.Ticks}";
                    else
                    {
                        using var s = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        hash = Convert.ToHexString(SHA256.HashData(s));
                    }
                    list.Add(new FimEntry(f, info.Length, hash, info.LastWriteTimeUtc));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
        return list;
    }
}
