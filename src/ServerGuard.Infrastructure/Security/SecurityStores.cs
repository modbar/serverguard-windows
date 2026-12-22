using System.Net;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Security;

public sealed class SecuritySettingsStore
{
    private readonly string _file = JsonFile.PathOf("security", "settings.json");
    private DetectionSettings? _cache;

    public DetectionSettings Get() => _cache ??= JsonFile.Load<DetectionSettings>(_file) ?? new DetectionSettings();

    public DetectionSettings Save(DetectionSettings s)
    {
        foreach (var w in s.Whitelist)
            if (!(w.Contains('/') ? IPNetwork.TryParse(w.Trim(), out _) : IPAddress.TryParse(w.Trim(), out _)))
                throw new ArgumentException($"'{w}' is not an IP address or CIDR range.");
        if (s.BruteForceThreshold is < 3 or > 1000 || s.SprayDistinctUsers is < 3 or > 1000 || s.BlockHours is < 0 or > 8760)
            throw new ArgumentException("A threshold is out of range.");
        var clean = s with
        {
            Whitelist = s.Whitelist.Select(w => w.Trim()).Where(w => w.Length > 0).Distinct().ToList(),
            IntegrityPaths = s.IntegrityPaths.Select(p => p.Trim()).Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            TrustedPrograms = (s.TrustedPrograms ?? []).Where(p => !string.IsNullOrWhiteSpace(p)).Select(DecoyClassifier.ProgramName)
                .Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
        };
        JsonFile.Save(_file, clean);
        _cache = clean;
        return clean;
    }
}

/// <summary>Recent detections (newest first, 2000 kept).</summary>
/// <summary>Recent accesses to the decoy files (newest first, 200 kept).</summary>
public sealed class DecoyAccessLog
{
    public const int Keep = 200;
    private readonly string _file;
    private readonly Lock _gate = new();
    private List<DecoyAccess>? _items;

    public DecoyAccessLog() : this(JsonFile.PathOf("security", "canary-access.json")) { }

    public DecoyAccessLog(string file) => _file = file;

    private List<DecoyAccess> Items => _items ??= JsonFile.Load<List<DecoyAccess>>(_file) ?? [];

    public void Add(IEnumerable<DecoyAccess> accesses)
    {
        lock (_gate)
        {
            Items.InsertRange(0, accesses.OrderByDescending(a => a.At));
            if (Items.Count > Keep) Items.RemoveRange(Keep, Items.Count - Keep);
            JsonFile.Save(_file, Items);
        }
    }

    public IReadOnlyList<DecoyAccess> List(string? path = null, int take = 20)
    {
        lock (_gate) return Items.Where(a => path is null || a.Path.Equals(path, StringComparison.OrdinalIgnoreCase)).Take(take).ToList();
    }
}

public sealed class DetectionStore
{
    private readonly string _file = JsonFile.PathOf("security", "detections.json");
    private readonly Lock _gate = new();
    private List<Detection>? _items;

    private List<Detection> Items => _items ??= JsonFile.Load<List<Detection>>(_file) ?? [];

    public void Add(IEnumerable<Detection> detections)
    {
        lock (_gate)
        {
            Items.InsertRange(0, detections.OrderByDescending(d => d.Time));
            if (Items.Count > 2000) Items.RemoveRange(2000, Items.Count - 2000);
            JsonFile.Save(_file, Items);
        }
    }

    public IReadOnlyList<Detection> List(int take = 500)
    {
        lock (_gate) return Items.Take(take).ToList();
    }
}
