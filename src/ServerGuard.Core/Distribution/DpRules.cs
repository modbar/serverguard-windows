namespace ServerGuard.Core.Distribution;

public static class DpRules
{
    public const long FreeFloorBytes = 10L << 30;
    public static readonly TimeSpan TicketLife = TimeSpan.FromHours(6);
    public static readonly TimeSpan SeenWithin = TimeSpan.FromMinutes(30);
    public const int MaxTransfers = 4;

    /// <summary>Inside the sync window; a window over midnight (22:00–06:00) works; start == end means always.</summary>
    public static bool InWindow(TimeOnly now, TimeOnly start, TimeOnly end) =>
        start == end || (start < end ? now >= start && now < end : now >= start || now < end);

    /// <summary>How long a branch PC waits before asking a busy distribution point again: 1, 2, 4, 8, then 15 minutes.</summary>
    public static TimeSpan BusyDelay(int attempt) => TimeSpan.FromMinutes(Math.Min(15, 1 << Math.Clamp(attempt, 0, 4)));

    /// <summary>What to fetch and delete: wanted order is kept; a file that would pass the quota or bring free space under the
    /// floor is left out; held files no longer wanted are deleted (their space counts as freed).</summary>
    public static DpSyncPlan PlanSync(IReadOnlyList<DpContentItem> wanted, IReadOnlyDictionary<string, long> held, long quotaBytes, long freeBytes, long floorBytes)
    {
        var wantedShas = wanted.Select(w => w.Sha256).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var delete = held.Keys.Where(h => !wantedShas.Contains(h)).ToList();
        var used = held.Where(h => wantedShas.Contains(h.Key)).Sum(h => h.Value);
        var free = freeBytes + held.Where(h => !wantedShas.Contains(h.Key)).Sum(h => h.Value);
        var heldShas = held.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
        List<DpContentItem> download = [], noFit = [];
        foreach (var w in wanted.DistinctBy(w => w.Sha256, StringComparer.OrdinalIgnoreCase))
        {
            if (heldShas.Contains(w.Sha256)) continue;
            if (used + w.Size > quotaBytes || free - w.Size < floorBytes) { noFit.Add(w); continue; }
            download.Add(w);
            used += w.Size;
            free -= w.Size;
        }
        return new(download, delete, noFit);
    }
}
