using ServerGuard.Core.Distribution;

namespace ServerGuard.Agent.Distribution;

/// <summary>Fetches one file from HQ into the given file, appending from <c>offset</c> (HTTP Range).</summary>
public interface IDpSource
{
    Task DownloadAsync(string sha, string target, long offset, CancellationToken ct);
}

/// <summary>One sync pass of the distribution point: delete what is no longer wanted, fetch what is missing in order, verify.</summary>
public static class DpSync
{
    public static async Task<DpStateReport> RunPassAsync(DpStore store, IReadOnlyList<DpContentItem> wanted, long quotaBytes, Func<long> freeBytes,
        IDpSource source, Func<bool> stillInWindow, DateTimeOffset now, CancellationToken ct)
    {
        store.EnsureFolders();
        var plan = DpRules.PlanSync(wanted, store.Held(), quotaBytes, freeBytes(), DpRules.FreeFloorBytes);
        foreach (var sha in plan.Delete) store.Delete(sha);
        store.DeletePartialsExcept(plan.Download.Select(d => d.Sha256.ToLowerInvariant()).ToHashSet(StringComparer.OrdinalIgnoreCase));
        string? error = null;
        foreach (var item in plan.Download)
        {
            if (!stillInWindow()) break;
            ct.ThrowIfCancellationRequested();
            var partial = store.PartialPath(item.Sha256);
            try
            {
                var offset = File.Exists(partial) ? new FileInfo(partial).Length : 0;
                if (offset > item.Size) { File.Delete(partial); offset = 0; }
                if (offset < item.Size) await source.DownloadAsync(item.Sha256, partial, offset, ct);
                if (!store.Promote(item.Sha256)) error ??= $"{item.Name}: the file from HQ did not match its SHA-256 (deleted; tried again next pass).";
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException or InvalidOperationException
                or TaskCanceledException && !ct.IsCancellationRequested)
            {
                error ??= $"{item.Name}: {ex.Message}";
            }
        }
        var held = store.Held();
        return new DpStateReport([.. held.Keys.Order(StringComparer.Ordinal)], store.BytesUsed(), freeBytes(), now, error, null);
    }
}
