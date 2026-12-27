using Microsoft.Extensions.Logging;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Monitoring;

public enum Severity { Info, Warning, Critical }

public sealed record Alert(
    string Key, Severity Severity, string Category, string Title, string? Detail, string? Source,
    DateTimeOffset RaisedUtc, DateTimeOffset LastSeenUtc, DateTimeOffset? ResolvedUtc, string? AcknowledgedBy, int Count)
{
    public bool Open => ResolvedUtc is null;
}

/// <summary>
/// Open/resolved alerts keyed by condition (e.g. "disk:PC01:C"). Raising an already-open alert only bumps its
/// counter, so a condition notifies once until it resolves.
/// </summary>
public sealed class AlertService(Notifier notifier, TimeProvider clock, ILogger<AlertService> logger, LiveFeed? live = null)
{
    private readonly string _file = JsonFile.PathOf("monitoring", "alerts.json");
    private readonly Lock _gate = new();
    private List<Alert>? _alerts;

    private List<Alert> All => _alerts ??= JsonFile.Load<List<Alert>>(_file) ?? [];

    public IReadOnlyList<Alert> List(bool openOnly)
    {
        lock (_gate) return All.Where(a => !openOnly || a.Open).OrderByDescending(a => a.Severity).ThenByDescending(a => a.LastSeenUtc).ToList();
    }

    public void Raise(string key, Severity severity, string category, string title, string? detail = null, string? source = null)
    {
        Alert? created = null;
        lock (_gate)
        {
            var now = clock.GetUtcNow();
            var i = All.FindIndex(a => a.Key == key && a.Open);
            if (i >= 0)
            {
                var a = All[i];
                // Escalation (warning -> critical) notifies again.
                if (severity > a.Severity) created = a with { Severity = severity, Title = title, Detail = detail, LastSeenUtc = now, Count = a.Count + 1 };
                All[i] = created ?? a with { Detail = detail ?? a.Detail, LastSeenUtc = now, Count = a.Count + 1 };
            }
            else
            {
                created = new Alert(key, severity, category, title, detail, source, now, now, null, null, 1);
                All.Add(created);
            }
            Save();
        }
        if (created is not null)
        {
            logger.Log(severity == Severity.Critical ? LogLevel.Error : LogLevel.Warning, "ALERT {Severity} {Title}: {Detail}", severity, title, detail);
            _ = notifier.NotifyAsync(created);
            live?.Publish(LiveEvents.FromAlert(created, resolved: false));
        }
    }

    public void Resolve(string key)
    {
        lock (_gate)
        {
            var i = All.FindIndex(a => a.Key == key && a.Open);
            if (i < 0) return;
            All[i] = All[i] with { ResolvedUtc = clock.GetUtcNow() };
            Save();
            live?.Publish(LiveEvents.FromAlert(All[i], resolved: true));
        }
    }

    /// <summary>Resolves every open alert whose key starts with <paramref name="prefix"/> except those in <paramref name="stillActive"/>.</summary>
    public void ResolveOthers(string prefix, IReadOnlySet<string> stillActive)
    {
        lock (_gate)
        {
            var changed = false;
            for (var i = 0; i < All.Count; i++)
                if (All[i].Open && All[i].Key.StartsWith(prefix, StringComparison.Ordinal) && !stillActive.Contains(All[i].Key))
                {
                    All[i] = All[i] with { ResolvedUtc = clock.GetUtcNow() };
                    live?.Publish(LiveEvents.FromAlert(All[i], resolved: true));
                    changed = true;
                }
            if (changed) Save();
        }
    }

    public bool Acknowledge(string key, string user)
    {
        lock (_gate)
        {
            var i = All.FindIndex(a => a.Key == key && a.Open);
            if (i < 0) return false;
            All[i] = All[i] with { AcknowledgedBy = user };
            Save();
            return true;
        }
    }

    private void Save()
    {
        // Keep every open alert plus the newest 500 resolved ones.
        var keep = All.Where(a => a.Open).Concat(All.Where(a => !a.Open).OrderByDescending(a => a.ResolvedUtc).Take(500)).ToList();
        _alerts = keep;
        try { JsonFile.Save(_file, keep); }
        catch (IOException ex) { logger.LogWarning(ex, "Could not save alerts"); }
    }
}
