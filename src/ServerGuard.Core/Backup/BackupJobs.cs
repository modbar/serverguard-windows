using System.Globalization;
using System.Text.RegularExpressions;

namespace ServerGuard.Core.Backup;

public enum ScheduleKind { Manual, Daily, Hourly }

/// <summary>Daily = at <see cref="Time"/> on the selected <see cref="Days"/> (0 = Sunday); Hourly = every N hours.</summary>
public sealed record BackupSchedule
{
    public ScheduleKind Kind { get; init; } = ScheduleKind.Daily;
    public string Time { get; init; } = "02:00";
    public IReadOnlyList<int> Days { get; init; } = [0, 1, 2, 3, 4, 5, 6];
    public int IntervalHours { get; init; } = 6;

    /// <summary>Next run strictly after <paramref name="after"/> (server local time zone).</summary>
    public DateTimeOffset? NextAfter(DateTimeOffset after, TimeZoneInfo tz)
    {
        switch (Kind)
        {
            case ScheduleKind.Hourly:
            {
                var hours = Math.Clamp(IntervalHours, 1, 24);
                var local = TimeZoneInfo.ConvertTime(after, tz);
                var next = new DateTimeOffset(local.Year, local.Month, local.Day, local.Hour, 0, 0, local.Offset).AddHours(1);
                while (next.Hour % hours != 0) next = next.AddHours(1);
                return next;
            }
            case ScheduleKind.Daily:
            {
                if (Days.Count == 0) return null;
                var t = TimeOnly.ParseExact(Time, "HH:mm", CultureInfo.InvariantCulture);
                var local = TimeZoneInfo.ConvertTime(after, tz);
                for (var i = 0; i <= 7; i++)
                {
                    var day = DateOnly.FromDateTime(local.DateTime).AddDays(i);
                    if (!Days.Contains((int)day.DayOfWeek)) continue;
                    var dt = day.ToDateTime(t);
                    var candidate = new DateTimeOffset(dt, tz.GetUtcOffset(dt));
                    if (candidate > after) return candidate;
                }
                return null;
            }
            default:
                return null;
        }
    }
}

/// <summary>GFS retention: newest N, plus newest per week for W weeks, plus newest per month for M months.</summary>
public sealed record RetentionPolicy
{
    public int KeepLast { get; init; } = 7;
    public int KeepWeekly { get; init; } = 4;
    public int KeepMonthly { get; init; } = 6;

    public IReadOnlySet<T> SelectToKeep<T>(IEnumerable<T> items, Func<T, DateTimeOffset> created)
    {
        var ordered = items.OrderByDescending(created).ToList();
        var keep = new HashSet<T>(ordered.Take(Math.Max(1, KeepLast)));
        Bucket(ordered, created, keep, KeepWeekly, d => $"{ISOWeek.GetYear(d.UtcDateTime)}-{ISOWeek.GetWeekOfYear(d.UtcDateTime)}");
        Bucket(ordered, created, keep, KeepMonthly, d => $"{d.Year}-{d.Month}");
        return keep;
    }

    private static void Bucket<T>(List<T> ordered, Func<T, DateTimeOffset> created, HashSet<T> keep, int count, Func<DateTimeOffset, string> key)
    {
        var seen = new HashSet<string>();
        foreach (var item in ordered)
        {
            if (seen.Count >= count) break;
            if (seen.Add(key(created(item)))) keep.Add(item);
        }
    }
}

public sealed record BackupJob
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public string Name { get; init; } = "";
    public bool Enabled { get; init; } = true;

    // What to back up
    public bool IncludeConfig { get; init; } = true;
    public bool IncludeAdExport { get; init; } = true;
    public bool IncludeGpo { get; init; } = true;
    public bool IncludeSystemState { get; init; }
    /// <summary>Volume wbadmin writes the temporary system-state image to (e.g. "E:"); must not be the system drive.</summary>
    public string? SystemStateVolume { get; init; }
    public IReadOnlyList<string> Folders { get; init; } = [];
    public bool UseVss { get; init; } = true;

    // Where and when
    public IReadOnlyList<string> Destinations { get; init; } = [];
    /// <summary>Cloud targets (Phase 6) that receive a copy of every archive.</summary>
    public IReadOnlyList<Guid> CloudTargets { get; init; } = [];
    public BackupSchedule Schedule { get; init; } = new();
    public RetentionPolicy Retention { get; init; } = new();
    public bool VerifyAfterBackup { get; init; } = true;
}

public static partial class BackupJobValidation
{
    public static BackupJob Normalize(BackupJob job)
    {
        var name = (job.Name ?? "").Trim();
        if (name.Length is 0 or > 64 || name.Any(char.IsControl)) throw new BackupConfigException("Job name must be 1-64 characters.");
        var destinations = job.Destinations.Select(d => AbsolutePath(d, "Destination")).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (destinations.Count == 0) throw new BackupConfigException("At least one destination folder is required.");
        var folders = job.Folders.Where(f => !string.IsNullOrWhiteSpace(f)).Select(f => AbsolutePath(f, "Folder"))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var f in folders)
            if (destinations.Any(d => IsUnder(d, f) || IsUnder(f, d)))
                throw new BackupConfigException($"Folder '{f}' overlaps a backup destination.");
        if (!job.IncludeConfig && !job.IncludeAdExport && !job.IncludeGpo && !job.IncludeSystemState && folders.Count == 0)
            throw new BackupConfigException("Select at least one thing to back up.");

        string? volume = null;
        if (job.IncludeSystemState)
        {
            volume = (job.SystemStateVolume ?? "").Trim().TrimEnd('\\').ToUpperInvariant();
            if (!VolumeRegex().IsMatch(volume)) throw new BackupConfigException("System state needs a target volume such as E:.");
            var systemDrive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").ToUpperInvariant();
            if (volume == systemDrive) throw new BackupConfigException("System state cannot be staged on the system drive; choose another volume.");
        }

        var s = job.Schedule ?? new BackupSchedule();
        if (s.Kind == ScheduleKind.Daily && !TimeOnly.TryParseExact(s.Time, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            throw new BackupConfigException("Time must be HH:mm.");
        var r = job.Retention ?? new RetentionPolicy();

        return job with
        {
            Name = name,
            Destinations = destinations,
            Folders = folders,
            SystemStateVolume = volume,
            Schedule = s with { Days = s.Days.Where(d => d is >= 0 and <= 6).Distinct().Order().ToList(), IntervalHours = Math.Clamp(s.IntervalHours, 1, 24) },
            Retention = new RetentionPolicy
            {
                KeepLast = Math.Clamp(r.KeepLast, 1, 365), KeepWeekly = Math.Clamp(r.KeepWeekly, 0, 104), KeepMonthly = Math.Clamp(r.KeepMonthly, 0, 120),
            },
        };
    }

    public static string AbsolutePath(string? path, string what)
    {
        var p = (path ?? "").Trim();
        if (p.Length is 0 or > 400 || p.Any(char.IsControl) || p.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0)
            throw new BackupConfigException($"{what} path is invalid.");
        var unc = p.StartsWith(@"\\", StringComparison.Ordinal);
        if (!unc && !DrivePathRegex().IsMatch(p)) throw new BackupConfigException($"{what} must be a full path like D:\\Backups or \\\\nas\\share.");
        var full = Path.GetFullPath(p).TrimEnd('\\');
        return full.Length == 2 ? full + "\\" : full;
    }

    public static bool IsUnder(string parent, string child)
    {
        var p = parent.TrimEnd('\\') + "\\";
        var c = child.TrimEnd('\\') + "\\";
        return c.StartsWith(p, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>File-name friendly job slug.</summary>
    public static string Slug(string name)
    {
        var s = SlugRegex().Replace(name, "-").Trim('-');
        return s.Length == 0 ? "backup" : s[..Math.Min(40, s.Length)];
    }

    [GeneratedRegex("^[A-Z]:$")]
    private static partial Regex VolumeRegex();

    [GeneratedRegex(@"^[A-Za-z]:\\")]
    private static partial Regex DrivePathRegex();

    [GeneratedRegex("[^A-Za-z0-9_-]+")]
    private static partial Regex SlugRegex();
}

public sealed class BackupConfigException(string message) : Exception(message);

public enum RunStatus { Running, Succeeded, Warning, Failed }

public sealed record BackupRun
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public Guid JobId { get; init; }
    public string JobName { get; init; } = "";
    public string Trigger { get; init; } = "manual";
    public string? Actor { get; init; }
    public DateTimeOffset StartedUtc { get; init; }
    public DateTimeOffset? FinishedUtc { get; init; }
    public RunStatus Status { get; init; }
    public string? ArchiveName { get; init; }
    public long ArchiveBytes { get; init; }
    public long SourceBytes { get; init; }
    public int FileCount { get; init; }
    public bool Verified { get; init; }
    public IReadOnlyList<string> CopiedTo { get; init; } = [];
    public string? Error { get; init; }
    public IReadOnlyList<string> Log { get; init; } = [];
}
