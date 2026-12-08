using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Activity;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Activity;

/// <summary>
/// User activity records in the embedded database (indexed by time and kind, so a search over months no longer reads
/// every day file). Settings stay in activity\settings.json. Records older than the retention period are deleted.
/// Day files (*.ndjson) written by versions before 1.10.0 are imported once and moved to activity\imported.
/// </summary>
public sealed class ActivityStore(TimeProvider clock, ILogger<ActivityStore> logger, SgDatabase? database = null)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };
    private const long DayMs = 86_400_000;

    private readonly SgDatabase _db = database ?? new SgDatabase();
    private readonly string _settingsFile = JsonFile.PathOf("activity", "settings.json");
    private readonly Lock _gate = new();
    private ActivitySettings? _settings;
    private bool _imported;

    public string Directory => JsonFile.PathOf("activity");

    // ---------------- settings ----------------

    public ActivitySettings Settings()
    {
        lock (_gate) return _settings ??= JsonFile.Load<ActivitySettings>(_settingsFile) ?? new ActivitySettings();
    }

    public ActivitySettings Save(ActivitySettings s)
    {
        if (s.RetentionDays is < 1 or > 365) throw new ArgumentException("Retention must be between 1 and 365 days.");
        lock (_gate)
        {
            JsonFile.Save(_settingsFile, s);
            _settings = s;
        }
        return s;
    }

    // ---------------- write ----------------

    public void Append(IEnumerable<ActivityEvent> events)
    {
        var list = events.Where(e => ActivityKinds.All.Contains(e.Kind) && !string.IsNullOrWhiteSpace(e.Target)).Select(Clean).ToList();
        if (list.Count == 0) return;
        try
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            Insert(c, tx, list);
            tx.Commit();
        }
        catch (SqliteException ex) { logger.LogWarning(ex, "Could not store {Count} activity record(s)", list.Count); }
    }

    private static void Insert(SqliteConnection c, SqliteTransaction tx, IEnumerable<ActivityEvent> events)
    {
        using var cmd = SgDatabase.Command(c,
            "INSERT INTO activity(at, kind, user, machine, target, detail, event) VALUES($at, $kind, $user, $machine, $target, $detail, $event)", tx);
        var p = new[] { "$at", "$kind", "$user", "$machine", "$target", "$detail", "$event" }
            .Select(n => cmd.Parameters.Add(new SqliteParameter { ParameterName = n })).ToArray();
        cmd.Prepare();
        foreach (var e in events)
        {
            p[0].Value = e.At.ToUnixTimeMilliseconds();
            p[1].Value = e.Kind;
            p[2].Value = (object?)e.User ?? DBNull.Value;
            p[3].Value = (object?)e.Machine ?? DBNull.Value;
            p[4].Value = e.Target;
            p[5].Value = (object?)e.Detail ?? DBNull.Value;
            p[6].Value = JsonSerializer.Serialize(e, Json);
            cmd.ExecuteNonQuery();
        }
    }

    private static ActivityEvent Clean(ActivityEvent e) => e with
    {
        Target = Cut(e.Target, 2048)!, Detail = Cut(e.Detail, 2048), User = Cut(e.User, 256), Machine = Cut(e.Machine, 64),
        Source = Cut(e.Source, 32), Ip = Cut(e.Ip, 64),
    };

    private static string? Cut(string? s, int max) => s is null || s.Length <= max ? s : s[..max];

    // ---------------- read ----------------

    /// <summary>Every record in [from, to] (optionally one kind), oldest first: for analytics.</summary>
    public IEnumerable<ActivityEvent> Scan(DateTimeOffset from, DateTimeOffset to, string? kind = null)
    {
        using var c = Open();
        using var cmd = SgDatabase.Command(c,
            "SELECT event FROM activity WHERE at BETWEEN $from AND $to AND ($kind IS NULL OR kind = $kind) ORDER BY at, id", null,
            ("$from", from.ToUnixTimeMilliseconds()), ("$to", to.ToUnixTimeMilliseconds()), ("$kind", kind));
        using var r = cmd.ExecuteReader();
        while (r.Read())
            if (Parse(r.GetString(0)) is { } e) yield return e;
    }

    /// <summary>Newest first.</summary>
    public IReadOnlyList<ActivityEvent> Query(ActivityQuery q)
    {
        var sql = new StringBuilder("SELECT event FROM activity WHERE at BETWEEN $from AND $to");
        var args = new List<(string, object?)> { ("$from", q.From.ToUnixTimeMilliseconds()), ("$to", q.To.ToUnixTimeMilliseconds()) };
        if (!string.IsNullOrEmpty(q.Kind)) { sql.Append(" AND kind = $kind"); args.Add(("$kind", q.Kind)); }
        if (!string.IsNullOrEmpty(q.Machine)) { sql.Append(@" AND machine LIKE $machine ESCAPE '\'"); args.Add(("$machine", Like(q.Machine))); }
        if (!string.IsNullOrEmpty(q.User)) { sql.Append(@" AND user LIKE $user ESCAPE '\'"); args.Add(("$user", Like(q.User))); }
        if (!string.IsNullOrEmpty(q.Text)) { sql.Append(@" AND (target LIKE $text ESCAPE '\' OR detail LIKE $text ESCAPE '\')"); args.Add(("$text", Like(q.Text))); }
        sql.Append(" ORDER BY at DESC, id DESC LIMIT $limit");
        args.Add(("$limit", Math.Clamp(q.Limit, 1, 10_000)));

        using var c = Open();
        using var cmd = SgDatabase.Command(c, sql.ToString(), null, [.. args]);
        using var r = cmd.ExecuteReader();
        var result = new List<ActivityEvent>();
        while (r.Read())
            if (Parse(r.GetString(0)) is { } e) result.Add(e);
        return result;
    }

    /// <summary>LIKE pattern for "contains" (case-insensitive for Latin letters, like the old OrdinalIgnoreCase search).</summary>
    internal static string Like(string s) => "%" + s.Replace(@"\", @"\\").Replace("%", @"\%").Replace("_", @"\_") + "%";

    private static ActivityEvent? Parse(string json)
    {
        try { return JsonSerializer.Deserialize<ActivityEvent>(json, Json); }
        catch (JsonException) { return null; }
    }

    /// <summary>Days with records, database size, oldest day: for the status card.</summary>
    public (int Days, long Bytes, DateTime? Oldest) Usage()
    {
        using var c = Open();
        using var cmd = SgDatabase.Command(c, "SELECT COUNT(DISTINCT at / $day), MIN(at) FROM activity", null, ("$day", DayMs));
        using var r = cmd.ExecuteReader();
        r.Read();
        var days = r.GetInt32(0);
        DateTime? oldest = r.IsDBNull(1) ? null : DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(1)).UtcDateTime.Date;
        return (days, _db.SizeBytes(), oldest);
    }

    // ---------------- retention ----------------

    /// <summary>Deletes records older than the retention period. Returns how many days of records were removed.</summary>
    public int ApplyRetention()
    {
        var cutoff = new DateTimeOffset(clock.GetUtcNow().UtcDateTime.Date.AddDays(-Settings().RetentionDays), TimeSpan.Zero).ToUnixTimeMilliseconds();
        using var c = Open();
        var days = Convert.ToInt32(SgDatabase.Scalar(c, "SELECT COUNT(DISTINCT at / $day) FROM activity WHERE at < $cut", null, ("$day", DayMs), ("$cut", cutoff)));
        if (days == 0) return 0;
        var rows = SgDatabase.Exec(c, "DELETE FROM activity WHERE at < $cut", null, ("$cut", cutoff));
        logger.LogInformation("Activity retention: deleted {Rows} record(s) from {Days} day(s) older than {Retention} days", rows, days, Settings().RetentionDays);
        return days;
    }

    // ---------------- storage ----------------

    private SqliteConnection Open()
    {
        var c = _db.Open();
        if (!_imported)
            lock (_gate)
                if (!_imported) { ImportDayFiles(c); _imported = true; }
        return c;
    }

    private void ImportDayFiles(SqliteConnection c)
    {
        if (!System.IO.Directory.Exists(Directory)) return;
        var files = System.IO.Directory.GetFiles(Directory, "*.ndjson").OrderBy(f => f, StringComparer.Ordinal).ToList();
        if (files.Count == 0) return;
        var done = Path.Combine(Directory, "imported");
        System.IO.Directory.CreateDirectory(done);
        long total = 0;
        foreach (var file in files)
        {
            try
            {
                var events = File.ReadLines(file).Where(l => l.Length > 0).Select(Parse)
                    .Where(e => e is not null && ActivityKinds.All.Contains(e.Kind) && !string.IsNullOrWhiteSpace(e.Target)).Select(e => Clean(e!)).ToList();
                using (var tx = c.BeginTransaction())
                {
                    Insert(c, tx, events);
                    tx.Commit();
                }
                File.Move(file, Path.Combine(done, Path.GetFileName(file)), overwrite: true);
                total += events.Count;
            }
            catch (Exception ex) when (ex is IOException or SqliteException)
            {
                logger.LogWarning(ex, "Could not import activity file {File}; it stays in place and is retried at the next start", file);
            }
        }
        logger.LogInformation("Activity: imported {Count} record(s) from {Files} day file(s) into the database", total, files.Count);
    }
}
