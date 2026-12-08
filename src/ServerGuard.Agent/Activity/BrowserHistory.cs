using Microsoft.Data.Sqlite;
using ServerGuard.Core.Activity;

namespace ServerGuard.Agent.Activity;

/// <summary>A browser history database found in a user profile.</summary>
public sealed record BrowserDb(string Browser, string Path, bool IsFirefox);

/// <summary>
/// Reads visits and downloads from Chromium (Chrome, Edge, Brave, Opera, Vivaldi) and Firefox history databases.
/// The live database is locked by the browser, so it is copied (with its journal/WAL) to a private temp folder first.
/// </summary>
public static class BrowserHistory
{
    private static readonly (string Browser, string RelativeDir, bool HasProfiles)[] Chromium =
    [
        ("chrome", @"AppData\Local\Google\Chrome\User Data", true),
        ("edge", @"AppData\Local\Microsoft\Edge\User Data", true),
        ("brave", @"AppData\Local\BraveSoftware\Brave-Browser\User Data", true),
        ("vivaldi", @"AppData\Local\Vivaldi\User Data", true),
        ("opera", @"AppData\Roaming\Opera Software\Opera Stable", false),
        ("opera", @"AppData\Roaming\Opera Software\Opera GX Stable", false),
    ];

    public static IEnumerable<BrowserDb> Find(string profileRoot)
    {
        foreach (var (browser, rel, hasProfiles) in Chromium)
        {
            var dir = System.IO.Path.Combine(profileRoot, rel);
            if (!Directory.Exists(dir)) continue;
            var candidates = hasProfiles
                ? SafeDirs(dir).Where(d => System.IO.Path.GetFileName(d) is "Default" || System.IO.Path.GetFileName(d).StartsWith("Profile ", StringComparison.Ordinal))
                : [dir];
            foreach (var p in candidates)
            {
                var history = System.IO.Path.Combine(p, "History");
                if (File.Exists(history)) yield return new BrowserDb(browser, history, false);
            }
        }
        var ff = System.IO.Path.Combine(profileRoot, @"AppData\Roaming\Mozilla\Firefox\Profiles");
        if (Directory.Exists(ff))
        {
            foreach (var p in SafeDirs(ff))
            {
                var places = System.IO.Path.Combine(p, "places.sqlite");
                if (File.Exists(places)) yield return new BrowserDb("firefox", places, true);
            }
        }
    }

    private static string[] SafeDirs(string dir)
    {
        try { return Directory.GetDirectories(dir); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }

    /// <summary>Visits and downloads newer than <paramref name="since"/>; returns the newest timestamp seen as the next cursor.</summary>
    public static (List<ActivityEvent> Events, DateTimeOffset Cursor) Read(BrowserDb db, string? user, DateTimeOffset since, int max = 2000)
    {
        var events = new List<ActivityEvent>();
        var cursor = since;
        var temp = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "sg-agent-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try
        {
            var copy = System.IO.Path.Combine(temp, System.IO.Path.GetFileName(db.Path));
            CopyShared(db.Path, copy);
            foreach (var suffix in new[] { "-wal", "-journal" })
                if (File.Exists(db.Path + suffix)) CopyShared(db.Path + suffix, copy + suffix);

            using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = copy, Pooling = false }.ToString());
            conn.Open();
            if (db.IsFirefox) ReadFirefox(conn, db, user, since, max, events, ref cursor);
            else ReadChromium(conn, db, user, since, max, events, ref cursor);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { Directory.Delete(temp, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        return (events, cursor);
    }

    private static void ReadChromium(SqliteConnection conn, BrowserDb db, string? user, DateTimeOffset since, int max, List<ActivityEvent> events, ref DateTimeOffset cursor)
    {
        var limited = false;
        // Sub-frame navigations (ads, embedded widgets) are not pages the user opened.
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                SELECT v.visit_time, u.url, u.title FROM visits v JOIN urls u ON u.id = v.url
                WHERE v.visit_time > $t AND (v.transition & 255) NOT IN (3, 4)
                ORDER BY v.visit_time LIMIT $max
                """;
            cmd.Parameters.AddWithValue("$t", BrowserTime.ToChromium(since));
            cmd.Parameters.AddWithValue("$max", max);
            using var r = cmd.ExecuteReader();
            var visits = 0;
            while (r.Read())
            {
                visits++;
                var at = BrowserTime.FromChromium(r.GetInt64(0));
                if (at > cursor) cursor = at;
                var url = r.IsDBNull(1) ? null : r.GetString(1);
                if (!BrowserTime.IsWebUrl(url)) continue;
                events.Add(new ActivityEvent(at, ActivityKinds.Web, user, Trim(url!, 2000), NullIfEmpty(r.IsDBNull(2) ? null : r.GetString(2)), db.Browser));
            }
            limited = visits >= max;
        }
        if (limited || !HasTable(conn, "downloads")) return;
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                SELECT d.start_time, d.target_path, d.total_bytes, d.tab_url, d.referrer,
                       (SELECT c.url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1)
                FROM downloads d WHERE d.start_time > $t ORDER BY d.start_time LIMIT 500
                """;
            cmd.Parameters.AddWithValue("$t", BrowserTime.ToChromium(since));
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var at = BrowserTime.FromChromium(r.GetInt64(0));
                if (at > cursor) cursor = at;
                var path = r.IsDBNull(1) ? null : r.GetString(1);
                if (string.IsNullOrEmpty(path)) continue;
                var source = NullIfEmpty(r.IsDBNull(5) ? null : r.GetString(5)) ?? NullIfEmpty(r.IsDBNull(3) ? null : r.GetString(3))
                             ?? NullIfEmpty(r.IsDBNull(4) ? null : r.GetString(4));
                events.Add(new ActivityEvent(at, ActivityKinds.Download, user, path, source is null ? null : Trim(source, 2000), db.Browser,
                    r.IsDBNull(2) ? null : r.GetInt64(2)));
            }
        }
    }

    private static void ReadFirefox(SqliteConnection conn, BrowserDb db, string? user, DateTimeOffset since, int max, List<ActivityEvent> events, ref DateTimeOffset cursor)
    {
        var limited = false;
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                SELECT v.visit_date, p.url, p.title FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id
                WHERE v.visit_date > $t ORDER BY v.visit_date LIMIT $max
                """;
            cmd.Parameters.AddWithValue("$t", BrowserTime.ToFirefox(since));
            cmd.Parameters.AddWithValue("$max", max);
            using var r = cmd.ExecuteReader();
            var visits = 0;
            while (r.Read())
            {
                visits++;
                var at = BrowserTime.FromFirefox(r.GetInt64(0));
                if (at > cursor) cursor = at;
                var url = r.IsDBNull(1) ? null : r.GetString(1);
                if (!BrowserTime.IsWebUrl(url)) continue;
                events.Add(new ActivityEvent(at, ActivityKinds.Web, user, Trim(url!, 2000), NullIfEmpty(r.IsDBNull(2) ? null : r.GetString(2)), db.Browser));
            }
            limited = visits >= max;
        }
        if (limited || !HasTable(conn, "moz_annos")) return;
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                SELECT a.dateAdded, a.content, p.url FROM moz_annos a
                JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id JOIN moz_places p ON p.id = a.place_id
                WHERE n.name = 'downloads/destinationFileURI' AND a.dateAdded > $t ORDER BY a.dateAdded LIMIT 500
                """;
            cmd.Parameters.AddWithValue("$t", BrowserTime.ToFirefox(since));
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var at = BrowserTime.FromFirefox(r.GetInt64(0));
                if (at > cursor) cursor = at;
                var uri = r.IsDBNull(1) ? null : r.GetString(1);
                var path = uri is not null && Uri.TryCreate(uri, UriKind.Absolute, out var u) && u.IsFile ? u.LocalPath : uri;
                if (string.IsNullOrEmpty(path)) continue;
                events.Add(new ActivityEvent(at, ActivityKinds.Download, user, path, r.IsDBNull(2) ? null : Trim(r.GetString(2), 2000), db.Browser));
            }
        }
    }

    private static bool HasTable(SqliteConnection conn, string name)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = $n";
        cmd.Parameters.AddWithValue("$n", name);
        return cmd.ExecuteScalar() is not null;
    }

    private static void CopyShared(string source, string target)
    {
        using var src = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var dst = new FileStream(target, FileMode.Create, FileAccess.Write, FileShare.None);
        src.CopyTo(dst);
    }

    private static string? NullIfEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;
    private static string Trim(string s, int max) => s.Length <= max ? s : s[..max];
}
