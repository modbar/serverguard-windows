using System.Runtime.Versioning;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Agent.Activity;
using ServerGuard.Core.Activity;
using ServerGuard.Infrastructure.Activity;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class ActivityParserTests
{
    [Fact]
    public void Zone_identifier_gives_the_download_source()
    {
        var z = ZoneIdentifier.Parse("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/page\r\nHostUrl=https://cdn.example.com/setup.exe\r\n");
        Assert.NotNull(z);
        Assert.Equal(3, z.ZoneId);
        Assert.Equal("https://cdn.example.com/setup.exe", z.HostUrl);
        Assert.Equal("https://example.com/page", z.ReferrerUrl);
        Assert.Null(ZoneIdentifier.Parse(""));
        Assert.Null(ZoneIdentifier.Parse("[ZoneTransfer]\r\nHostUrl=about:internet")?.HostUrl);
    }

    [Theory]
    [InlineData("11/23/2026 1:05:02 PM 0E5C PACKET  000001D5 UDP Rcv 192.168.1.20    3f1a   Q [0001   D   NOERROR] A      (3)www(6)google(3)com(0)", "192.168.1.20", "www.google.com", "A")]
    [InlineData("23/11/2026 13:05:02 0E5C PACKET  000001D5 TCP Rcv 10.0.0.7        0001   Q [0001   D   NOERROR] AAAA   (7)example(3)org(0)", "10.0.0.7", "example.org", "AAAA")]
    public void Dns_debug_log_query_lines_are_parsed(string line, string ip, string name, string type)
    {
        var q = DnsDebugLog.Parse(line);
        Assert.NotNull(q);
        Assert.Equal(ip, q.ClientIp);
        Assert.Equal(name, q.Name);
        Assert.Equal(type, q.Type);
    }

    [Fact]
    public void Dns_responses_and_infrastructure_lookups_are_ignored()
    {
        Assert.Null(DnsDebugLog.Parse("11/23/2026 1:05:02 PM 0E5C PACKET  000001D5 UDP Rcv 192.168.1.1     3f1a R Q [8081   DR  NOERROR] A      (3)www(6)google(3)com(0)"));
        Assert.Null(DnsDebugLog.Parse("11/23/2026 1:05:02 PM 0E5C PACKET  000001D5 UDP Snd 192.168.1.20    3f1a   Q [0001   D   NOERROR] A      (3)www(6)google(3)com(0)"));
        string[] internalDomains = ["corp.local", "company.com"];
        Assert.False(DnsDebugLog.IsInteresting(new("1.1.1.1", "dc01.company.com", "A"), internalDomains));
        Assert.False(DnsDebugLog.IsInteresting(new("1.1.1.1", "_ldap._tcp.dc._msdcs.company.com", "SRV"), internalDomains));
        Assert.False(DnsDebugLog.IsInteresting(new("1.1.1.1", "20.1.168.192.in-addr.arpa", "PTR"), internalDomains));
        Assert.False(DnsDebugLog.IsInteresting(new("1.1.1.1", "wpad", "A"), internalDomains));
        Assert.True(DnsDebugLog.IsInteresting(new("1.1.1.1", "www.facebook.com", "A"), internalDomains));
    }

    [Fact]
    public void Browser_timestamps_round_trip()
    {
        var t = new DateTimeOffset(2026, 11, 23, 10, 0, 0, TimeSpan.Zero);
        Assert.Equal(t, BrowserTime.FromChromium(BrowserTime.ToChromium(t)));
        Assert.Equal(t, BrowserTime.FromFirefox(BrowserTime.ToFirefox(t)));
        Assert.Equal(13_439_901_600_000_000, BrowserTime.ToChromium(t));
        Assert.True(BrowserTime.IsWebUrl("https://x.com"));
        Assert.False(BrowserTime.IsWebUrl("chrome://settings"));
        Assert.False(BrowserTime.IsWebUrl("file:///C:/a.txt"));
    }

    [Theory]
    [InlineData(@"C:\Users\a\Documents\~$Report.docx", true)]
    [InlineData(@"C:\Users\a\Downloads\setup.exe.crdownload", true)]
    [InlineData(@"C:\Users\a\Documents\A1B2C3D4", true)]
    [InlineData(@"C:\Users\a\Desktop\desktop.ini", true)]
    [InlineData(@"C:\Users\a\Documents\Report.docx", false)]
    [InlineData(@"C:\Users\a\Downloads\invoice.pdf", false)]
    public void File_noise_filter(string path, bool noise) => Assert.Equal(noise, FileNoise.IsNoise(path));

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Shortcut_target_is_read_from_a_real_lnk_file()
    {
        if (!OperatingSystem.IsWindows()) return;
        var dir = System.IO.Directory.CreateTempSubdirectory("sg-lnk-").FullName;
        try
        {
            var target = Path.Combine(dir, "Quarterly Report.xlsx");
            File.WriteAllText(target, "x");
            var lnk = Path.Combine(dir, "Quarterly Report.lnk");
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is null) return; // Windows Script Host disabled
            dynamic shell = Activator.CreateInstance(shellType)!;
            dynamic sc = shell.CreateShortcut(lnk);
            sc.TargetPath = target;
            sc.Save();

            var parsed = ShellLink.Read(File.ReadAllBytes(lnk));
            Assert.NotNull(parsed);
            Assert.Equal(target, parsed.Path, ignoreCase: true);
            Assert.False(parsed.IsDirectory);
            Assert.Null(ShellLink.Read(new byte[10]));
        }
        finally { System.IO.Directory.Delete(dir, true); }
    }

    [Fact]
    public void Share_access_event_5145_becomes_an_activity_record()
    {
        if (!OperatingSystem.IsWindows()) return;
        static string Xml(string user, string share, string rel, string mask) => $"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>5145</EventID></System><EventData>
            <Data Name="SubjectUserName">{user}</Data><Data Name="SubjectDomainName">CORP</Data><Data Name="IpAddress">::ffff:10.0.0.21</Data>
            <Data Name="ShareName">\\*\{share}</Data><Data Name="ShareLocalPath">\??\D:\Shares\{share}</Data>
            <Data Name="RelativeTargetName">{rel}</Data><Data Name="AccessMask">{mask}</Data></EventData></Event>
            """;
        var e = ServerActivityCollectors.ParseShareEvent(Xml("ahmed", "Finance", @"2026\budget.xlsx", "0x2"), DateTime.UtcNow);
        Assert.NotNull(e);
        Assert.Equal(@"CORP\ahmed", e.User);
        Assert.Equal("write", e.Detail);
        Assert.Equal("10.0.0.21", e.Ip);
        Assert.EndsWith(@"\Finance\2026\budget.xlsx", e.Target);
        Assert.Equal("delete", ServerActivityCollectors.ParseShareEvent(Xml("ahmed", "Finance", "a.docx", "0x10080"), null)!.Detail);
        Assert.Null(ServerActivityCollectors.ParseShareEvent(Xml("PC01$", "Finance", "a.docx", "0x1"), null));     // computer account
        Assert.Null(ServerActivityCollectors.ParseShareEvent(Xml("ahmed", "SYSVOL", "a.pol", "0x1"), null));       // system share
        Assert.Null(ServerActivityCollectors.ParseShareEvent(Xml("ahmed", "Finance", @"2026", "0x1"), null));      // folder
        Assert.Null(ServerActivityCollectors.ParseShareEvent(Xml("ahmed", "Finance", @"~$budget.xlsx", "0x2"), null)); // Office lock file
    }
}

[SupportedOSPlatform("windows")]
public class BrowserHistoryTests : IDisposable
{
    private readonly string _dir = System.IO.Directory.CreateTempSubdirectory("sg-browser-").FullName;

    private static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    [Fact]
    public void Chromium_visits_and_downloads_since_the_cursor()
    {
        var path = Path.Combine(_dir, "History");
        var old = BrowserTime.ToChromium(DateTimeOffset.UtcNow.AddDays(-3));
        var recent = BrowserTime.ToChromium(DateTimeOffset.UtcNow.AddMinutes(-10));
        using (var c = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)");
            Exec(c, "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)");
            Exec(c, "CREATE TABLE downloads (id INTEGER PRIMARY KEY, start_time INTEGER, target_path TEXT, total_bytes INTEGER, tab_url TEXT, referrer TEXT)");
            Exec(c, "CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT)");
            Exec(c, "INSERT INTO urls VALUES (1, 'https://news.example/a', 'News'), (2, 'chrome://settings', 'Settings'), (3, 'https://ads.example/frame', 'Ad')");
            Exec(c, $"INSERT INTO visits VALUES (1, 1, {old}, 0), (2, 1, {recent}, 1), (3, 2, {recent}, 0), (4, 3, {recent}, 3)");
            Exec(c, $"INSERT INTO downloads VALUES (1, {recent}, 'C:\\Users\\a\\Downloads\\tool.zip', 2048, 'https://site.example/dl', '')");
            Exec(c, "INSERT INTO downloads_url_chains VALUES (1, 0, 'https://site.example/go'), (1, 1, 'https://cdn.example/tool.zip')");
        }

        var (events, cursor) = BrowserHistory.Read(new BrowserDb("chrome", path, false), @"CORP\a", DateTimeOffset.UtcNow.AddDays(-1));

        var web = Assert.Single(events, e => e.Kind == ActivityKinds.Web); // old visit, chrome:// page and ad sub-frame are skipped
        Assert.Equal("https://news.example/a", web.Target);
        Assert.Equal("News", web.Detail);
        Assert.Equal(@"CORP\a", web.User);
        var dl = Assert.Single(events, e => e.Kind == ActivityKinds.Download);
        Assert.Equal(@"C:\Users\a\Downloads\tool.zip", dl.Target);
        Assert.Equal("https://cdn.example/tool.zip", dl.Detail); // final URL of the redirect chain
        Assert.Equal(2048, dl.Size);
        Assert.True(cursor > DateTimeOffset.UtcNow.AddMinutes(-11));

        var (again, _) = BrowserHistory.Read(new BrowserDb("chrome", path, false), @"CORP\a", cursor);
        Assert.Empty(again); // nothing new after the cursor
        Assert.True(File.Exists(path)); // original untouched
    }

    [Fact]
    public void Firefox_visits_and_downloads()
    {
        var path = Path.Combine(_dir, "places.sqlite");
        var recent = BrowserTime.ToFirefox(DateTimeOffset.UtcNow.AddMinutes(-5));
        using (var c = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            c.Open();
            Exec(c, "PRAGMA journal_mode=WAL");
            Exec(c, "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT)");
            Exec(c, "CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER)");
            Exec(c, "CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT)");
            Exec(c, "CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER)");
            Exec(c, "INSERT INTO moz_places VALUES (1, 'https://mail.example/inbox', 'Inbox'), (2, 'https://files.example/report.pdf', NULL)");
            Exec(c, $"INSERT INTO moz_historyvisits VALUES (1, 1, {recent})");
            Exec(c, "INSERT INTO moz_anno_attributes VALUES (1, 'downloads/destinationFileURI')");
            Exec(c, $"INSERT INTO moz_annos VALUES (1, 2, 1, 'file:///C:/Users/a/Downloads/report.pdf', {recent})");
        }

        var (events, _) = BrowserHistory.Read(new BrowserDb("firefox", path, true), "a", DateTimeOffset.UtcNow.AddHours(-1));
        Assert.Contains(events, e => e.Kind == ActivityKinds.Web && e.Target == "https://mail.example/inbox" && e.Source == "firefox");
        Assert.Contains(events, e => e.Kind == ActivityKinds.Download && e.Target == @"C:\Users\a\Downloads\report.pdf"
                                     && e.Detail == "https://files.example/report.pdf");
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}

[Collection("JsonFile")]
public class ActivityStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-activity-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public ActivityStoreTests() => JsonFile.DataDirectory = _dir;

    [Fact]
    public void Append_query_filter_and_retention()
    {
        var store = new ActivityStore(TimeProvider.System, NullLogger<ActivityStore>.Instance);
        Assert.False(store.Settings().Enabled); // off until an administrator enables it
        Assert.Equal(ActivityPolicy.Off, store.Settings().AgentPolicy());

        var now = DateTimeOffset.UtcNow;
        store.Append([
            new ActivityEvent(now.AddMinutes(-5), ActivityKinds.Web, @"CORP\sara", "https://shop.example/cart", "Cart", "edge", Machine: "PC01"),
            new ActivityEvent(now.AddMinutes(-3), ActivityKinds.Download, @"CORP\sara", @"C:\Users\sara\Downloads\a.exe", "https://x.example/a.exe", "zone", 10, "PC01"),
            new ActivityEvent(now.AddMinutes(-1), ActivityKinds.FileChange, @"CORP\omar", @"C:\Users\omar\Documents\plan.docx", "modified", "watcher", Machine: "PC02"),
            new ActivityEvent(now.AddDays(-40), ActivityKinds.Web, @"CORP\old", "https://old.example", null, "chrome", Machine: "PC09"),
            new ActivityEvent(now, "bogus-kind", "x", "y"),
        ]);

        var all = store.Query(new ActivityQuery(now.AddDays(-1), now.AddMinutes(1)));
        Assert.Equal(3, all.Count);
        Assert.Equal(ActivityKinds.FileChange, all[0].Kind); // newest first
        Assert.Single(store.Query(new ActivityQuery(now.AddDays(-1), now.AddMinutes(1), Kind: ActivityKinds.Download)));
        Assert.Equal(2, store.Query(new ActivityQuery(now.AddDays(-1), now.AddMinutes(1), User: "sara")).Count);
        Assert.Single(store.Query(new ActivityQuery(now.AddDays(-1), now.AddMinutes(1), Text: "cart")));
        Assert.Single(store.Query(new ActivityQuery(now.AddDays(-1), now.AddMinutes(1), Machine: "pc02")));
        Assert.Single(store.Query(new ActivityQuery(now.AddDays(-1), now.AddMinutes(1), Limit: 1)));

        store.Save(new ActivitySettings { Enabled = true, RetentionDays = 30 });
        Assert.Equal(1, store.ApplyRetention()); // the 40-day-old file
        Assert.Empty(store.Query(new ActivityQuery(now.AddDays(-45), now.AddDays(-35))));
        Assert.Throws<ArgumentException>(() => store.Save(new ActivitySettings { RetentionDays = 0 }));
        Assert.True(store.Settings().AgentPolicy().Any);
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        SqliteConnection.ClearAllPools();
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}
