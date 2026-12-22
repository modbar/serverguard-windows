using ServerGuard.Core.Security;

namespace ServerGuard.Core.Tests;

public class DetectionTests
{
    [Theory]
    [InlineData("Ransom:Win32/WannaCrypt", "ransomware")]
    [InlineData("Trojan:Win32/Ransom.A", "ransomware")]
    [InlineData("Trojan:Win32/Emotet", "trojan")]
    [InlineData("TrojanDownloader:Win32/X", "trojan")]
    [InlineData("TrojanSpy:Win32/X", "stealer")]
    [InlineData("PWS:Win32/X", "stealer")]
    [InlineData("Backdoor:Win32/X", "backdoor")]
    [InlineData("Worm:Win32/X", "worm")]
    [InlineData("Virus:DOS/X", "virus")]
    [InlineData("Exploit:Win32/X", "exploit")]
    [InlineData("HackTool:Win32/Mimikatz", "hacktool")]
    [InlineData("PUA:Win32/X", "pua")]
    [InlineData("PUADlcEnv:Win32/X", "pua")]
    [InlineData("Adware:Win32/X", "pua")]
    [InlineData("PUABundler:Win32/BitTorrent_BundleInstaller", "pua")]
    [InlineData("PUADlManager:Win32/X", "pua")]
    [InlineData("Behavior:Win32/X", "other")]
    [InlineData("trojan:win32/x", "trojan")]
    [InlineData(null, "other")]
    [InlineData("", "other")]
    public void Defender_threat_names_map_to_a_category(string? name, string expected) => Assert.Equal(expected, ThreatCategories.Of(name));

    private static readonly DateTimeOffset T0 = new(2026, 11, 23, 10, 0, 0, TimeSpan.Zero);
    private static ThreatDetector Detector(DetectionSettings? s = null) => new(() => s ?? new DetectionSettings());
    private static long _rid;

    private static SecEvent Fail(int sec, string user, string ip = "10.0.0.66", int id = 4625) =>
        new(++_rid, id, T0.AddSeconds(sec), TargetUser: user, SourceIp: ip);

    [Fact]
    public void Brute_force_fires_once_per_window_and_suggests_block()
    {
        var d = Detector();
        var events = Enumerable.Range(0, 25).Select(i => Fail(i * 5, "administrator")).ToList();
        var found = d.Process(events);
        var brute = Assert.Single(found);
        Assert.Equal("brute-force", brute.Kind);
        Assert.Equal("10.0.0.66", brute.SourceIp);
        Assert.True(brute.BlockSuggested);
    }

    [Fact]
    public void Below_threshold_is_quiet()
    {
        Assert.Empty(Detector().Process(Enumerable.Range(0, 9).Select(i => Fail(i * 10, "bob"))));
    }

    [Fact]
    public void Password_spray_across_many_users_is_critical()
    {
        var found = Detector().Process(Enumerable.Range(0, 9).Select(i => Fail(i * 20, $"user{i}", "::ffff:192.168.1.50", 4771)));
        var spray = Assert.Single(found);
        Assert.Equal("password-spray", spray.Kind);
        Assert.Equal(DetectionSeverity.Critical, spray.Severity);
        Assert.Equal("192.168.1.50", spray.SourceIp);
    }

    [Fact]
    public void Whitelisted_sources_are_reported_but_not_blocked()
    {
        var s = new DetectionSettings { Whitelist = ["10.0.0.0/24"] };
        var found = Detector(s).Process(Enumerable.Range(0, 12).Select(i => Fail(i, "svc")));
        Assert.False(Assert.Single(found).BlockSuggested);
        Assert.True(ThreatDetector.IsWhitelisted("10.0.0.9", ["10.0.0.9"]));
        Assert.False(ThreatDetector.IsWhitelisted("10.0.1.9", ["10.0.0.0/24"]));
    }

    [Fact]
    public void Kerberoasting_needs_many_rc4_service_tickets()
    {
        var events = Enumerable.Range(0, 6).Select(i => new SecEvent(++_rid, 4769, T0.AddSeconds(i), TargetUser: "eve@CORP",
            ServiceName: $"svc_sql{i}", TicketEncryption: "0x17", SourceIp: "10.0.0.8")).ToList();
        events.Add(new SecEvent(++_rid, 4769, T0, TargetUser: "eve@CORP", ServiceName: "DC01$", TicketEncryption: "0x17"));
        Assert.Equal("kerberoasting", Assert.Single(Detector().Process(events)).Kind);
        // AES tickets are normal.
        Assert.Empty(Detector().Process(events.Select(e => e with { TicketEncryption = "0x12" })));
    }

    [Fact]
    public void Privileged_group_changes_and_log_clearing_are_critical()
    {
        var found = Detector().Process([
            new SecEvent(++_rid, 4728, T0, TargetUser: "mallory", SubjectUser: "helpdesk1", TargetSid: "S-1-5-21-1-2-3-512", GroupName: "Domain Admins"),
            new SecEvent(++_rid, 4732, T0, TargetUser: "x", TargetSid: "S-1-5-21-1-2-3-1105", GroupName: "Sales"),
            new SecEvent(++_rid, 1102, T0, SubjectUser: "attacker"),
        ]);
        Assert.Equal(["privileged-group-change", "log-cleared"], found.Select(f => f.Kind));
        Assert.All(found, f => Assert.Equal(DetectionSeverity.Critical, f.Severity));
        Assert.Equal("Administrators", ThreatDetector.PrivilegedGroup("S-1-5-32-544"));
    }

    [Fact]
    public void Ip_normalization()
    {
        Assert.Null(ThreatDetector.NormalizeIp("-"));
        Assert.Null(ThreatDetector.NormalizeIp("::1"));
        Assert.Equal("10.1.2.3", ThreatDetector.NormalizeIp("::ffff:10.1.2.3"));
    }
}
