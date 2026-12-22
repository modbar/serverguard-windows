using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Security;

namespace ServerGuard.Core.Tests;

/// <summary>Who touched a ransomware decoy, from where, and how bad it is.</summary>
public class DecoyAccessTests
{
    private const string Docx = @"D:\Shares\HR\!ServerGuard-canary.docx";
    private static readonly HashSet<string> Decoys = new([Docx, @"D:\Shares\HR\!ServerGuard-canary.pdf"], StringComparer.OrdinalIgnoreCase);
    private static readonly DateTimeOffset T0 = new(2026, 12, 22, 10, 0, 0, TimeSpan.Zero);

    private static string Xml(params (string Name, string Value)[] data) =>
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System/><EventData>" +
        string.Concat(data.Select(d => $"<Data Name='{d.Name}'>{System.Security.SecurityElement.Escape(d.Value)}</Data>")) +
        "</EventData></Event>";

    private static string Share5145(string relative, string mask = "0x1", string user = "sara", string ip = "::ffff:10.147.17.21") => Xml(
        ("SubjectUserName", user), ("SubjectDomainName", "CONTOSO"), ("IpAddress", ip), ("ShareName", @"\\*\HR"),
        ("ShareLocalPath", @"\??\D:\Shares\HR"), ("RelativeTargetName", relative), ("AccessMask", mask));

    private static string Local4663(string obj, string process, string mask = "0x1") => Xml(
        ("SubjectUserName", "SYSTEM-SVC"), ("SubjectDomainName", "CONTOSO"), ("ObjectName", obj), ("AccessMask", mask), ("ProcessName", process));

    private static DecoyAccess Access(string action = "read", string source = "share", string? user = @"CONTOSO\sara", string? ip = "10.147.17.21", string? process = null) =>
        new(T0, Docx, action, source, user, ip, process);

    [Fact]
    public void Parse5145_ReadFromShare()
    {
        var a = DecoyEvents.Parse5145(Share5145("!ServerGuard-canary.docx"), T0.UtcDateTime, Decoys)!;
        Assert.Equal(Docx, a.Path, ignoreCase: true);
        Assert.Equal("read", a.Action);
        Assert.Equal("share", a.Source);
        Assert.Equal(@"CONTOSO\sara", a.User);
        Assert.Equal("10.147.17.21", a.Ip);
    }

    [Fact]
    public void Parse5145_OtherFile_Null() =>
        Assert.Null(DecoyEvents.Parse5145(Share5145(@"Payroll\2026.xlsx"), T0.UtcDateTime, Decoys));

    [Fact]
    public void Parse5145_Delete_And_MachineAccount()
    {
        var a = DecoyEvents.Parse5145(Share5145("!ServerGuard-canary.docx", "0x10080", "PC01$"), T0.UtcDateTime, Decoys)!;
        Assert.Equal("delete", a.Action);
        Assert.Null(a.User);
    }

    [Fact]
    public void Parse4663_LocalProcess()
    {
        var a = DecoyEvents.Parse4663(Local4663(Docx, @"C:\Backup\agent.exe", "0x2"), T0.UtcDateTime, Decoys, @"C:\Program Files\ServerGuard\ServerGuard.exe")!;
        Assert.Equal("local", a.Source);
        Assert.Equal("write", a.Action);
        Assert.Equal(@"C:\Backup\agent.exe", a.Process);
        Assert.Null(a.Ip);
    }

    [Fact]
    public void Parse4663_OwnProcess_Ignored() =>
        Assert.Null(DecoyEvents.Parse4663(Local4663(Docx, @"C:\Program Files\ServerGuard\ServerGuard.exe"), T0.UtcDateTime, Decoys,
            @"C:\Program Files\ServerGuard\ServerGuard.exe"));

    [Fact]
    public void Merge_BurstWithinWindow_IsOne()
    {
        var items = new[]
        {
            Access() with { At = T0 }, Access() with { At = T0.AddSeconds(1) }, Access() with { At = T0.AddSeconds(2) },
            Access("delete") with { At = T0.AddSeconds(4) },
            Access() with { At = T0.AddMinutes(5) }, // later: a new access
        };
        var merged = DecoyEvents.Merge(items, TimeSpan.FromSeconds(10));
        Assert.Equal(2, merged.Count);
        Assert.Equal("delete", merged[0].Action);
        Assert.Equal(T0, merged[0].At);
    }

    [Fact]
    public void KnownIps_MapsIpv4MappedIpv6() => Assert.True(KnownIps.Matches("::ffff:10.147.17.21", ["10.147.17.21"]));

    [Fact]
    public void KnownIps_Cidr()
    {
        Assert.True(KnownIps.Matches("10.147.17.9", ["10.147.17.0/24"]));
        Assert.False(KnownIps.Matches("203.0.113.50", ["10.147.17.0/24", "bad entry"]));
    }

    [Fact]
    public void Classify_TrustedProgram_PathAndExtIgnored()
    {
        var a = Access("delete", "local", ip: null, process: @"C:\Backup\VeeamAgent.EXE");
        Assert.Equal(DecoyVerdict.Trusted, DecoyClassifier.Classify(a, true, ["veeamagent"]).Verdict);
        Assert.Equal(DecoyVerdict.Trusted, DecoyClassifier.Classify(a, true, ["VeeamAgent.exe"]).Verdict);
    }

    [Fact]
    public void Classify_ReadKnown_IsMistakeMedium() =>
        Assert.Equal((DecoyVerdict.Mistake, DetectionSeverity.Medium), DecoyClassifier.Classify(Access(), true, []));

    [Fact]
    public void Classify_ReadUnknown_IsCritical() =>
        Assert.Equal((DecoyVerdict.Unknown, DetectionSeverity.Critical), DecoyClassifier.Classify(Access(ip: "203.0.113.50"), false, []));

    [Fact]
    public void Classify_NoUserUnknownIp_IsCritical() =>
        Assert.Equal(DecoyVerdict.Unknown, DecoyClassifier.Classify(Access(user: null, ip: "203.0.113.50"), false, []).Verdict);

    [Fact]
    public void Classify_Delete_IsChangeCritical() =>
        Assert.Equal((DecoyVerdict.Change, DetectionSeverity.Critical), DecoyClassifier.Classify(Access("delete"), true, []));

    [Fact]
    public void Classify_LocalRead_IsLocalProgramMedium() =>
        Assert.Equal((DecoyVerdict.LocalProgram, DetectionSeverity.Medium),
            DecoyClassifier.Classify(Access(source: "local", ip: null, process: @"C:\Tools\scan.exe"), true, []));

    [Fact]
    public void Alerts_KeyPerActor()
    {
        Assert.NotEqual(DecoyAlerts.Key(Access()), DecoyAlerts.Key(Access(user: @"CONTOSO\omar")));
        Assert.StartsWith("canary:" + Docx, DecoyAlerts.Key(Access()));
    }

    [Fact]
    public void Alerts_DetailNamesDeviceAndIp()
    {
        var d = DecoyAlerts.Detail(Access() with { Device = "HR-PC07" });
        Assert.Contains("HR-PC07", d);
        Assert.Contains("10.147.17.21", d);
        Assert.Contains(@"CONTOSO\sara", d);
        Assert.Contains("Decoy opened by CONTOSO\\sara", DecoyAlerts.Title(Access(), DecoyVerdict.Mistake));
        Assert.Contains("unknown IP 203.0.113.50", DecoyAlerts.Title(Access(ip: "203.0.113.50"), DecoyVerdict.Unknown));
    }
    [Fact]
    public void AccessLog_KeepsNewest200_And_FiltersByPath()
    {
        var file = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"sg-decoy-{Guid.NewGuid():N}.json");
        try
        {
            var log = new DecoyAccessLog(file);
            log.Add(Enumerable.Range(0, 250).Select(i => Access() with { At = T0.AddMinutes(i), Path = i % 2 == 0 ? Docx : "other" }));
            var again = new DecoyAccessLog(file);
            Assert.Equal(DecoyAccessLog.Keep, again.List(take: 1000).Count);
            Assert.Equal(T0.AddMinutes(249), again.List(take: 1).Single().At);
            Assert.All(again.List(Docx.ToUpperInvariant(), 20), a => Assert.Equal(Docx, a.Path));
            Assert.Equal(20, again.List(Docx).Count);
        }
        finally { System.IO.File.Delete(file); }
    }

    [Fact]
    public void ProgramName_StripsPathAndExe() => Assert.Equal("Backup", DecoyClassifier.ProgramName(@" C:\Tools\Backup.EXE "));
}
