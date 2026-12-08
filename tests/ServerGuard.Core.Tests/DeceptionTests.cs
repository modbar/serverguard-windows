using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Deception;
using ServerGuard.Infrastructure.Security;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

internal sealed class FakeSecurityLog : ISecurityLogReader
{
    public long Latest { get; set; }
    public List<HoneyEvent> Events { get; } = [];
    public List<string> Queries { get; } = [];
    public long LatestRecordId() => Latest;
    public IEnumerable<HoneyEvent> Read(string xpath)
    {
        Queries.Add(xpath);
        return Events.Where(e => e.RecordId <= Latest);
    }
}

public class HoneyDetectionTests
{
    private static HoneyEvent Ev(long rid, int id, params (string K, string V)[] data) =>
        new(rid, id, DateTimeOffset.Parse("2026-12-08T10:00:00Z").AddSeconds(rid), data.ToDictionary(d => d.K, d => d.V, StringComparer.OrdinalIgnoreCase));

    private static readonly string[] Accounts = ["svc_sqlbackup", "adm.old"];

    [Fact]
    public void Classifies_the_attacks()
    {
        var k = HoneyDetection.Classify(Ev(1, 4769, ("ServiceName", "SVC_SQLBACKUP"), ("TargetUserName", "jdoe@CORP.LOCAL"), ("IpAddress", "::ffff:10.0.5.20"), ("Status", "0x0")), Accounts)!;
        Assert.Equal(HoneyHitKinds.Kerberoast, k.Kind);
        Assert.Equal("svc_sqlbackup", k.Account);
        Assert.Equal("10.0.5.20", k.SourceIp);
        Assert.Equal("jdoe@CORP.LOCAL", k.Requester);

        Assert.Equal(HoneyHitKinds.AsRepRoast, HoneyDetection.Classify(Ev(2, 4768, ("TargetUserName", "adm.old"), ("PreAuthType", "0"), ("Status", "0x0")), Accounts)!.Kind);
        Assert.Equal(HoneyHitKinds.LogonSuccess, HoneyDetection.Classify(Ev(3, 4768, ("TargetUserName", "adm.old"), ("PreAuthType", "2"), ("Status", "0x0")), Accounts)!.Kind);
        Assert.Equal(HoneyHitKinds.LogonAttempt, HoneyDetection.Classify(Ev(4, 4771, ("TargetUserName", "ADM.OLD"), ("IpAddress", "10.0.0.9"), ("Status", "0x18")), Accounts)!.Kind);
        Assert.Equal(HoneyHitKinds.LogonAttempt, HoneyDetection.Classify(Ev(5, 4776, ("TargetUserName", "adm.old"), ("Workstation", "PC7"), ("Status", "0xc000006a")), Accounts)!.Kind);
        Assert.Equal(HoneyHitKinds.LogonAttempt, HoneyDetection.Classify(Ev(6, 4625, ("TargetUserName", "CORP\\adm.old"), ("IpAddress", "-")), Accounts)!.Kind);
        Assert.Null(HoneyDetection.Classify(Ev(6, 4625, ("TargetUserName", "CORP\\adm.old"), ("IpAddress", "-")), Accounts)!.SourceIp);
        Assert.Null(HoneyDetection.Classify(Ev(7, 4769, ("ServiceName", "realsvc"), ("TargetUserName", "jdoe")), Accounts));
        Assert.Null(HoneyDetection.Classify(Ev(8, 4769, ("ServiceName", "svc_sqlbackup"), ("Status", "0x1b")), Accounts)); // failed request: no ticket handed out
        Assert.Null(HoneyDetection.Classify(Ev(9, 4625, ("TargetUserName", "jdoe")), Accounts));
    }

    [Fact]
    public void Queries_are_chunked_and_bounded()
    {
        var names = Enumerable.Range(1, 7).Select(i => $"decoy{i}").ToList();
        var q = HoneyDetection.Queries(names, 100, 250);
        Assert.Equal(3, q.Count); // 3 + 3 + 1
        Assert.All(q, x => Assert.Contains("EventRecordID>100 and EventRecordID<=250", x));
        Assert.Contains("Data[@Name='ServiceName']='DECOY1'", q[0]);
        Assert.Contains("timediff(@SystemTime) <= 600000", HoneyDetection.Queries(["a"], 0, 5)[0]);
        Assert.Empty(HoneyDetection.Queries([], 0, 5));
        Assert.Throws<ArgumentException>(() => HoneyDetection.Queries(["x' or '1'='1"], 0, 5));
    }

    [Fact]
    public void Parses_auditpol_csv_and_makes_strong_passwords()
    {
        const string csv = """
            Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
            DC1,System,Kerberos Authentication Service,{0CCE9242-69AE-11D9-BED3-505054503030},Success and Failure,,3
            DC1,System,Kerberos Service Ticket Operations,{0CCE9240-69AE-11D9-BED3-505054503030},Success,,1
            DC1,System,Credential Validation,{0CCE923F-69AE-11D9-BED3-505054503030},No Auditing,,0
            """;
        var v = HoneyDetection.ParseAuditPol(csv);
        Assert.Equal(3, v["Kerberos Authentication Service"]);
        Assert.Equal(1, v["Kerberos Service Ticket Operations"]);
        Assert.Equal(0, v["Credential Validation"]);
        Assert.False(v.ContainsKey("Logon"));

        var p = HoneyDetection.RandomPassword();
        Assert.Equal(64, p.Length);
        Assert.NotEqual(p, HoneyDetection.RandomPassword());
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class HoneyAccountServiceTests : IDisposable
{
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _dir = new();

    public HoneyAccountServiceTests() => JsonFile.DataDirectory = _dir.Path;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }

    private static FakeExecutor Ad() => new()
    {
        Responder = c => c.Name switch
        {
            "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DNSRoot"] = "corp.local" }),
            "New-ADUser" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = $"CN={c.Parameters["Name"]},CN=Users,DC=corp,DC=local" }),
            "Get-ADObject" when ((string)c.Parameters["LDAPFilter"]!).Contains("jdoe", StringComparison.Ordinal) =>
                FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "CN=John,DC=corp,DC=local" }),
            _ => FakeExecutor.Ok(),
        },
    };

    private (HoneyAccountService Svc, FakeExecutor Ps, FakeSecurityLog Log, DetectionStore Store, ListAuditLog Audit) Make()
    {
        var ps = Ad();
        var log = new FakeSecurityLog();
        var store = new DetectionStore();
        var audit = new ListAuditLog();
        var settings = new SecuritySettingsStore();
        var svc = new HoneyAccountService(ps, new DirectoryService(ps), log, store, new FirewallService(ps, settings, TimeProvider.System), settings,
            BitLockerServiceTests.Alerts(), audit, TimeProvider.System, NullLogger<HoneyAccountService>.Instance);
        return (svc, ps, log, store, audit);
    }

    [Fact]
    public async Task Creates_an_attractive_decoy_and_refuses_real_accounts()
    {
        var (svc, ps, _, _, _) = Make();
        var a = await svc.CreateAsync(new HoneyCreateRequest("svc_sqlbackup", "SQL Backup Service", null, "SQL 2016 backup - do not delete"), "admin", default);
        Assert.Equal("MSSQLSvc/sql-svc-sqlbackup.corp.local:1433", a.Spn);
        var newUser = Assert.Single(ps.Commands, c => c.Name == "New-ADUser");
        Assert.Equal(true, newUser.Parameters["Enabled"]);
        Assert.DoesNotContain(ps.Commands, c => c.Name is "Add-ADGroupMember" or "Add-ADPrincipalGroupMembership"); // never in a real admin group
        Assert.Contains(ps.Commands, c => c.Name == "Set-ADUser" && c.Parameters.ContainsKey("Replace"));
        Assert.Contains(ps.Commands, c => c.Name == "Set-ADAccountControl" && Equals(c.Parameters["AccountNotDelegated"], true) && Equals(c.Parameters["DoesNotRequirePreAuth"], false));
        Assert.DoesNotContain("svc_sqlbackup", newUser.Describe().Split("AccountPassword")[1].Split(' ')[1]); // password redacted in logs
        Assert.Contains("***", newUser.Describe());

        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateAsync(new HoneyCreateRequest("svc_sqlbackup", null, null, null), "admin", default));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateAsync(new HoneyCreateRequest("jdoe", null, null, null), "admin", default)); // exists in AD
        await Assert.ThrowsAsync<DirectoryValidationException>(() => svc.CreateAsync(new HoneyCreateRequest("bad name*", null, null, null), "admin", default));
    }

    [Fact]
    public async Task Watch_reports_once_per_burst_and_blocks_the_source()
    {
        var (svc, ps, log, store, audit) = Make();
        await svc.CreateAsync(new HoneyCreateRequest("adm.old", null, null, null, Kerberoast: false), "admin", default);
        Assert.Empty(await svc.PollAsync(default)); // first poll: nothing yet

        log.Latest = 120;
        for (var i = 0; i < 5; i++) // a spray: 5 wrong passwords from the same PC
            log.Events.Add(new HoneyEvent(100 + i, 4771, DateTimeOffset.UtcNow, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            { ["TargetUserName"] = "adm.old", ["IpAddress"] = "::ffff:10.0.5.20", ["Status"] = "0x18" }));
        var hits = await svc.PollAsync(default);
        Assert.Equal(5, hits.Count);
        Assert.Single(store.List(), d => d.Kind == "honey-account"); // one detection for the burst
        Assert.Single(ps.Commands, c => c.Name == "New-NetFirewallRule");
        Assert.Contains(audit.Events, e => e.Action == "honey.triggered");
        var ov = await svc.OverviewAsync(default);
        Assert.Equal(5, Assert.Single(ov.Accounts).Hits);

        var queries = log.Queries.Count;
        Assert.Empty(await svc.PollAsync(default)); // nothing new in the log: no query at all
        Assert.Equal(queries, log.Queries.Count);
        log.Latest = 130;
        Assert.Empty(await svc.PollAsync(default)); // cursor moved: the same events are not reported twice
        Assert.Contains("EventRecordID>120 and EventRecordID<=130", log.Queries[^1]);
    }

    [Fact]
    public async Task Delete_can_keep_the_account()
    {
        var (svc, ps, _, _, _) = Make();
        var a = await svc.CreateAsync(new HoneyCreateRequest("adm.old", null, null, null), "admin", default);
        await svc.DeleteAsync(a.Id, removeFromAd: false, default);
        Assert.DoesNotContain(ps.Commands, c => c.Name == "Remove-ADUser");
        Assert.Empty(svc.AccountNames());
    }
}
