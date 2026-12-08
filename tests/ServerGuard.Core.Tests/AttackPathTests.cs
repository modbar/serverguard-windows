using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.AttackPaths;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class AttackGraphTests
{
    private const string D = "S-1-5-21-1-2-3";
    private const string Dn = "DC=corp,DC=local";
    private const int GenericAll = 0xF01FF, WriteProperty = 0x20, ExtendedRight = 0x100, Self = 0x8;

    internal static AdSnapshot Lab(IReadOnlyList<(string, string)>? sessions = null)
    {
        static AdObject U(int rid, string sam, string ou = "CN=Users", int uac = 0x200, IReadOnlyList<string>? spns = null) =>
            new($"{D}-{rid}", $"CN={sam},{ou},{Dn}", sam, "user", $"{D}-{rid}", uac, 513, Spns: spns);
        static AdObject G(string sid, string name, string container, params string[] members) =>
            new(sid, $"CN={name},{container},{Dn}", name, "group", sid, Members: members.Select(m => $"CN={m},CN=Users,{Dn}").ToList());
        const string gpoDn = "CN={G1},CN=Policies,CN=System," + Dn;
        List<AdObject> objects =
        [
            new(D, Dn, Dn, "domain", D, Aces:
            [
                new($"{D}-1003", ExtendedRight, AttackGraph.GetChanges), new($"{D}-1003", ExtendedRight, AttackGraph.GetChangesAll),
                new($"{D}-1004", ExtendedRight, AttackGraph.GetChanges), // only half of DCSync
            ]),
            new($"CN=Users,{Dn}", $"CN=Users,{Dn}", "Users", "container"),
            new($"OU=Domain Controllers,{Dn}", $"OU=Domain Controllers,{Dn}", "Domain Controllers", "ou", GpLinks: [gpoDn]),
            new(gpoDn, gpoDn, "DC Hardening", "gpo", Aces: [new($"{D}-1102", WriteProperty, null)]),
            G($"{D}-512", "Domain Admins", "CN=Users", "adm1"),
            G("S-1-5-32-544", "Administrators", "CN=Builtin", "Server Admins"),
            G($"{D}-1103", "Server Admins", "CN=Users"),
            G($"{D}-1101", "IT Support", "CN=Users", "Helpdesk"),
            G($"{D}-1102", "Helpdesk", "CN=Users", "jdoe"),
            U(1001, "adm1", spns: ["HTTP/old.corp.local"]),
            U(1002, "jdoe"),
            U(1003, "backup_svc"),
            U(1004, "half_svc"),
            U(1005, "svc_sql", spns: ["MSSQLSvc/sql1.corp.local:1433"]),
            U(1006, "mary"),
            U(1007, "old_admin", uac: 0x202), // disabled
            new($"{D}-1000", $"CN=DC1,OU=Domain Controllers,{Dn}", "DC1$", "computer", $"{D}-1000", 0x82000, 516),
            new($"{D}-1201", $"CN=PC07,CN=Computers,{Dn}", "PC07$", "computer", $"{D}-1201", 0x1000, 515),
            new($"{D}-1202", $"CN=APP01,CN=Computers,{Dn}", "APP01$", "computer", $"{D}-1202", 0x81000, 515),
        ];
        return new AdSnapshot(Dn, D, "corp.local", objects.Select(o => o.Name == "IT Support" ? o with { Aces = null } : o)
          .Select(o => o.Name == "adm1" ? o with { Aces = [new($"{D}-1101", GenericAll, null)] } : o)
          .Select(o => o.Name == "Server Admins" ? o with { Aces = [new($"{D}-513", WriteProperty, AttackGraph.MemberAttr)] } : o)
          .Select(o => o.Name == "mary" ? o with { Aces = [new($"{D}-1006", Self, null)] } : o)
          .Select(o => o.Name == "old_admin" ? o with { Aces = [new($"{D}-1007", 0, null)] } : o)
          .ToList(),
            sessions ?? [("PC07", "adm1"), ("PC07", "mary")]);
    }

    [Fact]
    public void Finds_the_shortest_paths_to_tier0()
    {
        var r = AttackGraph.Analyze(Lab());

        var broad = Assert.Single(r.Exposed, e => e.Broad);
        Assert.Equal("Domain Users", broad.Name);
        Assert.Equal(EdgeKinds.AddMember, Assert.Single(broad.Path).Edge); // Domain Users can add itself to Server Admins (in Administrators)

        var helpdesk = Assert.Single(r.Exposed, e => e.Name == "Helpdesk");
        Assert.Equal(1, helpdesk.Hops); // can edit the GPO linked to the Domain Controllers OU
        Assert.Equal(EdgeKinds.GenericWrite, helpdesk.Path[0].Edge);
        Assert.Equal("DC Hardening", helpdesk.Path[0].To);

        var jdoe = Assert.Single(r.Exposed, e => e.Name == "jdoe");
        Assert.Equal(2, jdoe.Hops);
        Assert.Equal([EdgeKinds.MemberOf, EdgeKinds.GenericWrite], jdoe.Path.Select(p => p.Edge));

        Assert.Equal(1, Assert.Single(r.Exposed, e => e.Name == "IT Support").Hops); // GenericAll on adm1
        Assert.Equal(EdgeKinds.DcSync, Assert.Single(r.Exposed, e => e.Name == "backup_svc").Path[0].Edge);
        Assert.Equal(EdgeKinds.HasSession, Assert.Single(r.Exposed, e => e.Name == "PC07$").Path[0].Edge); // an admin is logged on there
        Assert.Equal(EdgeKinds.Unconstrained, Assert.Single(r.Exposed, e => e.Name == "APP01$").Path[0].Edge);

        Assert.DoesNotContain(r.Exposed, e => e.Name is "half_svc" or "svc_sql" or "mary" or "adm1" or "DC1$" or "old_admin");
        Assert.DoesNotContain(r.Exposed, e => e.Name is "Everyone" or "Authenticated Users");
        Assert.Contains("adm1", r.Tier0Names);
        Assert.Contains("DC1$", r.Tier0Names);
    }

    [Fact]
    public void Reports_findings()
    {
        var r = AttackGraph.Analyze(Lab());
        Assert.Contains(r.Findings, f => f.Kind == FindingKinds.DcSync && f.Subject == "backup_svc");
        Assert.DoesNotContain(r.Findings, f => f.Kind == FindingKinds.DcSync && f.Subject == "half_svc");
        Assert.Contains(r.Findings, f => f.Kind == FindingKinds.Tier0Session && f.Subject == "adm1" && f.Object == "PC07");
        Assert.DoesNotContain(r.Findings, f => f.Kind == FindingKinds.Tier0Session && f.Subject == "mary");
        Assert.Contains(r.Findings, f => f.Kind == FindingKinds.Unconstrained && f.Subject == "APP01");
        Assert.DoesNotContain(r.Findings, f => f.Kind == FindingKinds.Unconstrained && f.Subject == "DC1");
        Assert.Contains(r.Findings, f => f.Kind == FindingKinds.Tier0Kerberoastable && f.Subject == "adm1");

        var quiet = AttackGraph.Analyze(Lab(sessions: []));
        Assert.DoesNotContain(quiet.Exposed, e => e.Name == "PC07$");
    }

    [Fact]
    public void Ace_rights_and_dn_helpers()
    {
        var user = new AdObject("u", "CN=u," + Dn, "u", "user");
        var group = new AdObject("g", "CN=g," + Dn, "g", "group");
        Assert.Equal([EdgeKinds.GenericAll], AttackGraph.Rights(new AdAce("x", GenericAll, null), user));
        Assert.Equal([EdgeKinds.ForceChangePassword], AttackGraph.Rights(new AdAce("x", ExtendedRight, AttackGraph.ForceChangePassword), user));
        Assert.Empty(AttackGraph.Rights(new AdAce("x", ExtendedRight, AttackGraph.ForceChangePassword), group));
        Assert.Equal([EdgeKinds.AddSelf], AttackGraph.Rights(new AdAce("x", Self, AttackGraph.MemberAttr), group));
        Assert.Equal([EdgeKinds.WriteSpn], AttackGraph.Rights(new AdAce("x", WriteProperty, AttackGraph.SpnAttr), user));
        Assert.Empty(AttackGraph.Rights(new AdAce("x", WriteProperty, Guid.NewGuid()), user)); // harmless property
        Assert.Equal([EdgeKinds.WriteDacl, EdgeKinds.WriteOwner], AttackGraph.Rights(new AdAce("x", 0x40000 | 0x80000, null), user));

        Assert.Equal(@"OU=IT\, Cairo,DC=corp,DC=local", AttackGraph.ParentDn(@"CN=a,OU=IT\, Cairo,DC=corp,DC=local"));
        Assert.Null(AttackGraph.ParentDn("DC=local"));
        Assert.Equal(["cn={A},cn=policies,cn=system,DC=x", "cn={C},cn=policies,cn=system,DC=x"],
            LdapAdCollector.ParseGpLinks("[LDAP://cn={A},cn=policies,cn=system,DC=x;0][LDAP://cn={B},cn=policies,cn=system,DC=x;1][LDAP://cn={C},cn=policies,cn=system,DC=x;2]"));
        Assert.Empty(LdapAdCollector.ParseGpLinks(" "));
    }
}

internal sealed class FakeCollector(Func<AdSnapshot> make) : IAdCollector
{
    public AdSnapshot Collect(IReadOnlyList<(string Computer, string User)> sessions, CancellationToken ct) => make() with { Sessions = sessions };
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class AttackPathServiceTests : IDisposable
{
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _dir = new();

    public AttackPathServiceTests() => JsonFile.DataDirectory = _dir.Path;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }

    [Fact]
    public async Task Scan_saves_history_and_alerts_on_broad_paths()
    {
        var agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        var alerts = BitLockerServiceTests.Alerts();
        var fail = false;
        var svc = new AttackPathService(new FakeCollector(() => fail ? throw new System.Runtime.InteropServices.COMException("The server is not operational.") : AttackGraphTests.Lab()),
            agents, alerts, TimeProvider.System, NullLogger<AttackPathService>.Instance);

        var r = await svc.ScanAsync(default);
        Assert.Null(r.Error);
        Assert.Equal(1, r.BroadCount);
        Assert.True(r.ExposedCount >= 5);
        Assert.Contains(alerts.List(true), a => a.Key == "attackpaths:broad");
        Assert.Contains(alerts.List(true), a => a.Key == "attackpaths:dcsync");

        fail = true;
        var bad = await svc.ScanAsync(default);
        Assert.Equal("The server is not operational.", bad.Error);
        var ov = svc.Overview();
        Assert.Single(ov.History); // failed scans are not trend points
        Assert.Equal(bad.Error, ov.Last!.Error);
        Assert.False(ov.Running);
    }
}
