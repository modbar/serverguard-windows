using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Distribution;
using ServerGuard.Core.Software;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Software;
using ServerGuard.Software.Distribution;

namespace ServerGuard.Core.Tests;

/// <summary>Shared set-up for the distribution point server tests: a branch on 192.168.20.0/24, agents that report a LAN IP
/// (and, like ZeroTier PCs, an overlay IP 10.147.17.x), a Software catalog with plain "all"/"computers" assignments.</summary>
public abstract class DistributionPointFixture : IDisposable
{
    protected const long Gb = 1L << 30;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-dp-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = Infrastructure.Storage.JsonFile.DataDirectory;
    protected readonly ManualClock Clock = new(new DateTimeOffset(2026, 12, 29, 9, 0, 0, TimeSpan.Zero));
    protected readonly Infrastructure.Storage.SecretBox Secrets = new(new FakeMachineProtector());
    protected readonly AgentRegistry Agents;
    protected readonly JoinService Join;
    protected readonly SoftwareCatalog Catalog;
    protected readonly Infrastructure.Monitoring.AlertService Alerts;
    protected readonly List<Guid> ResetKit = [];
    protected readonly DistributionPointService Dp;

    protected DistributionPointFixture()
    {
        Infrastructure.Storage.JsonFile.DataDirectory = _dir;
        Agents = new(Secrets, Clock, NullLogger<AgentRegistry>.Instance);
        Alerts = new(new Infrastructure.Monitoring.Notifier(new Infrastructure.Storage.SecretBox(new FakeMachineProtector()),
            NullLogger<Infrastructure.Monitoring.Notifier>.Instance), Clock, NullLogger<Infrastructure.Monitoring.AlertService>.Instance);
        var ps = new FakeExecutor
        {
            Responder = c => c.Name switch
            {
                "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DNSRoot"] = "contoso.local", ["NetBIOSName"] = "CONTOSO", ["DistinguishedName"] = "DC=contoso,DC=local" }),
                "Get-ADDomainController" => FakeExecutor.Ok(new Dictionary<string, object?> { ["HostName"] = "BRDC01.contoso.local", ["IPv4Address"] = "192.168.20.5" }),
                _ => FakeExecutor.Ok(),
            },
        };
        var domain = new Directory.DomainService(ps);
        Join = new(Secrets, new Directory.DirectoryService(ps), domain, Agents, new ResetJoinServiceTests.FakeProvisioner(), Clock,
            NullLogger<JoinService>.Instance);
        Catalog = new SoftwareCatalog(ps, new Directory.DirectoryService(ps), Clock, NullLogger<SoftwareCatalog>.Instance);
        Dp = new DistributionPointService(Join, Agents, Catalog, Secrets, () => ResetKit, ct => domain.GetDomainInfoAsync(ct), Clock);
    }

    public void Dispose()
    {
        Infrastructure.Storage.JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    protected async Task<BranchView> Branch(string prefix = "BR1", params string[] subnets) =>
        await Join.CreateBranchAsync(new BranchRequest("Branch " + prefix, prefix, null, false, false, "zerotier",
            subnets.Length == 0 ? ["192.168.20.0/24"] : subnets), default);

    protected Task<BranchView> BranchWithoutSubnets() =>
        Join.CreateBranchAsync(new BranchRequest("Branch NS", "BRN", null, false, false, "zerotier", []), default);

    protected AgentRecord Pc(string name, string lanIp = "192.168.20.11", string version = "1.26.0", string os = "Windows 11 Pro", string[]? users = null)
    {
        var e = Agents.Enroll(new EnrollRequest(Agents.EnrollmentKey(), name, "CONTOSO", os, version), "10.147.17.20")!;
        var rec = Agents.Get(e.AgentId)!;
        Report(rec, lanIp, version, users, os);
        return rec;
    }

    protected void Report(AgentRecord rec, string lanIp = "192.168.20.11", string version = "1.26.0", string[]? users = null, string os = "Windows 11 Pro") =>
        Agents.Accept(rec, new AgentReport
        {
            MachineName = rec.MachineName, Domain = "CONTOSO", Os = os, AgentVersion = version,
            IpAddresses = [lanIp, "10.147.17.20"], LoggedOnUsers = users ?? [],
            Disks = [new DiskMetric("C:", 200 * Gb, 50 * Gb), new DiskMetric("D:", 1000 * Gb, 800 * Gb)],
        }, "10.147.17.20");

    protected async Task<SoftwarePackage> Package(string name, int size, string? computers = null, string action = "install")
    {
        var p = await Catalog.CreateAsync(new NewPackage(name, "1.0", "msi", null, name, null, null), "admin", default);
        using var body = new MemoryStream(Enumerable.Repeat((byte)name[0], size).ToArray());
        p = await Catalog.StoreFileAsync(p.Id, name + ".msi", body, default);
        Catalog.Assign(new NewAssignment(p.Id, computers is null ? AssignmentTargets.All : AssignmentTargets.Computers, computers, null, action), "admin");
        return p;
    }

    protected static DpRequest Req(Guid agent, string drive = "D:") => new(agent, drive, 100, "22:00", "06:00", 20, 8531);
}

[Collection("JsonFile")]
public class DistributionPointServiceTests : DistributionPointFixture
{
    [Fact]
    public async Task Set_NoSubnets_Refused()
    {
        var b = await BranchWithoutSubnets();
        var pc = Pc("BR1-PC-001");
        await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b.Id, Req(pc.Id), "admin", default));
    }

    [Fact]
    public async Task Set_AgentOutsideSubnets_Refused()
    {
        var b = await Branch();
        var pc = Pc("HQ-PC-001", lanIp: "192.168.1.40");
        await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b.Id, Req(pc.Id), "admin", default));
    }

    [Fact]
    public async Task Set_OldAgent_Refused()
    {
        var b = await Branch();
        var pc = Pc("BR1-PC-001", version: "1.25.0");
        await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b.Id, Req(pc.Id), "admin", default));
    }

    [Fact]
    public async Task Set_DomainController_Refused()
    {
        var b = await Branch();
        var dc = Pc("BRDC01", os: "Windows Server 2022 Standard");
        await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b.Id, Req(dc.Id), "admin", default));
    }

    [Fact]
    public async Task Set_UnknownDrive_Refused()
    {
        var b = await Branch();
        var pc = Pc("BR1-PC-001");
        await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b.Id, Req(pc.Id, "F:"), "admin", default));
    }

    [Fact]
    public async Task Set_BadValues_Refused()
    {
        var b = await Branch();
        var pc = Pc("BR1-PC-001");
        await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b.Id, Req(pc.Id) with { QuotaGb = 5 }, "admin", default));
        await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b.Id, Req(pc.Id) with { Port = 80 }, "admin", default));
        await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b.Id, Req(pc.Id) with { WindowStart = "25:00" }, "admin", default));
        await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b.Id, Req(pc.Id) with { SpeedMbit = -1 }, "admin", default));
    }

    [Fact]
    public async Task Set_AgentAlreadyDpElsewhere_Refused()
    {
        var b1 = await Branch("BR1", "192.168.20.0/24");
        var b2 = await Branch("BR2", "192.168.30.0/24");
        var pc = Pc("BR1-PC-001");
        await Dp.SetAsync(b1.Id, Req(pc.Id), "admin", default);
        Report(pc, "192.168.30.11"); // the PC moved to the other branch
        var ex = await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b2.Id, Req(pc.Id), "admin", default));
        Assert.Contains("another branch", ex.Message);
    }

    [Fact]
    public async Task Set_Valid_Stored_AndSettingsFor()
    {
        var b = await Branch();
        var pc = Pc("BR1-PC-001");
        var other = Pc("BR1-PC-002", lanIp: "192.168.20.12");
        await Dp.SetAsync(b.Id, Req(pc.Id), "admin", default);
        var s = Dp.SettingsFor(pc.Id);
        Assert.NotNull(s);
        Assert.Equal(b.Id, s.BranchId);
        Assert.Equal("D:", s.Drive);
        Assert.Equal(100 * Gb, s.QuotaBytes);
        Assert.Equal(new TimeOnly(22, 0), s.WindowStart);
        Assert.Equal(new TimeOnly(6, 0), s.WindowEnd);
        Assert.Equal(8531, s.Port);
        Assert.Equal(["192.168.20.0/24"], s.Subnets);
        Assert.False(string.IsNullOrEmpty(s.TicketKey));
        Assert.Null(Dp.SettingsFor(other.Id));
        // set again (new quota): same key
        await Dp.SetAsync(b.Id, Req(pc.Id) with { QuotaGb = 200 }, "admin", default);
        Assert.Equal(s.TicketKey, Dp.SettingsFor(pc.Id)!.TicketKey);
        Assert.Equal(200 * Gb, Dp.SettingsFor(pc.Id)!.QuotaBytes);
    }

    [Fact]
    public async Task Remove_ThenSet_NewKey()
    {
        var b = await Branch();
        var pc = Pc("BR1-PC-001");
        await Dp.SetAsync(b.Id, Req(pc.Id), "admin", default);
        var key = Dp.SettingsFor(pc.Id)!.TicketKey;
        await Dp.RemoveAsync(b.Id, "admin");
        Assert.Null(Dp.SettingsFor(pc.Id));
        await Dp.SetAsync(b.Id, Req(pc.Id), "admin", default);
        Assert.NotEqual(key, Dp.SettingsFor(pc.Id)!.TicketKey);
    }

    [Fact]
    public async Task Wanted_UnionOfBranchAgents_SmallestFirst()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        Pc("BR1-PC-002", lanIp: "192.168.20.12");
        Pc("HQ-PC-001", lanIp: "192.168.1.40");
        var big = await Package("Big", 300, "BR1-PC-002");
        var small = await Package("Small", 10);
        await Package("HqOnly", 50, "HQ-PC-001");
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        var w = await Dp.WantedAsync(b.Id, default);
        Assert.Equal([small.Sha256, big.Sha256], w.Select(x => x.Sha256));
        Assert.All(w, x => Assert.Equal(DpContentKinds.Package, x.Kind));
        Assert.Equal(10, w[0].Size);
    }

    [Fact]
    public async Task Wanted_IncludesResetKit()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        var p = await Catalog.CreateAsync(new NewPackage("AnyDesk", "1.0", "exe", "--silent", "AnyDesk", null, null), "admin", default);
        using (var body = new MemoryStream([9, 9, 9]))
            p = await Catalog.StoreFileAsync(p.Id, "AnyDesk.exe", body, default);
        ResetKit.Add(p.Id);
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        Assert.Contains(await Dp.WantedAsync(b.Id, default), x => x.Sha256 == p.Sha256);
    }

    [Fact]
    public async Task Wanted_ExcludesUninstall()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        await Package("Old", 20, action: PackageActions.Uninstall);
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        Assert.Empty(await Dp.WantedAsync(b.Id, default));
    }

    [Fact]
    public async Task Wanted_NewAssignment_AtOnce_NewPc_WithinAnHour()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        await Package("ForNewPc", 10, computers: "BR1-PC-005");
        Assert.Empty(await Dp.WantedAsync(b.Id, default));
        await Package("New", 20);
        Assert.Single(await Dp.WantedAsync(b.Id, default)); // a catalog change is seen at once
        Pc("BR1-PC-005", lanIp: "192.168.20.15");
        Assert.Single(await Dp.WantedAsync(b.Id, default)); // a new PC only at the next hourly refresh
        Clock.Now = Clock.Now.AddMinutes(61);
        Assert.Equal(2, (await Dp.WantedAsync(b.Id, default)).Count);
    }

    [Fact]
    public async Task Wanted_KeepsUsersSeenThisWeek()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        var pc = Pc("BR1-PC-002", lanIp: "192.168.20.12");
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        await Package("ForUser", 10, computers: "NOBODY");
        Assert.Empty(await Dp.WantedAsync(b.Id, default));
        // seen by day through the client's own poll (users=...); signed out at night when the list is made
        await Dp.ApplySourcesAsync(pc.Id, [], default, ["CONTOSO\\sara"]);
        Clock.Now = Clock.Now.AddMinutes(61);
        Assert.Empty(await Dp.WantedAsync(b.Id, default)); // no user assignment yet: still empty, but the users are kept
        Assert.Contains("CONTOSO\\sara", Dp.RecentUsers(pc.Id));
        Clock.Now = Clock.Now.AddDays(8);
        Assert.Empty(Dp.RecentUsers(pc.Id));
    }

    [Fact]
    public async Task ReportState_CountsFailedPasses()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        var bad = new DpStateReport([], 0, 800 * Gb, Clock.GetUtcNow(), "network", "THUMB");
        Dp.ReportState(dp.Id, bad);
        Dp.ReportState(dp.Id, bad); // the same pass repeated on the next check-in
        Assert.Equal(1, Dp.Get(b.Id)!.FailedPasses);
        Dp.ReportState(dp.Id, bad with { LastSyncUtc = Clock.GetUtcNow().AddHours(1) });
        Assert.Equal(2, Dp.Get(b.Id)!.FailedPasses);
        Assert.Equal("THUMB", Dp.Get(b.Id)!.Thumbprint);
        Dp.ReportState(dp.Id, bad with { LastError = null, LastSyncUtc = Clock.GetUtcNow().AddHours(2) });
        Assert.Equal(0, Dp.Get(b.Id)!.FailedPasses);
        // a report from an agent that is no DP is ignored
        var other = Pc("BR1-PC-002", lanIp: "192.168.20.12");
        Dp.ReportState(other.Id, bad);
        Assert.Equal(0, Dp.Get(b.Id)!.FailedPasses);
    }

    private bool Open(string key) => Alerts.List(true).Any(a => a.Key == key);

    [Fact]
    public async Task Evaluate_Off24h_Raises_ThenResolves()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        Dp.Evaluate(Alerts);
        Assert.False(Open($"dp:{b.Id}:off"));
        Clock.Now = Clock.Now.AddHours(25);
        Dp.Evaluate(Alerts);
        Assert.True(Open($"dp:{b.Id}:off"));
        Report(dp);
        Dp.Evaluate(Alerts);
        Assert.False(Open($"dp:{b.Id}:off"));
    }

    [Fact]
    public async Task Evaluate_ThreeFailedPasses_Raises()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        for (var i = 0; i < 3; i++)
        {
            Dp.Evaluate(Alerts);
            Assert.False(Open($"dp:{b.Id}:sync"));
            Dp.ReportState(dp.Id, new DpStateReport([], 0, 800 * Gb, Clock.GetUtcNow().AddMinutes(i), "HQ unreachable", "THUMB"));
        }
        Dp.Evaluate(Alerts);
        Assert.True(Open($"dp:{b.Id}:sync"));
    }

    [Fact]
    public async Task Evaluate_DoesNotFit_Info()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        await Package("Huge", 2048);
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        await Dp.WantedAsync(b.Id, default);
        Dp.ReportState(dp.Id, new DpStateReport([], 0, 800 * Gb, Clock.GetUtcNow(), null, "THUMB"));
        Dp.Evaluate(Alerts);
        Assert.False(Open($"dp:{b.Id}:fit"));
        // the drive is nearly full: only 1000 bytes above the 10 GB floor
        Dp.ReportState(dp.Id, new DpStateReport([], 0, 10 * Gb + 1000, Clock.GetUtcNow().AddMinutes(1), null, "THUMB"));
        Dp.Evaluate(Alerts);
        var a = Assert.Single(Alerts.List(true), x => x.Key == $"dp:{b.Id}:fit");
        Assert.Equal(Infrastructure.Monitoring.Severity.Info, a.Severity);
        Assert.Equal("doesNotFit", Assert.Single(Dp.Status()).State);
    }

    [Fact]
    public async Task Evaluate_Removed_ResolvesAll()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        Clock.Now = Clock.Now.AddHours(25);
        Dp.Evaluate(Alerts);
        Assert.True(Open($"dp:{b.Id}:off"));
        await Dp.RemoveAsync(b.Id, "admin");
        Dp.Evaluate(Alerts);
        Assert.DoesNotContain(Alerts.List(true), x => x.Key.StartsWith("dp:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Status_ShowsChipAndFallbacks()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001");
        var p = await Package("App", 10);
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        Assert.Equal("syncing", Assert.Single(Dp.Status()).State);
        Dp.ReportState(dp.Id, new DpStateReport([p.Sha256], 10, 800 * Gb, Clock.GetUtcNow(), null, "THUMB"));
        await Dp.WantedAsync(b.Id, default);
        var v = Assert.Single(Dp.Status());
        Assert.Equal("synced", v.State);
        Assert.Equal(1, v.Held);
        Assert.Equal(1, v.Wanted);
        Assert.Equal("BR1-PC-001", v.Device);
        Dp.RecordFallback(Pc("BR1-PC-002", lanIp: "192.168.20.12").Id, new DpFallbackReport(p.Sha256, "connect"));
        Assert.Equal(1, Assert.Single(Dp.Status()).Fallbacks7d);
        Clock.Now = Clock.Now.AddHours(1);
        Assert.Equal("off", Assert.Single(Dp.Status()).State);
    }

    [Fact]
    public async Task Candidates_OnlyBranchAgents_WithDisksAndVersion()
    {
        var b = await Branch();
        Pc("BR1-PC-001");
        Pc("BR1-PC-002", lanIp: "192.168.20.12", version: "1.25.0");
        Pc("HQ-PC-001", lanIp: "192.168.1.40");
        var c = Dp.Candidates(b.Id);
        Assert.Equal(["BR1-PC-001", "BR1-PC-002"], c.Select(x => x.Machine));
        Assert.True(c[0].Supported);
        Assert.False(c[1].Supported);
        Assert.Equal("192.168.20.11", c[0].Ip);
        Assert.Equal(["C:", "D:"], c[0].Disks.Select(d => d.Name));
    }

    [Fact]
    public async Task Set_SubnetOverlapsOtherBranch_Refused()
    {
        var b = await Branch();
        await Branch("BR2", "192.168.20.128/25");
        var pc = Pc("BR1-PC-001");
        var ex = await Assert.ThrowsAsync<ArgumentException>(() => Dp.SetAsync(b.Id, Req(pc.Id), "admin", default));
        Assert.Contains("Branch BR2", ex.Message);
    }

    [Fact]
    public async Task Settings_KeyUnreadable_Throws_NotNull()
    {
        var b = await Branch();
        var pc = Pc("BR1-PC-001");
        await Dp.SetAsync(b.Id, Req(pc.Id), "admin", default);
        var file = Infrastructure.Storage.JsonFile.PathOf("distribution", "distribution-points.json");
        var list = Infrastructure.Storage.JsonFile.Load<List<DistributionPoint>>(file)!;
        list[0].ProtectedTicketKey = "not-a-sealed-key";
        Infrastructure.Storage.JsonFile.Save(file, list);
        Assert.Throws<InvalidOperationException>(() => Dp.SettingsFor(pc.Id)); // the agent must not take this for "no longer a DP"
        Assert.Null(Dp.SettingsFor(Guid.NewGuid()));
    }
}
