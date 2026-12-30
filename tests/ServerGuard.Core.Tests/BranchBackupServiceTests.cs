using System.Text.Json;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Distribution;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Software.BranchBackup;

namespace ServerGuard.Core.Tests;

/// <summary>The server side of branch backup: one set per branch + machine with a fixed home (the DP or HQ), tonight's plan, restore
/// orders with read-only access, and the alerts.</summary>
[Collection("JsonFile")]
public class BranchBackupServiceTests : DistributionPointFixture
{
    private readonly BranchBackupService _svc;

    public BranchBackupServiceTests()
    {
        _svc = new BranchBackupService(Dp, Join, Agents, Secrets, Alerts, Clock);
        _svc.Save(_svc.Settings() with { Enabled = true }, "admin");
    }

    private AgentRecord Pc127(string name, string ip = "192.168.20.12", string os = "Windows 11 Pro") => Pc(name, ip, "1.27.0", os);

    private async Task<(AgentRecord Dp, AgentRecord Client)> WithDp(string clientName = "BR1-PC-002")
    {
        var b = await Branch();
        var dp = Pc127("BR1-PC-001", "192.168.20.11");
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        Dp.ReportState(dp.Id, new DpStateReport([], 0, 800 * Gb, Clock.GetUtcNow(), null, "THUMB"));
        return (dp, Pc127(clientName));
    }

    private BackupDoneReport Ok(Guid set, Guid? snap = null) =>
        new(set, snap ?? Guid.NewGuid(), Clock.GetUtcNow(), 10, 1000, 100, 0, null, false);

    [Fact]
    public async Task Plan_Off_Null()
    {
        var (_, c) = await WithDp();
        _svc.Save(_svc.Settings() with { Enabled = false }, "admin");
        Assert.Null(_svc.PlanFor(c.Id));
    }

    [Fact]
    public async Task Plan_Server_Null()
    {
        await Branch();
        Assert.Null(_svc.PlanFor(Pc127("BR1-FS-01", os: "Windows Server 2022 Standard").Id));
    }

    [Fact]
    public async Task Plan_OldAgent_Null()
    {
        await Branch();
        Assert.Null(_svc.PlanFor(Pc("BR1-PC-009", "192.168.20.19", "1.26.0").Id));
    }

    [Fact]
    public void Plan_NotInABranch_Null()
    {
        Assert.Null(_svc.PlanFor(Pc127("HQ-PC-001", "10.0.0.5").Id));
    }

    [Fact]
    public async Task Plan_BranchWithDp_DpHome_RwTicket()
    {
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        Assert.Equal(BackupStoreKinds.Dp, p.Store.Kind);
        Assert.Equal($"https://192.168.20.11:8531/sg-dp/backup/{p.SetId:N}/", p.Store.Url);
        Assert.Equal("THUMB", p.Store.Thumbprint);
        var key = Dp.Get(Join.Branches()[0].Id)!.ProtectedTicketKey;
        Assert.True(DpTickets.Verify(Secrets.Unprotect(key)!, p.Store.Ticket, BranchBackupRules.Scope(p.SetId, write: true), Clock.GetUtcNow()));
        Assert.Equal(0, p.SpeedMbit);
        Assert.Equal(32, Convert.FromBase64String(p.Key).Length);
        Assert.Equal(2L << 30, p.MaxFileBytes);
        Assert.Contains(".iso", p.SkipExtensions);
        Assert.InRange(p.StartMinute, 0, 59);
        // Same machine, same set and key.
        Assert.Equal(p.SetId, _svc.PlanFor(c.Id)!.SetId);
        Assert.Equal(p.Key, _svc.PlanFor(c.Id)!.Key);
    }

    [Fact]
    public async Task Plan_DpHome_DpOff_SkipsTonight()
    {
        var (_, c) = await WithDp();
        Assert.NotNull(_svc.PlanFor(c.Id));
        Clock.Now += TimeSpan.FromHours(2); // the DP stopped reporting
        Report(c, "192.168.20.12", "1.27.0");
        Assert.Null(_svc.PlanFor(c.Id)); // not HQ
        Assert.Equal(BackupStoreKinds.Dp, Assert.Single(_svc.Sets()).Home);
    }

    [Fact]
    public async Task Plan_NoDp_HqHome_SpeedShared()
    {
        var b = await Branch();
        _svc.Save(_svc.Settings() with { BranchSpeedMbit = new Dictionary<Guid, int> { [b.Id] = 10 } }, "admin");
        var a = Pc127("BR1-PC-001", "192.168.20.11");
        var p1 = _svc.PlanFor(a.Id)!;
        Assert.Equal(BackupStoreKinds.Hq, p1.Store.Kind);
        Assert.Equal($"api/agent/backup/{p1.SetId:N}/", p1.Store.Url);
        Assert.Equal(10, p1.SpeedMbit);
        var c = Pc127("BR1-PC-002");
        Assert.Equal(5, _svc.PlanFor(c.Id)!.SpeedMbit);
        Assert.Equal(5, _svc.PlanFor(a.Id)!.SpeedMbit);
    }

    [Fact]
    public async Task Plan_DpAdded_NewSet_OldHome()
    {
        var b = await Branch();
        var c = Pc127("BR1-PC-002");
        var hq = _svc.PlanFor(c.Id)!;
        var dp = Pc127("BR1-PC-001", "192.168.20.11");
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        Dp.ReportState(dp.Id, new DpStateReport([], 0, 800 * Gb, Clock.GetUtcNow(), null, "THUMB"));
        var onDp = _svc.PlanFor(c.Id)!;
        Assert.NotEqual(hq.SetId, onDp.SetId);
        Assert.Equal(BackupStoreKinds.Dp, onDp.Store.Kind);
        Assert.Equal("old-home", _svc.Sets().Single(s => s.Id == hq.SetId).State);
        Assert.Contains(hq.SetId, _svc.HqSets());
        Assert.Contains(onDp.SetId, _svc.SetsForDp(dp.Id));
    }

    [Fact]
    public async Task Plan_Reenrolled_SameMachine_SameSet()
    {
        var (_, c) = await WithDp();
        var first = _svc.PlanFor(c.Id)!;
        var again = Pc127("BR1-PC-002"); // Reset and join: a new agent id, the same name
        Assert.Equal(first.SetId, _svc.PlanFor(again.Id)!.SetId);
    }

    private void ReportAs(AgentRecord rec, string name, string ip) =>
        Agents.Accept(rec, new AgentReport
        {
            MachineName = name, Domain = "CONTOSO", Os = "Windows 11 Pro", AgentVersion = "1.27.0", IpAddresses = [ip, "10.147.17.20"], LoggedOnUsers = [],
        }, "10.147.17.20");

    [Fact]
    public async Task Plan_OtherPcClaimsName_GetsNoKey()
    {
        // A local admin on one PC edits its report to carry another PC's name: the set (and its key) stay with the agent that made it.
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        var other = Pc127("BR1-PC-003", "192.168.20.13");
        ReportAs(other, "BR1-PC-002", "192.168.20.13");
        var stolen = _svc.PlanFor(other.Id);
        Assert.NotEqual(p.SetId, stolen?.SetId);
        Assert.NotEqual(p.Key, stolen?.Key);
        Assert.Null(_svc.RestoreAccessFor(other.Id, p.SetId));
        Assert.False(_svc.MayAccessHq(other.Id, p.SetId, write: false));
        Assert.False(_svc.Done(other.Id, Ok(p.SetId)));
    }

    [Fact]
    public async Task Plan_RenamedPc_SameSet()
    {
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        ReportAs(c, "BR1-PC-099", "192.168.20.12");
        Assert.Equal(p.SetId, _svc.PlanFor(c.Id)!.SetId);
    }

    [Fact]
    public async Task Evaluate_AgentRemoved_KeepsSetFor30Days()
    {
        // An admin removes a dead PC from the device list: its backups are what is needed now.
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        _svc.Done(c.Id, Ok(p.SetId));
        Agents.Remove(c.Id);
        Clock.Now += TimeSpan.FromDays(1);
        _svc.Evaluate();
        Assert.Contains(_svc.Sets(), s => s.Id == p.SetId);
        Clock.Now += TimeSpan.FromDays(30);
        _svc.Evaluate();
        Assert.DoesNotContain(_svc.Sets(), s => s.Id == p.SetId);
    }

    [Fact]
    public async Task Done_RecordsSnapshot()
    {
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        var snap = Guid.NewGuid();
        Assert.True(_svc.Done(c.Id, Ok(p.SetId, snap)));
        var view = _svc.Sets().Single();
        Assert.Equal(snap, view.Snapshots.Single().Id);
        Assert.Equal(10, view.Files);
        Assert.Equal("ok", view.State);
        Assert.Equal(snap, _svc.LatestSnapshot(p.SetId));
        // Another PC cannot report for this set.
        var other = Pc127("BR1-PC-003", "192.168.20.13");
        Assert.False(_svc.Done(other.Id, Ok(p.SetId)));
    }

    [Fact]
    public async Task Done_Full_RaisesAlert()
    {
        var (dp, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        _svc.Done(c.Id, new BackupDoneReport(p.SetId, null, Clock.GetUtcNow(), 0, 0, 0, 0, "the distribution point is full", true));
        Assert.Contains(Alerts.List(true), a => a.Key == $"backup:full:{dp.Id:N}");
        _svc.Done(c.Id, Ok(p.SetId));
        Assert.DoesNotContain(Alerts.List(true), a => a.Key == $"backup:full:{dp.Id:N}");
    }

    [Fact]
    public async Task Done_OneSetOk_OtherStillFull_KeepsAlert_UntilNoneFull()
    {
        var (dp, c) = await WithDp();
        var c2 = Pc127("BR1-PC-003", "192.168.20.13");
        var p = _svc.PlanFor(c.Id)!;
        var p2 = _svc.PlanFor(c2.Id)!;
        var full = (Guid set) => new BackupDoneReport(set, null, Clock.GetUtcNow(), 0, 0, 0, 0, "the distribution point is full", true);
        _svc.Done(c.Id, full(p.SetId));
        _svc.Done(c2.Id, full(p2.SetId));
        _svc.Done(c.Id, Ok(p.SetId));
        Assert.Contains(Alerts.List(true), a => a.Key == $"backup:full:{dp.Id:N}"); // the other PC is still refused
        // The other PC's next night ends with another error, not "full": no PC is refused for space any more.
        _svc.Done(c2.Id, new BackupDoneReport(p2.SetId, null, Clock.GetUtcNow(), 0, 0, 0, 0, "the PC went to sleep", false));
        Assert.DoesNotContain(Alerts.List(true), a => a.Key == $"backup:full:{dp.Id:N}");
    }

    [Fact]
    public async Task Evaluate_ThreeDaysLate_Alert_ThenCleared()
    {
        var (dp, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        _svc.Done(c.Id, Ok(p.SetId));
        Clock.Now += TimeSpan.FromDays(3.5);
        Report(c, "192.168.20.12", "1.27.0");
        _svc.Evaluate();
        Assert.Contains(Alerts.List(true), a => a.Key == $"backup:late:{p.SetId:N}");
        _svc.Done(c.Id, Ok(p.SetId));
        _svc.Evaluate();
        Assert.DoesNotContain(Alerts.List(true), a => a.Key == $"backup:late:{p.SetId:N}");
    }

    [Fact]
    public async Task Evaluate_PcOff_NoLateAlert()
    {
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        _svc.Done(c.Id, Ok(p.SetId));
        Clock.Now += TimeSpan.FromDays(4); // the PC is off: nothing to back up
        _svc.Evaluate();
        Assert.DoesNotContain(Alerts.List(true), a => a.Key.StartsWith("backup:late:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Evaluate_DropsOrphanAfter30Days()
    {
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        Clock.Now += TimeSpan.FromDays(31);
        _svc.Evaluate();
        Assert.DoesNotContain(_svc.Sets(), s => s.Id == p.SetId);
    }

    [Fact]
    public async Task Restore_OrderQueuesCommand_AndGrantsReadOnly()
    {
        var (dp, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        var snap = Guid.NewGuid();
        _svc.Done(c.Id, Ok(p.SetId, snap));
        var target = Pc127("BR1-PC-003", "192.168.20.13"); // a new PC for the lost one
        Assert.Null(_svc.RestoreAccessFor(target.Id, p.SetId));
        var cmd = _svc.OrderRestore(target.Id, p.SetId, snap, "ali", "admin");
        Assert.Equal(AgentCommandTypes.BackupRestore, cmd.Type);
        Assert.True(BackupRestoreOrder.TryParse(cmd.Argument, out var order));
        Assert.Equal(new BackupRestoreOrder(p.SetId, snap, "ali"), order);
        var access = _svc.RestoreAccessFor(target.Id, p.SetId)!;
        Assert.Equal(p.Key, access.Key);
        var key = Secrets.Unprotect(Dp.Get(Join.Branches()[0].Id)!.ProtectedTicketKey)!;
        Assert.True(DpTickets.Verify(key, access.Store.Ticket, BranchBackupRules.Scope(p.SetId, write: false), Clock.GetUtcNow()));
        Assert.False(DpTickets.Verify(key, access.Store.Ticket, BranchBackupRules.Scope(p.SetId, write: true), Clock.GetUtcNow()));
        Assert.False(_svc.Done(target.Id, Ok(p.SetId))); // an order does not make it the owner
    }

    [Fact]
    public async Task Restore_UnknownSnapshot_Refused()
    {
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        Assert.Throws<ArgumentException>(() => _svc.OrderRestore(c.Id, p.SetId, Guid.NewGuid(), null, "admin"));
    }

    [Fact]
    public async Task RestoreAccess_OtherAgent_NoOrder_Null()
    {
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        var other = Pc127("BR1-PC-003", "192.168.20.13");
        Assert.Null(_svc.RestoreAccessFor(other.Id, p.SetId));
        Assert.NotNull(_svc.RestoreAccessFor(c.Id, p.SetId)); // the owner may restore its own
        Assert.False(_svc.MayAccessHq(other.Id, p.SetId, write: false));
    }

    [Fact]
    public async Task HqAccess_OwnerWrites_OrderReads()
    {
        await Branch();
        var c = Pc127("BR1-PC-002");
        var p = _svc.PlanFor(c.Id)!;
        _svc.Done(c.Id, Ok(p.SetId, Guid.NewGuid()));
        Assert.True(_svc.MayAccessHq(c.Id, p.SetId, write: true));
        var target = Pc127("BR1-PC-003", "192.168.20.13");
        _svc.OrderRestore(target.Id, p.SetId, _svc.LatestSnapshot(p.SetId)!.Value, null, "admin");
        Assert.True(_svc.MayAccessHq(target.Id, p.SetId, write: false));
        Assert.False(_svc.MayAccessHq(target.Id, p.SetId, write: true));
    }

    [Fact]
    public async Task Delete_DropsTheSet()
    {
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        _svc.Delete(p.SetId, "admin");
        Assert.Empty(_svc.Sets());
    }

    [Fact]
    public void Settings_ShowDefaultSkipList()
    {
        // The web edits the list it is given: the defaults must be in it, or a save would drop them. A server that never saved:
        File.Delete(Infrastructure.Storage.JsonFile.PathOf("branch-backup", "sets.json"));
        var fresh = new BranchBackupService(Dp, Join, Agents, Secrets, Alerts, Clock);
        Assert.Equal([".iso", ".vhd", ".vhdx", ".tmp", ".ost"], fresh.Settings().SkipExtensions);
        _svc.Save(_svc.Settings() with { SkipExtensions = [] }, "admin");
        Assert.Empty(_svc.Settings().SkipExtensions!);
        Assert.Empty(_svc.Settings().Skip);
    }

    [Fact]
    public async Task Key_NeverInViews()
    {
        var (_, c) = await WithDp();
        var p = _svc.PlanFor(c.Id)!;
        _svc.Done(c.Id, Ok(p.SetId));
        Assert.DoesNotContain(p.Key, JsonSerializer.Serialize(_svc.Sets()));
        Assert.DoesNotContain(p.Key, JsonSerializer.Serialize(_svc.Settings()));
    }
}
