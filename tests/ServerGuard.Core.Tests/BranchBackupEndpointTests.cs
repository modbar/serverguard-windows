using System.Text;
using System.Text.Json;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Distribution;
using ServerGuard.Software.BranchBackup;

namespace ServerGuard.Core.Tests;

/// <summary>What the branch backup endpoints call: the HQ store (owner writes, restore orders read) and the DP's settings and reports.</summary>
[Collection("JsonFile")]
public class BranchBackupEndpointTests : DistributionPointFixture
{
    private readonly BranchBackupService _svc;
    private readonly BranchBackupHqStore _hq;

    public BranchBackupEndpointTests()
    {
        _svc = new BranchBackupService(Dp, Join, Agents, Secrets, Alerts, Clock);
        _svc.Save(_svc.Settings() with { Enabled = true }, "admin");
        _svc.WireTo(Dp);
        _hq = new BranchBackupHqStore(_svc, () => 800 * Gb, Clock);
    }

    private static MemoryStream Bytes(string s) => new(Encoding.UTF8.GetBytes(s));
    private static string Id(char c) => new(c, 64);

    private static MemoryStream Envelope(Guid id, params string[] blobs) =>
        new(JsonSerializer.SerializeToUtf8Bytes(new SnapshotEnvelope(id, blobs, "cGF5bG9hZA=="), new JsonSerializerOptions(JsonSerializerDefaults.Web)));

    [Fact]
    public async Task HqStore_OwnerPuts_OtherAgentForbidden()
    {
        await Branch();
        var owner = Pc("BR1-PC-002", "192.168.20.12", "1.27.0");
        var other = Pc("BR1-PC-003", "192.168.20.13", "1.27.0");
        var set = _svc.PlanFor(owner.Id)!.SetId;
        Assert.Equal(BackupStoreResult.Created, await _hq.PutBlobAsync(owner.Id, set, Id('a'), Bytes("x"), 1, default));
        Assert.Equal(BackupStoreResult.Forbidden, await _hq.PutBlobAsync(other.Id, set, Id('b'), Bytes("x"), 1, default));
        Assert.Equal(BackupStoreResult.Forbidden, _hq.Has(other.Id, set, Id('a')));
        Assert.Equal(BackupStoreResult.Ok, _hq.Has(owner.Id, set, Id('a')));
        Assert.Equal(BackupStoreResult.NotFound, _hq.Has(owner.Id, set, Id('c')));
        var snap = Guid.NewGuid();
        Assert.Equal(BackupStoreResult.Forbidden, await _hq.PutSnapshotAsync(other.Id, set, snap, Envelope(snap, Id('a')), default));
        Assert.Equal(BackupStoreResult.Created, await _hq.PutSnapshotAsync(owner.Id, set, snap, Envelope(snap, Id('a')), default));
    }

    [Fact]
    public async Task HqStore_RestoreOrder_ReadOnly()
    {
        await Branch();
        var owner = Pc("BR1-PC-002", "192.168.20.12", "1.27.0");
        var set = _svc.PlanFor(owner.Id)!.SetId;
        await _hq.PutBlobAsync(owner.Id, set, Id('a'), Bytes("x"), 1, default);
        var snap = Guid.NewGuid();
        await _hq.PutSnapshotAsync(owner.Id, set, snap, Envelope(snap, Id('a')), default);
        _svc.Done(owner.Id, new BackupDoneReport(set, snap, Clock.GetUtcNow(), 1, 1, 1, 0, null, false));
        var target = Pc("BR1-PC-003", "192.168.20.13", "1.27.0");
        _svc.OrderRestore(target.Id, set, snap, null, "admin");

        Assert.Equal(BackupStoreResult.Ok, _hq.Has(target.Id, set, Id('a')));
        using (var s = _hq.OpenBlob(target.Id, set, Id('a'), out var r)) Assert.Equal(BackupStoreResult.Ok, r);
        Assert.Equal([snap], _hq.Snapshots(target.Id, set, out _)!.Select(x => x.Id));
        Assert.Equal(BackupStoreResult.Forbidden, await _hq.PutBlobAsync(target.Id, set, Id('b'), Bytes("x"), 1, default));
    }

    [Fact]
    public async Task HqStore_Sweep_DropsUnknownSets()
    {
        await Branch();
        var owner = Pc("BR1-PC-002", "192.168.20.12", "1.27.0");
        var set = _svc.PlanFor(owner.Id)!.SetId;
        await _hq.PutBlobAsync(owner.Id, set, Id('a'), Bytes("x"), 1, default);
        _svc.Delete(set, "admin");
        _hq.Sweep();
        Assert.Empty(_hq.Store.Sets());
    }

    [Fact]
    public async Task DpSettings_CarryBackupSets()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001", "192.168.20.11", "1.27.0");
        await Dp.SetAsync(b.Id, Req(dp.Id) with { BackupQuotaGb = 150 }, "admin", default);
        Dp.ReportState(dp.Id, new DpStateReport([], 0, 800 * Gb, Clock.GetUtcNow(), null, "THUMB"));
        var c = Pc("BR1-PC-002", "192.168.20.12", "1.27.0");
        var set = _svc.PlanFor(c.Id)!.SetId;
        var s = Dp.SettingsFor(dp.Id)!;
        Assert.Equal(150L << 30, s.BackupQuotaBytes);
        Assert.Equal([set], s.BackupSets);
        Assert.Equal(150, Dp.Status().Single().BackupQuotaGb);
    }

    [Fact]
    public async Task DpState_UpdatesSetSizes()
    {
        var b = await Branch();
        var dp = Pc("BR1-PC-001", "192.168.20.11", "1.27.0");
        await Dp.SetAsync(b.Id, Req(dp.Id), "admin", default);
        Dp.ReportState(dp.Id, new DpStateReport([], 0, 800 * Gb, Clock.GetUtcNow(), null, "THUMB"));
        var c = Pc("BR1-PC-002", "192.168.20.12", "1.27.0");
        var set = _svc.PlanFor(c.Id)!.SetId;
        Dp.ReportState(dp.Id, new DpStateReport([], 0, 800 * Gb, Clock.GetUtcNow(), null, "THUMB", [new DpBackupSetState(set, 3, 12345)]));
        Assert.Equal(12345, _svc.Sets().Single().StoreBytes);
    }

    [Fact]
    public void HqStore_OneInstance_AcrossSettingsChanges()
    {
        // One store (one lock, one byte count) for every request; quota and retention are read from the settings when used.
        var first = _hq.Store;
        _svc.Save(_svc.Settings() with { HqQuotaGb = 20, RetentionDays = 7 }, "admin");
        Assert.Same(first, _hq.Store);
    }
}
