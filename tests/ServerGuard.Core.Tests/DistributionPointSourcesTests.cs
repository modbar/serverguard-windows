using ServerGuard.Core.Agents;
using ServerGuard.Core.Distribution;
using ServerGuard.Core.Join;
using ServerGuard.Core.Software;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Software;
using ServerGuard.Software.Distribution;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
public class DistributionPointSourcesTests : DistributionPointFixture
{
    private AgentRecord _dp = null!;
    private AgentRecord _client = null!;
    private SoftwarePackage _held = null!;
    private SoftwarePackage _missing = null!;

    /// <summary>Branch on 192.168.20.0/24 with a working DP (.11) that holds <see cref="_held"/> but not <see cref="_missing"/>;
    /// a client at .12.</summary>
    private async Task SetUp(string clientVersion = "1.26.0", string clientIp = "192.168.20.12")
    {
        var b = await Branch();
        _dp = Pc("BR1-PC-001");
        _client = Pc("BR1-PC-002", lanIp: clientIp, version: clientVersion);
        _held = await Package("Held", 10);
        _missing = await Package("Missing", 20);
        await Dp.SetAsync(b.Id, Req(_dp.Id), "admin", default);
        Dp.ReportState(_dp.Id, new DpStateReport([_held.Sha256], 10, 800 * Gb, Clock.GetUtcNow(), null, "THUMB"));
    }

    private async Task<IReadOnlyList<AgentPackage>> For(AgentRecord a) =>
        await Dp.ApplySourcesAsync(a.Id, await Catalog.ForComputerAsync(a.MachineName, [], default), default);

    /// <summary>The DP checks in and reports again (a fresh state, the same files).</summary>
    private void DpReports(long free = 800 * Gb, string? error = null)
    {
        Report(_dp);
        Dp.ReportState(_dp.Id, new DpStateReport([_held.Sha256], 10, free, Clock.GetUtcNow(), error, "THUMB"));
    }

    private static AgentPackage Of(IReadOnlyList<AgentPackage> list, SoftwarePackage p) => Assert.Single(list, x => x.Id == p.Id);

    [Fact]
    public async Task Sources_DpHolds_GivesDpSource_WithSameSubnetHost()
    {
        await SetUp();
        var s = Assert.Single(Of(await For(_client), _held).Sources!);
        Assert.Equal($"https://192.168.20.11:8531/sg-dp/content/{_held.Sha256.ToLowerInvariant()}", s.Url);
        Assert.Equal("THUMB", s.Thumbprint);
    }

    [Fact]
    public async Task Ticket_InSource_VerifiesForThatSha()
    {
        await SetUp();
        var s = Of(await For(_client), _held).Sources![0];
        var key = Dp.SettingsFor(_dp.Id)!.TicketKey;
        Assert.True(DpTickets.Verify(key, s.Ticket, _held.Sha256, Clock.GetUtcNow().AddHours(5)));
        Assert.False(DpTickets.Verify(key, s.Ticket, _held.Sha256, Clock.GetUtcNow().AddHours(7)));
        Assert.False(DpTickets.Verify(key, s.Ticket, _missing.Sha256, Clock.GetUtcNow()));
    }

    [Fact]
    public async Task Sources_DpLacks_NotUrgent_Waits()
    {
        await SetUp();
        var list = await For(_client);
        Assert.DoesNotContain(list, x => x.Id == _missing.Id);
        Assert.Contains(_missing.Id, Dp.Waiting()["BR1-PC-002"]);
    }

    [Fact]
    public async Task Sources_DpLacks_Urgent_GivesHq()
    {
        await SetUp();
        await Catalog.SetUrgentAsync(_missing.Id, true);
        var p = Of(await For(_client), _missing);
        Assert.Null(p.Sources);
        Assert.False(Dp.Waiting().ContainsKey("BR1-PC-002"));
    }

    [Fact]
    public async Task Sources_Urgent_DpHolds_StillDpFirst()
    {
        await SetUp();
        await Catalog.SetUrgentAsync(_held.Id, true);
        Assert.Single(Of(await For(_client), _held).Sources!);
    }

    [Fact]
    public async Task Sources_DpStale_GivesHq()
    {
        await SetUp();
        Clock.Now = Clock.Now.AddMinutes(31);
        Report(_client, "192.168.20.12");
        var list = await For(_client);
        Assert.Null(Of(list, _held).Sources);
        Assert.Null(Of(list, _missing).Sources);
    }

    [Fact]
    public async Task Sources_DpFailing_GivesHq()
    {
        await SetUp();
        Dp.ReportState(_dp.Id, new DpStateReport([_held.Sha256], 10, 800 * Gb, Clock.GetUtcNow().AddMinutes(1), "network down", "THUMB"));
        var list = await For(_client);
        Assert.Null(Of(list, _held).Sources);
        Assert.Contains(list, x => x.Id == _missing.Id);
    }

    [Fact]
    public async Task Sources_ClientOutsideSubnets_GivesHq()
    {
        await SetUp(clientIp: "192.168.99.12"); // reports only another LAN and its ZeroTier IP 10.147.17.20
        var list = await For(_client);
        Assert.Null(Of(list, _held).Sources);
        Assert.Contains(list, x => x.Id == _missing.Id);
        Assert.Empty(Dp.Waiting());
    }

    [Fact]
    public async Task Sources_OldClient_Unchanged()
    {
        await SetUp(clientVersion: "1.25.0");
        var list = await For(_client);
        Assert.Null(Of(list, _held).Sources);
        Assert.Contains(list, x => x.Id == _missing.Id);
    }

    [Fact]
    public async Task Sources_Uninstall_Unchanged()
    {
        await SetUp();
        var gone = await Package("Gone", 5, action: PackageActions.Uninstall);
        var p = Of(await For(_client), gone);
        Assert.Equal(PackageActions.Uninstall, p.Action);
        Assert.Null(p.Sources);
    }

    [Fact]
    public async Task Sources_ClientIsDp_Unchanged()
    {
        await SetUp();
        var list = await For(_dp);
        Assert.Null(Of(list, _held).Sources);
        Assert.Contains(list, x => x.Id == _missing.Id);
    }

    [Fact]
    public async Task ResetKit_DpLacks_NeverWaits()
    {
        await SetUp();
        ResetKitInstaller[] kit =
        [
            new(ResetKitRoles.AnyDesk, _held.Id, "Held.msi", _held.Sha256, "msi", ""),
            new(ResetKitRoles.ZeroTier, _missing.Id, "Missing.msi", _missing.Sha256, "msi", ""),
        ];
        var r = Dp.ApplySources(_client.Id, kit);
        Assert.Equal(2, r.Count);
        Assert.Single(r[0].Sources!);
        Assert.Null(r[1].Sources);
    }

    [Fact]
    public async Task Sources_DoesNotFit_GivesHq()
    {
        await SetUp();
        DpReports(free: DpRules.FreeFloorBytes); // its drive is at the 10 GB floor: nothing more fits
        var p = Of(await For(_client), _missing);
        Assert.Null(p.Sources);
        Assert.False(Dp.Waiting().ContainsKey("BR1-PC-002"));
    }

    [Fact]
    public async Task Sources_NotOnWantedList_GivesHq()
    {
        await SetUp();
        var other = await Package("Other", 30, computers: "HQ-PC-009"); // no branch PC has it, so the DP never fetches it
        var asked = await Catalog.ForComputerAsync("HQ-PC-009", [], default);
        var list = await Dp.ApplySourcesAsync(_client.Id, asked, default);
        Assert.Null(Of(list, other).Sources);
        Assert.DoesNotContain(other.Id, Dp.Waiting()["BR1-PC-002"]);
    }

    [Fact]
    public async Task Sources_NewAssignment_WaitsAtOnce()
    {
        await SetUp();
        await For(_client); // the wanted list is computed and cached
        var added = await Package("Added", 30);
        var list = await For(_client);
        Assert.DoesNotContain(list, x => x.Id == added.Id);
        Assert.Contains(added.Id, Dp.Waiting()["BR1-PC-002"]);
    }

    [Fact]
    public async Task Sources_WaitedTooLong_GivesHq()
    {
        await SetUp();
        Assert.DoesNotContain(await For(_client), x => x.Id == _missing.Id);
        Clock.Now = Clock.Now + DistributionPointService.MaxWait + TimeSpan.FromMinutes(1);
        DpReports();
        Report(_client, "192.168.20.12");
        Assert.Null(Of(await For(_client), _missing).Sources);
    }

    [Fact]
    public async Task Sources_DpSeenButStateStale_GivesHq()
    {
        await SetUp();
        Clock.Now = Clock.Now.AddMinutes(31);
        Report(_dp); // the agent checks in, but its distribution point part has said nothing for 31 minutes
        Report(_client, "192.168.20.12");
        var list = await For(_client);
        Assert.Null(Of(list, _held).Sources);
        Assert.Null(Of(list, _missing).Sources);
    }
}
