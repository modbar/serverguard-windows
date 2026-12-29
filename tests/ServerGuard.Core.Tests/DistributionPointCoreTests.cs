using ServerGuard.Core.Distribution;

namespace ServerGuard.Core.Tests;

public class DistributionPointCoreTests
{
    private const long Gb = 1L << 30;
    private static readonly string ShaA = new('a', 64);
    private static readonly string ShaB = new('b', 64);
    private static readonly Guid Agent = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly DateTimeOffset Now = new(2026, 12, 29, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Ticket_RoundTrip_Verifies()
    {
        var key = DpTickets.NewKey();
        var t = DpTickets.Issue(key, Agent, ShaA, Now.AddHours(6));
        Assert.True(DpTickets.Verify(key, t, ShaA, Now));
        Assert.True(DpTickets.Verify(key, t, ShaA.ToUpperInvariant(), Now));
    }

    [Fact]
    public void Ticket_OtherSha_Refused()
    {
        var key = DpTickets.NewKey();
        Assert.False(DpTickets.Verify(key, DpTickets.Issue(key, Agent, ShaA, Now.AddHours(6)), ShaB, Now));
    }

    [Fact]
    public void Ticket_Expired_Refused()
    {
        var key = DpTickets.NewKey();
        var exp = Now.AddHours(6);
        Assert.False(DpTickets.Verify(key, DpTickets.Issue(key, Agent, ShaA, exp), ShaA, exp.AddSeconds(1)));
    }

    [Fact]
    public void Ticket_WrongKey_Refused() =>
        Assert.False(DpTickets.Verify(DpTickets.NewKey(), DpTickets.Issue(DpTickets.NewKey(), Agent, ShaA, Now.AddHours(6)), ShaA, Now));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("a.b")]
    [InlineData("....")]
    public void Ticket_Garbage_Refused(string? ticket) => Assert.False(DpTickets.Verify(DpTickets.NewKey(), ticket, ShaA, Now));

    [Fact]
    public void InWindow_OverMidnight()
    {
        TimeOnly s = new(22, 0), e = new(6, 0);
        Assert.True(DpRules.InWindow(new(23, 0), s, e));
        Assert.True(DpRules.InWindow(new(5, 59), s, e));
        Assert.True(DpRules.InWindow(new(22, 0), s, e));
        Assert.False(DpRules.InWindow(new(6, 0), s, e));
        Assert.False(DpRules.InWindow(new(12, 0), s, e));
        Assert.True(DpRules.InWindow(new(13, 0), new(12, 0), new(14, 0)));
        Assert.False(DpRules.InWindow(new(15, 0), new(12, 0), new(14, 0)));
    }

    [Fact]
    public void InWindow_SameStartEnd_Always() => Assert.True(DpRules.InWindow(new(12, 0), new(3, 0), new(3, 0)));

    [Fact]
    public void BusyDelay_Sequence() =>
        Assert.Equal([1, 2, 4, 8, 15, 15], Enumerable.Range(0, 6).Select(i => DpRules.BusyDelay(i).TotalMinutes));

    private static DpContentItem I(string sha, long size) => new(sha, size, DpContentKinds.Package, sha[..1]);

    [Fact]
    public void PlanSync_KeepsOrder_StopsAtQuota()
    {
        var p = DpRules.PlanSync([I(ShaA, 40), I(ShaB, 40), I(new string('c', 64), 40)], new Dictionary<string, long>(), 100, 1000 * Gb, 10 * Gb);
        Assert.Equal([ShaA, ShaB], p.Download.Select(x => x.Sha256));
        Assert.Equal([new string('c', 64)], p.DoesNotFit.Select(x => x.Sha256));
        Assert.Empty(p.Delete);
    }

    [Fact]
    public void PlanSync_DeletesUnwanted_FreesSpace()
    {
        // B (held, 60) is no longer wanted: deleting it makes room for A (60) under a 100 quota.
        var p = DpRules.PlanSync([I(ShaA, 60)], new Dictionary<string, long> { [ShaB] = 60 }, 100, 1000 * Gb, 10 * Gb);
        Assert.Equal([ShaB], p.Delete);
        Assert.Equal([ShaA], p.Download.Select(x => x.Sha256));
    }

    [Fact]
    public void PlanSync_RespectsFreeFloor()
    {
        var p = DpRules.PlanSync([I(ShaA, 6 * Gb)], new Dictionary<string, long>(), 100 * Gb, 15 * Gb, 10 * Gb);
        Assert.Empty(p.Download);
        Assert.Single(p.DoesNotFit);
    }

    [Fact]
    public void PlanSync_HeldNotDownloaded()
    {
        var p = DpRules.PlanSync([I(ShaA, 40), I(ShaB, 40)], new Dictionary<string, long> { [ShaA] = 40 }, 100, 1000 * Gb, 10 * Gb);
        Assert.Equal([ShaB], p.Download.Select(x => x.Sha256));
        Assert.Empty(p.Delete);
    }

    [Fact]
    public void Features_DistributionPointNeeds126() => Assert.Equal("1.26.0", ServerGuard.Core.Agents.AgentFeatures.MinDistributionPoint);
}
