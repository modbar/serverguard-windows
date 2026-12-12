using ServerGuard.Core.Agents;
using ServerGuard.TimeSync;

namespace ServerGuard.Core.Tests;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class TimeSyncTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 12, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Offset_is_null_without_agent_clock() => Assert.Null(TimeInfo.OffsetSeconds(null, Now));

    [Fact]
    public void Offset_is_agent_minus_received()
    {
        Assert.Equal(90, TimeInfo.OffsetSeconds(Now.AddSeconds(90), Now));
        Assert.Equal(-30, TimeInfo.OffsetSeconds(Now.AddSeconds(-30), Now));
    }

    [Fact]
    public void Agent_rejects_unknown_timezone()
    {
        Assert.True(TimeInfo.IsValidZone("Egypt Standard Time"));
        Assert.True(TimeInfo.IsValidZone("UTC"));
        Assert.False(TimeInfo.IsValidZone("Mars Standard Time"));
        Assert.False(TimeInfo.IsValidZone("Egypt Standard Time\" & calc"));
        Assert.False(TimeInfo.IsValidZone(""));
        Assert.False(TimeInfo.IsValidZone(null));
    }

    [Fact]
    public void Peers_accept_hosts_and_flags()
    {
        Assert.Equal("time.windows.com,0x9 pool.ntp.org", TimeSyncService.NormalizePeers("time.windows.com,0x9 pool.ntp.org"));
        Assert.Equal("a.example b.example", TimeSyncService.NormalizePeers("a.example, b.example"));
        Assert.Equal("192.168.1.10,0x8", TimeSyncService.NormalizePeers(" 192.168.1.10,0x8 "));
    }

    [Theory]
    [InlineData("x\" & calc")]
    [InlineData("a;b")]
    [InlineData("a b c d e f")]
    [InlineData("")]
    [InlineData("time.windows.com,0xA")]
    [InlineData("-x")]
    public void Peers_reject_injection(string value) =>
        Assert.Throws<ArgumentException>(() => TimeSyncService.NormalizePeers(value));

    [Fact]
    public void Pdc_commands_are_fixed_verbs()
    {
        var c = TimeSyncService.PdcCommands("time.windows.com,0x9 pool.ntp.org");
        Assert.Equal(["/config", "/manualpeerlist:time.windows.com,0x9 pool.ntp.org", "/syncfromflags:manual", "/reliable:yes", "/update"], c[0]);
        Assert.Equal(["/resync", "/rediscover"], c[1]);
    }

    [Fact]
    public void Device_row_flags_drift_and_wrong_zone()
    {
        var s = new TimeSyncSettings("time.windows.com,0x9", "Egypt Standard Time", 120);
        var ok = TimeSyncService.Row(Guid.Empty, "PC1", true, Now.AddSeconds(5), Now, "Egypt Standard Time", "DC1", s);
        Assert.False(ok.Drift);
        Assert.False(ok.WrongZone);
        var bad = TimeSyncService.Row(Guid.Empty, "PC2", true, Now.AddMinutes(-7), Now, "UTC", "Local CMOS Clock", s);
        Assert.True(bad.Drift);
        Assert.True(bad.WrongZone);
        var old = TimeSyncService.Row(Guid.Empty, "PC3", false, null, Now, null, null, s);
        Assert.Null(old.OffsetSeconds);
        Assert.False(old.Drift);
        Assert.False(old.WrongZone);
    }
}
