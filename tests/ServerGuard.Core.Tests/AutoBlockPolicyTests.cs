using ServerGuard.Core.Security;

namespace ServerGuard.Core.Tests;

public class AutoBlockPolicyTests
{
    [Fact]
    public void No_suggestion_means_no_block() =>
        Assert.Equal(AutoBlockAction.None, AutoBlockPolicy.Decide(false, true, false, "10.147.17.20", known: false));

    [Fact]
    public void Auto_block_off_means_no_block() =>
        Assert.Equal(AutoBlockAction.None, AutoBlockPolicy.Decide(true, false, false, "10.147.17.20", known: false));

    [Fact]
    public void Missing_ip_means_no_block() =>
        Assert.Equal(AutoBlockAction.None, AutoBlockPolicy.Decide(true, true, false, null, known: false));

    [Fact]
    public void Unknown_ip_is_blocked() =>
        Assert.Equal(AutoBlockAction.Block, AutoBlockPolicy.Decide(true, true, false, "203.0.113.9", known: false));

    [Fact]
    public void Known_device_is_held() =>
        Assert.Equal(AutoBlockAction.Hold, AutoBlockPolicy.Decide(true, true, false, "192.168.1.16", known: true));

    [Fact]
    public void Known_device_is_blocked_when_the_setting_says_so() =>
        Assert.Equal(AutoBlockAction.Block, AutoBlockPolicy.Decide(true, true, true, "192.168.1.16", known: true));

    [Fact]
    public void Held_detection_keeps_device_name()
    {
        var d = new Detection("brute-force", DetectionSeverity.High, "t", "d", DateTimeOffset.UnixEpoch, "192.168.1.16") { Held = true, Device = "PC-01" };
        Assert.True(d.Held);
        Assert.Equal("PC-01", d.Device);
    }

    [Fact]
    public void Known_devices_are_not_blocked_by_default() => Assert.False(new DetectionSettings().BlockKnownDevices);
}
