using ServerGuard.Core.Agents;

namespace ServerGuard.Core.Tests;

/// <summary>Which agents can take the threat-response commands, and the IPs an isolated device may still reach.</summary>
public class ThreatResponseTests
{
    [Theory]
    [InlineData(null, AgentCommandTypes.Isolate, false)]
    [InlineData("", AgentCommandTypes.Isolate, false)]
    [InlineData("1.20.1", AgentCommandTypes.Isolate, false)]
    [InlineData("1.21.0", AgentCommandTypes.Isolate, true)]
    [InlineData("1.21.3-beta", AgentCommandTypes.RemoveThreats, true)]
    [InlineData("2.0.0", AgentCommandTypes.Unisolate, true)]
    [InlineData("1.0.0", AgentCommandTypes.DefenderQuickScan, true)]
    [InlineData(null, AgentCommandTypes.Restart, true)]
    public void Supports_by_version(string? version, string type, bool expected) =>
        Assert.Equal(expected, AgentFeatures.Supports(version, type));

    [Fact]
    public void New_commands_are_known() =>
        Assert.True(new[] { AgentCommandTypes.RemoveThreats, AgentCommandTypes.Isolate, AgentCommandTypes.Unisolate }.All(AgentCommandTypes.All.Contains));

    [Fact]
    public void Allow_list_keeps_only_reachable_addresses()
    {
        var list = IsolationAllowList.Build(["10.147.17.1", "127.0.0.1", "169.254.3.3", "::ffff:10.147.17.1", "fe80::1", "bad", "0.0.0.0", "::1", "192.168.191.111"]);
        Assert.Equal(["10.147.17.1", "192.168.191.111"], list);
    }

    [Fact]
    public void Allow_list_keeps_ipv6()
    {
        Assert.Equal(["fd00::10"], IsolationAllowList.Build(["fd00::10", "FD00::10"]));
    }

    [Fact]
    public void Allow_list_round_trips()
    {
        IReadOnlyList<string> ips = ["10.147.17.1", "fd00::10"];
        Assert.Equal(ips, IsolationAllowList.Decode(IsolationAllowList.Encode(ips)));
        Assert.Empty(IsolationAllowList.Decode(null));
        Assert.Empty(IsolationAllowList.Decode(" , "));
    }

    [Fact]
    public void Report_carries_isolation()
    {
        var r = new AgentReport { Isolation = new IsolationState(true, DateTimeOffset.UnixEpoch, "admin", ["10.147.17.1"]) };
        Assert.True(r.Isolation!.Isolated);
    }
}
