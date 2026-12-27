using ServerGuard.ChatApprovals;
using ServerGuard.Core.Security;

namespace ServerGuard.Core.Tests;

public class ThreatChatActionsTests
{
    private static string[] Codes(IEnumerable<ServerGuard.ChatApprovals.ThreatButton> b) => [.. b.Select(x => x.Code)];

    [Fact]
    public void Agent_alerts_offer_only_what_the_agent_can_do()
    {
        Assert.Equal(["rm", "scan", "iso"], Codes(ThreatChatActions.AgentButtons("1.21.0", canIsolate: true)));
        Assert.Equal(["rm", "scan"], Codes(ThreatChatActions.AgentButtons("1.21.0", canIsolate: false))); // a server: never isolated from chat
        Assert.Equal(["scan"], Codes(ThreatChatActions.AgentButtons("1.20.1", canIsolate: true))); // older agents cannot remove or isolate
        Assert.Equal(["scan"], Codes(ThreatChatActions.AgentButtons(null, canIsolate: true)));
    }

    [Fact]
    public void Servers_and_this_server_are_not_isolated_from_chat()
    {
        string[] own = ["10.147.17.1", "fe80::1%12"];
        Assert.True(ThreatChatActions.CanIsolate("Windows 11 Pro", ["10.147.17.20"], own));
        Assert.False(ThreatChatActions.CanIsolate("Windows Server 2022 Standard", ["10.147.17.5"], own));
        Assert.False(ThreatChatActions.CanIsolate("Windows 11 Pro", ["10.147.17.1"], own));
        Assert.False(ThreatChatActions.CanIsolate("Windows 11 Pro", ["fe80::1"], own));
    }

    [Fact]
    public void Decoy_alerts_isolate_one_known_device_otherwise_block_the_ip()
    {
        string[] own = ["10.147.17.1", "fe80::1%12"];
        var pc = Guid.NewGuid();
        Assert.Equal($"a:{pc}", ThreatChatActions.DecoyTarget("10.147.17.20", [(pc, "1.21.0", true)], own));
        Assert.Equal("ip:10.147.17.20", ThreatChatActions.DecoyTarget("10.147.17.20", [(pc, "1.20.1", true)], own)); // too old to isolate
        Assert.Equal("ip:10.147.17.20", ThreatChatActions.DecoyTarget("10.147.17.20", [], own));
        Assert.Equal("ip:10.147.17.20", ThreatChatActions.DecoyTarget("10.147.17.20", [(pc, "1.21.0", true), (Guid.NewGuid(), "1.21.0", true)], own)); // two devices share it: guessing could isolate the wrong one
        Assert.Null(ThreatChatActions.DecoyTarget("10.147.17.1", [], own)); // the server itself
        Assert.Null(ThreatChatActions.DecoyTarget("fe80::1", [], own));
        Assert.Null(ThreatChatActions.DecoyTarget("127.0.0.1", [], own));
        Assert.Null(ThreatChatActions.DecoyTarget(null, [], own)); // a program on the server: nothing to block
    }

    [Fact]
    public void Device_actions_need_device_rights_and_block_needs_security_rights()
    {
        var a = new ThreatChatActions(null!, null!, null!, null!);
        Assert.True(a.CanAct([Roles.DirectoryOperator], "iso"));
        Assert.False(a.CanAct([Roles.DirectoryOperator], "blk"));
        Assert.True(a.CanAct([Roles.SecurityOperator], "blk"));
        Assert.False(a.CanAct([Roles.Helpdesk], "rm"));
        Assert.True(a.CanAct([Roles.SuperAdmin], "uni"));
        Assert.False(a.CanAct([Roles.SuperAdmin], "rm; drop"));
        Assert.True(a.NeedsCode("iso") && a.NeedsCode("uni") && a.NeedsCode("blk"));
        Assert.False(a.NeedsCode("rm") || a.NeedsCode("scan"));
    }
}
