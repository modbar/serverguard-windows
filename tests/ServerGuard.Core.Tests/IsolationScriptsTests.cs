using System.Runtime.Versioning;
using ServerGuard.Agent.Security;

namespace ServerGuard.Core.Tests;

/// <summary>The firewall scripts the agent runs to cut a device off the network and put it back exactly as it was.</summary>
[SupportedOSPlatform("windows")]
public class IsolationScriptsTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 23, 9, 0, 0, TimeSpan.Zero);
    private static readonly Guid Cmd = Guid.Parse("11111111-1111-1111-1111-111111111111");

    private static IsolationSaved Saved(bool confirmed = false) => new(
        [new ProfileSetting("Domain", "True", "Block", "Allow"), new ProfileSetting("Private", "False", "NotConfigured", "NotConfigured")],
        ["RemoteDesktop-UserMode-In-TCP", "Bob's rule"], T0, "CONTOSO\\admin", ["10.147.17.1"], Cmd, confirmed);

    [Fact]
    public void Apply_blocks_everything_but_the_allow_list()
    {
        var s = IsolationScripts.Apply(["10.147.17.1", "192.168.1.10"], ["RemoteDesktop-UserMode-In-TCP"],
            @"C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe", @"C:\Program Files\ServerGuard Agent\ServerGuard.Agent.exe");
        Assert.Contains("-DefaultInboundAction Block", s);
        Assert.Contains("-DefaultOutboundAction Block", s);
        Assert.Contains("-Enabled True", s);
        Assert.Contains("'10.147.17.1'", s);
        Assert.Contains("'192.168.1.10'", s);
        Assert.Contains("zerotier-one_x64.exe", s);
        Assert.Contains("ServerGuard.Agent.exe", s);
        Assert.Contains("'ServerGuard Isolation'", s);
        Assert.Contains("Disable-NetFirewallRule", s);
        Assert.Contains("'RemoteDesktop-UserMode-In-TCP'", s);
        Assert.Contains("-PolicyStore PersistentStore", s);
    }

    [Fact]
    public void Apply_without_zerotier_skips_its_rule()
    {
        var s = IsolationScripts.Apply(["10.147.17.1"], [], null, @"C:\a\ServerGuard.Agent.exe");
        Assert.DoesNotContain("zerotier", s, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Quotes_are_escaped() => Assert.Equal("'Bob''s rule'", IsolationScripts.Quote("Bob's rule"));

    [Fact]
    public void Restore_puts_back_each_profile_and_rule()
    {
        var s = IsolationScripts.Restore(Saved());
        Assert.Contains("-Name 'Domain' -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow", s);
        Assert.Contains("-Name 'Private' -Enabled False -DefaultInboundAction NotConfigured -DefaultOutboundAction NotConfigured", s);
        Assert.Contains("Enable-NetFirewallRule", s);
        Assert.Contains("'Bob''s rule'", s);
        Assert.Contains("Remove-NetFirewallRule -PolicyStore PersistentStore -Group 'ServerGuard Isolation'", s);
    }

    [Fact]
    public void Capture_skips_core_networking_and_our_own_rules()
    {
        var s = IsolationScripts.Capture();
        Assert.Contains("@FirewallAPI.dll,-25000", s);
        Assert.Contains("ServerGuard Isolation", s);
        Assert.Contains("ConvertTo-Json", s);
    }

    [Fact]
    public void Odd_profile_values_are_refused()
    {
        var bad = Saved() with { Profiles = [new ProfileSetting("Domain; Remove-Item C:\\", "True", "Block", "Allow")] };
        Assert.Throws<ArgumentException>(() => IsolationScripts.Restore(bad));
    }

    [Fact]
    public void Isolating_again_keeps_the_original_firewall()
    {
        var again = IsolationSaved.Next(Saved(confirmed: true), null, ["10.147.17.9"], Guid.NewGuid(), "CONTOSO\\other", T0.AddHours(1));
        Assert.Equal(Saved().Profiles, again.Profiles);
        Assert.Equal(Saved().DisabledRules, again.DisabledRules);
        Assert.Equal(["10.147.17.9"], again.Allowed);
        Assert.False(again.Confirmed);
        Assert.Equal(T0.AddHours(1), again.Since);
    }

    [Fact]
    public void First_isolation_uses_the_captured_firewall()
    {
        var captured = new FirewallSnapshot([new ProfileSetting("Public", "True", "Block", "Allow")], ["A"]);
        var s = IsolationSaved.Next(null, captured, ["10.147.17.1"], Cmd, "admin", T0);
        Assert.Equal(captured.Profiles, s.Profiles);
        Assert.Equal(["A"], s.DisabledRules);
    }

    [Theory]
    [InlineData(false, 14, false)]
    [InlineData(false, 16, true)]
    [InlineData(true, 600, false)]
    public void Rolls_back_only_when_the_server_was_never_reached(bool confirmed, int minutes, bool expected) =>
        Assert.Equal(expected, Saved(confirmed).ShouldRollBack(T0.AddMinutes(minutes)));

    [Fact]
    public void Snapshot_parses_powershell_json()
    {
        const string json = """{"Profiles":[{"Name":"Domain","Enabled":"True","DefaultInbound":"NotConfigured","DefaultOutbound":"NotConfigured"}],"Rules":["X","Y"]}""";
        var s = FirewallSnapshot.Parse(json);
        Assert.Equal("Domain", s.Profiles[0].Name);
        Assert.Equal(["X", "Y"], s.Rules);
    }

    [Fact]
    public void Snapshot_parses_a_single_rule_as_a_string()
    {
        const string json = """{"Profiles":{"Name":"Domain","Enabled":"True","DefaultInbound":"Block","DefaultOutbound":"Allow"},"Rules":"X"}""";
        var s = FirewallSnapshot.Parse(json);
        Assert.Single(s.Profiles);
        Assert.Equal(["X"], s.Rules);
    }
}
