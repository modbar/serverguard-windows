using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;
using ServerGuard.Agent.Updates;
using ServerGuard.Core.Agents;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Core.Operations;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Operations.Updates;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class UpdateBlockTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 13, 9, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Gpo_template_and_agent_write_the_same_settings()
    {
        var gpo = GpoTemplates.Get("windows-update-block").Build(new Dictionary<string, string>());
        Assert.Equal(UpdateBlock.Settings, gpo);
        Assert.All(UpdateBlock.Settings, s => Assert.StartsWith(@"HKLM\Software\Policies\Microsoft\", s.Key));
    }

    [Fact]
    public void Blocked_needs_the_three_essential_settings()
    {
        var all = UpdateBlock.Settings.ToDictionary(s => (s.Key, s.ValueName), s => (object?)s.Value);
        Assert.Empty(UpdateBlock.Missing((k, n) => all[(k, n)]));
        Assert.True(UpdateBlock.IsBlocked([]));
        Assert.True(UpdateBlock.IsBlocked(["SetDisableUXWUAccess", "FallbackOrder"]));   // users could see updates, but nothing installs
        Assert.False(UpdateBlock.IsBlocked(["WUServer"]));
        Assert.Equal(UpdateBlock.Settings.Select(s => s.ValueName), UpdateBlock.Missing((_, _) => null));

        // A real WSUS or a manual "0" is not ServerGuard's stop.
        var wsus = new Dictionary<(string, string), object?>(all) { [(UpdateBlock.WuKey, "WUServer")] = "http://wsus.contoso.local:8530" };
        Assert.Equal(["WUServer"], UpdateBlock.Missing((k, n) => wsus[(k, n)]));
        var off = new Dictionary<(string, string), object?>(all) { [(UpdateBlock.AuKey, "NoAutoUpdate")] = 0 };
        Assert.False(UpdateBlock.IsBlocked(UpdateBlock.Missing((k, n) => off[(k, n)])));
        var str = new Dictionary<(string, string), object?>(all) { [(UpdateBlock.AuKey, "UseWUServer")] = "1" };   // wrong type
        Assert.Equal(["UseWUServer"], UpdateBlock.Missing((k, n) => str[(k, n)]));
    }

    [Fact]
    public void Agent_writes_confirms_and_takes_back_only_its_own_settings()
    {
        var path = @"Software\ServerGuardTests\" + Guid.NewGuid().ToString("N");
        try
        {
            var blocker = new UpdateBlocker(() => Registry.CurrentUser.CreateSubKey(path, writable: true));
            using var root = Registry.CurrentUser.CreateSubKey(path, writable: true);

            var (before, wroteNothing) = blocker.Enforce(null, Now);                       // older server: look, never write
            Assert.False(wroteNothing);
            Assert.Equal((false, false), (before.Blocked, before.AppliedByAgent));
            Assert.Equal(UpdateBlock.Settings.Count, before.Missing.Count);

            var (on, wrote) = blocker.Enforce(true, Now);
            Assert.True(wrote);
            Assert.Equal((true, true, 0), (on.Blocked, on.AppliedByAgent, on.Missing.Count));
            Assert.Equal(1, root.OpenSubKey(@"Software\Policies\Microsoft\Windows\WindowsUpdate\AU")!.GetValue("NoAutoUpdate"));
            Assert.Equal(UpdateBlock.DummyServer, root.OpenSubKey(@"Software\Policies\Microsoft\Windows\WindowsUpdate")!.GetValue("WUServer"));
            Assert.Equal(1, root.OpenSubKey(UpdateBlocker.MarkerKey)!.GetValue(UpdateBlocker.MarkerValue));
            Assert.False(blocker.Enforce(true, Now).Wrote);                                  // already in place: nothing written again

            // Someone hid "Check for updates" differently: the agent restores only that value (not essential, no service restart).
            root.OpenSubKey(@"Software\Policies\Microsoft\Windows\WindowsUpdate", writable: true)!.SetValue("SetDisableUXWUAccess", 0);
            var (fixedUx, restart) = blocker.Enforce(true, Now);
            Assert.False(restart);
            Assert.True(fixedUx.Blocked);
            Assert.Empty(fixedUx.Missing);

            // Turned off: values that still hold ServerGuard's setting go; one someone changed since stays.
            root.OpenSubKey(@"Software\Policies\Microsoft\Windows\WindowsUpdate", writable: true)!.SetValue("UpdateNotificationLevel", 1);
            var (off, _) = blocker.Enforce(false, Now);
            Assert.Equal((false, false), (off.Blocked, off.AppliedByAgent));
            var wu = root.OpenSubKey(@"Software\Policies\Microsoft\Windows\WindowsUpdate")!;
            Assert.Null(wu.GetValue("WUServer"));
            Assert.Equal(1, wu.GetValue("UpdateNotificationLevel"));
            Assert.Null(root.OpenSubKey(UpdateBlocker.MarkerKey)!.GetValue(UpdateBlocker.MarkerValue));
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(path, throwOnMissingSubKey: false); }
    }

    [Fact]
    public void Agent_leaves_settings_from_the_group_policy_alone()
    {
        var path = @"Software\ServerGuardTests\" + Guid.NewGuid().ToString("N");
        try
        {
            using (var root = Registry.CurrentUser.CreateSubKey(path, writable: true))
                foreach (var s in UpdateBlock.Settings)
                    root.CreateSubKey(UpdateBlocker.Sub(s.Key)).SetValue(s.ValueName, s.Value, s.Type == RegType.DWord ? RegistryValueKind.DWord : RegistryValueKind.String);
            var blocker = new UpdateBlocker(() => Registry.CurrentUser.CreateSubKey(path, writable: true));
            var (on, wrote) = blocker.Enforce(true, Now);
            Assert.Equal((true, false, false), (on.Blocked, on.AppliedByAgent, wrote));    // the policy did it: confirmed, not "applied by agent"
            var (off, _) = blocker.Enforce(false, Now);
            Assert.True(off.Blocked);                                                       // no marker: the agent never removes the policy's settings
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(path, throwOnMissingSubKey: false); }
    }

    [Fact]
    public void Confirmation_is_sent_on_change_and_every_few_hours()
    {
        var a = new UpdateBlockState(true, true, [], Now);
        Assert.True(UpdateBlocker.ShouldSend(a, null, TimeSpan.FromHours(6)));
        Assert.False(UpdateBlocker.ShouldSend(a with { CheckedUtc = Now.AddMinutes(5) }, a, TimeSpan.FromHours(6)));
        Assert.True(UpdateBlocker.ShouldSend(a with { CheckedUtc = Now.AddHours(6) }, a, TimeSpan.FromHours(6)));
        Assert.True(UpdateBlocker.ShouldSend(a with { Blocked = false, Missing = ["WUServer"] }, a, TimeSpan.FromHours(6)));
        Assert.True(UpdateBlocker.ShouldSend(a with { Error = "Access denied" }, a, TimeSpan.FromHours(6)));
    }

    [Fact]
    public void Server_status_of_a_confirmation()
    {
        Assert.Equal(BlockStatuses.Unknown, UpdatesService.ClassifyBlock(null, Now));
        Assert.Equal(BlockStatuses.Confirmed, UpdatesService.ClassifyBlock(new(true, false, [], Now.AddHours(-3)), Now));
        Assert.Equal(BlockStatuses.Stale, UpdatesService.ClassifyBlock(new(true, false, [], Now.AddHours(-25)), Now));
        Assert.Equal(BlockStatuses.NotBlocked, UpdatesService.ClassifyBlock(new(false, false, ["WUServer"], Now), Now));
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public sealed class UpdateBlockServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-wublock-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public UpdateBlockServiceTests() => JsonFile.DataDirectory = _dir;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }

    [Fact]
    public void Orders_carry_the_setting_and_reports_are_shown_and_alerted()
    {
        var agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        agents.Enroll(new EnrollRequest(agents.EnrollmentKey(), "BR-PC-01", null, "Windows 11 Pro", "1.16.0"), null);
        var alerts = BitLockerServiceTests.Alerts();
        var svc = new UpdatesService(agents, alerts, TimeProvider.System);

        Assert.False(svc.Orders("BR-PC-01").BlockUpdates);
        svc.SetBlock(true, "it.admin");
        Assert.True(svc.Orders("BR-PC-01").BlockUpdates);
        Assert.True(new UpdatesService(agents, alerts, TimeProvider.System).BlockSetting.Enabled);   // saved

        var now = DateTimeOffset.UtcNow;
        svc.Accept("BR-PC-01", new AgentUpdateReport(null, null, null, null, false, new(false, false, ["WUServer"], now, "Access is denied.")));
        var alert = Assert.Single(alerts.List(openOnly: true), a => a.Key == "update-block:BR-PC-01");
        Assert.Contains("Access is denied.", alert.Detail);
        Assert.Equal(BlockStatuses.NotBlocked, svc.Overview().Rows.Single().BlockStatus);

        svc.Accept("BR-PC-01", new AgentUpdateReport(null, null, null, null, false, new(true, true, [], now)));
        Assert.DoesNotContain(alerts.List(openOnly: true), a => a.Key == "update-block:BR-PC-01");
        var ov = svc.Overview();
        Assert.Equal((BlockStatuses.Confirmed, 1, true), (ov.Rows.Single().BlockStatus, ov.BlockConfirmed, ov.Block!.Enabled));
        Assert.True(ov.Rows.Single().Block!.AppliedByAgent);

        // A report without a confirmation (older agent) keeps the last one.
        svc.Accept("BR-PC-01", new AgentUpdateReport(0, [], now, null, false));
        Assert.Equal(BlockStatuses.Confirmed, svc.Overview().Rows.Single().BlockStatus);

        // Off: open block alerts close.
        svc.Accept("BR-PC-01", new AgentUpdateReport(null, null, null, null, false, new(false, false, ["NoAutoUpdate"], now)));
        Assert.Contains(alerts.List(openOnly: true), a => a.Key == "update-block:BR-PC-01");
        svc.SetBlock(false, "it.admin");
        Assert.DoesNotContain(alerts.List(openOnly: true), a => a.Key == "update-block:BR-PC-01");
        Assert.False(svc.Orders("BR-PC-01").BlockUpdates);
    }
}
