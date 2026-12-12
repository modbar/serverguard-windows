using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Agent.Updates;
using ServerGuard.Core.Operations;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Operations.Updates;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class WuApprovalTests
{
    [Theory]
    [InlineData("KB5034441", "KB5034441")]
    [InlineData(" kb5034441 ", "KB5034441")]
    [InlineData("5034441", "KB5034441")]
    [InlineData("KB2267602", "KB2267602")]
    public void Normalizes_kb(string input, string expected) => Assert.Equal(expected, UpdateKb.Normalize(input));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("KB")]
    [InlineData("KB12")]
    [InlineData("KB123456789")]
    [InlineData("KB5034441'); Remove-Item C:\\ -Recurse #")]
    [InlineData("KB50 34441")]
    public void Rejects_bad_kb(string? input) => Assert.Throws<ArgumentException>(() => UpdateKb.Normalize(input));

    [Fact]
    public void Catalog_counts_devices_and_keeps_approved_without_devices()
    {
        var states = new[]
        {
            new DeviceUpdateState { Machine = "PC1", Updates = [new("2026-12 Cumulative Update", "KB5050001", "Critical"), new("No KB", null, null)] },
            new DeviceUpdateState { Machine = "PC2", Updates = [new("2026-12 Cumulative Update", "KB5050001", "Critical"), new(".NET update", "KB5050002", null)] },
        };
        var approvals = new List<UpdateApproval>
        {
            new("KB5050002", ".NET update", "it.admin", DateTimeOffset.UnixEpoch),
            new("KB4000000", "Old one", "it.admin", DateTimeOffset.UnixEpoch),
        };
        var c = UpdatesService.Catalog(states, approvals);
        Assert.Equal(["KB5050001", "KB5050002", "KB4000000"], c.Select(x => x.Kb));
        Assert.Equal((2, false, "Critical"), (c[0].Devices, c[0].Approved, c[0].Severity));
        Assert.Equal((1, true, "it.admin"), (c[1].Devices, c[1].Approved, c[1].ApprovedBy));
        Assert.Equal((0, true, "Old one"), (c[2].Devices, c[2].Approved, c[2].Title));
    }

    [Fact]
    public void Agent_installs_only_approved_pending_and_waits_after_a_try()
    {
        var now = new DateTimeOffset(2026, 12, 12, 10, 0, 0, TimeSpan.Zero);
        List<PendingUpdate> pending = [new("CU", "KB5050001", "Critical"), new(".NET", "KB5050002", null), new("No KB", null, null)];
        Assert.Equal(["KB5050001"], WindowsUpdater.ToInstall(pending, ["kb5050001", "KB4000000"], new Dictionary<string, DateTimeOffset>(), now));
        Assert.Empty(WindowsUpdater.ToInstall(pending, [], new Dictionary<string, DateTimeOffset>(), now));
        Assert.Empty(WindowsUpdater.ToInstall(null, ["KB5050001"], new Dictionary<string, DateTimeOffset>(), now));
        Assert.Empty(WindowsUpdater.ToInstall(pending, ["KB5050001"], new Dictionary<string, DateTimeOffset> { ["KB5050001"] = now.AddHours(-1) }, now));
        Assert.Equal(["KB5050001"], WindowsUpdater.ToInstall(pending, ["KB5050001"], new Dictionary<string, DateTimeOffset> { ["KB5050001"] = now.AddHours(-13) }, now));
        Assert.Empty(WindowsUpdater.ToInstall(pending, ["bad'kb"], new Dictionary<string, DateTimeOffset>(), now)); // invalid entries are dropped
    }

    [Fact]
    public void Install_script_filters_by_kb_and_both_scripts_bypass_the_dummy_server()
    {
        var only = WindowsUpdater.InstallScriptFor(["KB5050001", "KB5050002"]);
        Assert.Contains("$only = @('5050001','5050002')", only);
        var all = WindowsUpdater.InstallScriptFor(null);
        Assert.Contains("$only = @()", all);
        foreach (var s in new[] { only, all, WindowsUpdater.ScanScript })
        {
            Assert.Contains("http://127.0.0.1:8531", s);
            Assert.Contains("ServerSelection = 2", s);
        }
        Assert.Throws<ArgumentException>(() => WindowsUpdater.InstallScriptFor(["KB1'; evil"]));
        foreach (var s in new[] { only, all, WindowsUpdater.ScanScript })
        {
            System.Management.Automation.Language.Parser.ParseInput(s, out _, out var errors);
            Assert.Empty(errors);
        }
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class WuApprovalStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-wu-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public WuApprovalStoreTests() => JsonFile.DataDirectory = _dir;

    [Fact]
    public void Approve_is_sent_in_orders_and_revoke_removes_it()
    {
        var agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        var svc = new UpdatesService(agents, BitLockerServiceTests.Alerts(), TimeProvider.System);
        Assert.Empty(svc.Orders("PC1").Approved ?? []);
        svc.Approve("kb5050001", "CU", "it.admin");
        svc.Approve("KB5050001", "CU again", "other"); // idempotent
        Assert.Equal(["KB5050001"], svc.Orders("PC1").Approved!);
        Assert.True(Assert.Single(svc.Overview().Catalog).Approved);

        var reloaded = new UpdatesService(agents, BitLockerServiceTests.Alerts(), TimeProvider.System);
        Assert.Equal(["KB5050001"], reloaded.Orders("PC1").Approved!);
        Assert.True(reloaded.Revoke("KB5050001"));
        Assert.False(reloaded.Revoke("KB5050001"));
        Assert.Empty(reloaded.Orders("PC1").Approved ?? []);
        Assert.Throws<ArgumentException>(() => reloaded.Approve("nope", null, "x"));
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}
