using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Files;
using ServerGuard.Infrastructure.Security;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class SecurityServicesTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-sec-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public SecurityServicesTests()
    {
        JsonFile.DataDirectory = Path.Combine(_dir, "data");
        System.IO.Directory.CreateDirectory(_dir);
    }

    [Fact]
    public void Integrity_monitor_reports_each_change_once_until_accepted()
    {
        var watched = Path.Combine(_dir, "watched");
        System.IO.Directory.CreateDirectory(watched);
        File.WriteAllText(Path.Combine(watched, "hosts"), "127.0.0.1 localhost");
        var settings = new SecuritySettingsStore();
        settings.Save(new DetectionSettings { IntegrityPaths = [watched] });
        var fim = new IntegrityService(settings, TimeProvider.System);

        Assert.Empty(fim.Check()); // first check creates the baseline
        File.WriteAllText(Path.Combine(watched, "hosts"), "6.6.6.6 bank.example.com");
        File.WriteAllText(Path.Combine(watched, "evil.ps1"), "x");

        var changes = fim.Check();
        Assert.Contains(changes, c => c.Change == "modified" && c.Path.EndsWith("hosts"));
        Assert.Contains(changes, c => c.Change == "added" && c.Path.EndsWith("evil.ps1"));
        Assert.Empty(fim.Check());                     // not repeated
        Assert.Equal(2, fim.Status().Changes.Count);   // still listed until accepted

        fim.Rebaseline();
        Assert.Empty(fim.Status().Changes);
    }

    [Fact]
    public void Firewall_never_blocks_own_addresses_or_whitelist()
    {
        var settings = new SecuritySettingsStore();
        settings.Save(new DetectionSettings { Whitelist = ["192.168.50.0/24"] });
        var fw = new FirewallService(new FakeExecutor(), settings, TimeProvider.System);

        var own = NetworkInterface.GetAllNetworkInterfaces().SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(a => a.Address).First(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !System.Net.IPAddress.IsLoopback(a));
        Assert.Throws<ArgumentException>(() => fw.CheckBlockable(own.ToString()));
        Assert.Throws<ArgumentException>(() => fw.CheckBlockable("127.0.0.1"));
        Assert.Throws<ArgumentException>(() => fw.CheckBlockable("192.168.50.7"));
        Assert.Throws<ArgumentException>(() => fw.CheckBlockable("10.0.0.0/8"));   // too broad
        Assert.Equal("203.0.113.9", fw.CheckBlockable(" 203.0.113.9 "));
        Assert.Throws<ArgumentException>(() => settings.Save(new DetectionSettings { Whitelist = ["not-an-ip"] }));
    }

    [Fact]
    public async Task Firewall_block_creates_one_rule_and_expires()
    {
        var ps = new FakeExecutor();
        var fw = new FirewallService(ps, new SecuritySettingsStore(), TimeProvider.System);
        await fw.BlockAsync("203.0.113.10", "brute force", "auto", TimeSpan.FromMilliseconds(1), "test");
        await fw.BlockAsync("203.0.113.10", "brute force again", "auto", TimeSpan.FromMilliseconds(1), "test");
        Assert.Single(ps.Commands, c => c.Name == "New-NetFirewallRule");
        Assert.Equal("SG-Block-203.0.113.10", ps.Commands[0].Parameters["Name"]);
        await Task.Delay(20);
        Assert.Equal(1, await fw.ExpireAsync());
        Assert.Empty(fw.List());
        Assert.Contains(ps.Commands, c => c.Name == "Remove-NetFirewallRule");
    }

    [Fact]
    public async Task Canary_decoys_are_deployed_and_trip_on_tampering()
    {
        var share = Path.Combine(_dir, "Sales");
        System.IO.Directory.CreateDirectory(share);
        var ps = new FakeExecutor
        {
            Responder = c => c.Name == "Get-SmbShare"
                ? FakeExecutor.Ok(new Dictionary<string, object?> { ["Name"] = "Sales", ["Path"] = share, ["Special"] = false })
                : FakeExecutor.Ok(),
        };
        using var canaries = new CanaryService(new FileServerService(ps), TimeProvider.System, NullLogger<CanaryService>.Instance);
        var trips = new List<CanaryTrip>();
        canaries.Tripped += trips.Add;

        var deployed = await canaries.DeployAsync();
        Assert.Equal(3, deployed.Count);
        Assert.All(deployed, c => Assert.True(File.GetAttributes(c.Path).HasFlag(FileAttributes.Hidden)));
        canaries.Verify();
        Assert.Empty(trips);

        // Simulate ransomware encrypting one decoy.
        var victim = deployed[0].Path;
        File.SetAttributes(victim, FileAttributes.Normal);
        File.WriteAllBytes(victim, [1, 2, 3]);
        canaries.Verify();
        await Task.Delay(300);
        Assert.Contains(trips, t => t.Canary.Path == victim);

        canaries.Remove();
        Assert.False(File.Exists(victim));
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try
        {
            foreach (var f in System.IO.Directory.EnumerateFiles(_dir, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
            System.IO.Directory.Delete(_dir, true);
        }
        catch { /* best effort */ }
    }
}
