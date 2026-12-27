using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Agent;
using ServerGuard.Core.Agents;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class AgentTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-agents-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public AgentTests() => JsonFile.DataDirectory = _dir;

    private static AgentRegistry NewRegistry() =>
        new(new SecretBox(new FakeMachineProtector()), TimeProvider.System, NullLogger<AgentRegistry>.Instance);

    [Fact]
    public void Enrollment_requires_the_key_and_issues_a_per_agent_secret()
    {
        var reg = NewRegistry();
        var key = reg.EnrollmentKey();
        Assert.Equal(key, reg.EnrollmentKey()); // stable until rotated

        Assert.Null(reg.Enroll(new EnrollRequest("WRONG-KEY", "PC01", "CORP", "Windows 11", "1.0"), "10.0.0.5"));
        var ok = reg.Enroll(new EnrollRequest(key.ToLowerInvariant(), "PC01", "CORP", "Windows 11", "1.0"), "10.0.0.5");
        Assert.NotNull(ok);

        Assert.NotNull(reg.Authenticate(ok.AgentId, ok.Secret));
        Assert.Null(reg.Authenticate(ok.AgentId, ok.Secret + "x"));
        Assert.Null(reg.Authenticate(Guid.NewGuid(), ok.Secret));

        Assert.NotEqual(key, reg.RotateEnrollmentKey());
        Assert.NotNull(reg.Authenticate(ok.AgentId, ok.Secret)); // rotation does not break enrolled agents
    }

    [Fact]
    public void Reports_update_state_and_deliver_commands_once()
    {
        var reg = NewRegistry();
        var e = reg.Enroll(new EnrollRequest(reg.EnrollmentKey(), "PC02", null, "Windows 11", "1.0"), null)!;
        var agent = reg.Authenticate(e.AgentId, e.Secret)!;

        var cmd = reg.Queue(e.AgentId, AgentCommandTypes.GpUpdate, null, "admin");
        Assert.Throws<ArgumentException>(() => reg.Queue(e.AgentId, "format-c", null, "admin"));

        var report = new AgentReport
        {
            MachineName = "PC02", Os = "Windows 11 Pro", CpuPercent = 12.5, MemoryTotalBytes = 100, MemoryUsedBytes = 50,
            Disks = [new DiskMetric("C:", 1000, 50)], Software = [new SoftwareItem("7-Zip", "24.0", "Igor Pavlov")],
        };
        var first = reg.Accept(agent, report, "10.0.0.6");
        Assert.Equal(cmd.Id, Assert.Single(first.Commands).Id);
        Assert.Empty(reg.Accept(agent, report with { Software = null }, "10.0.0.6").Commands);

        reg.Accept(agent, report with { Software = null, Results = [new CommandResult(cmd.Id, true, "done", DateTimeOffset.UtcNow)] }, null);
        var rec = reg.Get(e.AgentId)!;
        Assert.Single(rec.Software);                                   // inventory kept when not resent
        Assert.Equal("done", rec.History.Single().Result!.Output);
        var summary = reg.List().Single();
        Assert.True(summary.Online);
        Assert.Equal(95, summary.WorstDiskPercent);
        Assert.Equal(3, reg.History(e.AgentId).Count);

        // Re-enrolling the same machine replaces the old identity.
        var again = reg.Enroll(new EnrollRequest(reg.EnrollmentKey(), "pc02", null, "Windows 11", "1.0"), null)!;
        Assert.Null(reg.Authenticate(e.AgentId, e.Secret));
        Assert.Single(reg.List(), s => s.Id == again.AgentId);
    }

    [Fact]
    public void Registry_survives_restart()
    {
        var reg = NewRegistry();
        var e = reg.Enroll(new EnrollRequest(reg.EnrollmentKey(), "PC03", null, "Windows 11", "1.0"), null)!;
        var reloaded = NewRegistry();
        Assert.NotNull(reloaded.Authenticate(e.AgentId, e.Secret));
    }

    [Fact]
    public void Local_metrics_and_probes_work_on_this_machine()
    {
        var m = new MetricsCollector();
        var cpu = m.CpuPercent();
        Assert.InRange(cpu, 0, 100);
        Assert.True(MetricsCollector.Memory().Total > 0);
        Assert.NotEmpty(MetricsCollector.Disks());
        Assert.False(string.IsNullOrEmpty(MetricsCollector.OsInfo().Name));
        Assert.NotEmpty(MetricsCollector.Software());
        Assert.NotEmpty(MetricsCollector.TopProcesses());
        _ = MetricsCollector.LoggedOnUsers();
    }

    [Fact]
    public async Task Agent_status_probe_reads_defender()
    {
        var (defender, _, firewallOff) = await Probes.StatusAsync(CancellationToken.None);
        // Machines with Defender report a signature version; others return null without failing.
        if (defender is not null) Assert.False(string.IsNullOrEmpty(defender.SignatureVersion));
        if (firewallOff is not null) Assert.All(firewallOff, p => Assert.Contains(p, ProtectionMemory.Profiles));
    }

    [Fact]
    public void Syslog_lines_follow_rfc5424()
    {
        var line = Syslog.Format(Syslog.SeverityOf(Severity.Critical), "DC01", "alert", "Brute force\nfrom 1.2.3.4",
            new DateTimeOffset(2026, 11, 23, 10, 0, 0, TimeSpan.Zero));
        Assert.Equal("<130>1 2026-11-23T10:00:00.000Z DC01 ServerGuard - alert - Brute force from 1.2.3.4", line);
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch { /* best effort */ }
    }
}

[CollectionDefinition("JsonFile", DisableParallelization = true)]
public class JsonFileCollection;
