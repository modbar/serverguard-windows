using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Agents;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class CommandTrackingTests : IDisposable
{
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 12, 9, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-cmdtrack-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly Clock _clock = new();

    public CommandTrackingTests() => JsonFile.DataDirectory = _dir;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    private (AgentRegistry Reg, AgentRecord Agent, Guid Id) Setup()
    {
        var reg = new AgentRegistry(new SecretBox(new FakeMachineProtector()), _clock, NullLogger<AgentRegistry>.Instance);
        var e = reg.Enroll(new EnrollRequest(reg.EnrollmentKey(), "PC10", null, "Windows 11", "1.14"), null)!;
        return (reg, reg.Authenticate(e.AgentId, e.Secret)!, e.AgentId);
    }

    private static AgentReport Report => new() { MachineName = "PC10", Os = "Windows 11" };

    [Fact]
    public void A_command_goes_waiting_received_done_with_times()
    {
        var (reg, agent, id) = Setup();
        var cmd = reg.Queue(id, AgentCommandTypes.GpUpdate, null, "admin");
        Assert.Equal(CommandStatus.Waiting, reg.Commands(agent).Single().Status);
        Assert.Equal(CommandStatus.Waiting, reg.List().Single().LastCommand!.Status);

        _clock.Now = _clock.Now.AddSeconds(40);
        reg.Accept(agent, Report, null);
        var received = reg.Commands(agent).Single();
        Assert.Equal(CommandStatus.Received, received.Status);
        Assert.Equal(_clock.Now, received.DeliveredUtc);

        _clock.Now = _clock.Now.AddSeconds(5);
        Assert.Equal(1, reg.AcceptResults(agent, [new CommandResult(cmd.Id, true, "Computer Policy update has completed successfully.", _clock.Now)]));
        var done = reg.Commands(agent).Single();
        Assert.Equal(CommandStatus.Done, done.Status);
        Assert.Equal(_clock.Now, done.CompletedUtc);
        Assert.Contains("successfully", done.Output);
        Assert.Equal(CommandStatus.Done, reg.List().Single().LastCommand!.Status);
    }

    [Fact]
    public void The_first_result_wins_and_unknown_ids_are_ignored()
    {
        var (reg, agent, id) = Setup();
        var cmd = reg.Queue(id, AgentCommandTypes.Restart, null, "admin");
        reg.Accept(agent, Report, null);

        Assert.Equal(1, reg.AcceptResults(agent, [new CommandResult(cmd.Id, false, "access denied", _clock.Now), new CommandResult(Guid.NewGuid(), true, "x", _clock.Now)]));
        // The same result again with the next report (agent could not tell it was delivered) changes nothing.
        reg.Accept(agent, Report with { Results = [new CommandResult(cmd.Id, true, "later", _clock.Now)] }, null);
        var c = reg.Commands(agent).Single();
        Assert.Equal(CommandStatus.Failed, c.Status);
        Assert.Equal("access denied", c.Output);
    }

    [Fact]
    public void A_received_command_without_result_becomes_no_reply_after_the_window()
    {
        var (reg, agent, id) = Setup();
        reg.Queue(id, AgentCommandTypes.DefenderUpdate, null, "admin");
        reg.Accept(agent, Report, null);

        _clock.Now = _clock.Now.Add(CommandStatus.ReplyWindow - TimeSpan.FromMinutes(1));
        Assert.Equal(CommandStatus.Received, reg.Commands(agent).Single().Status);
        _clock.Now = _clock.Now.AddMinutes(2);
        Assert.Equal(CommandStatus.NoReply, reg.Commands(agent).Single().Status);
    }

    [Fact]
    public void Results_are_trimmed_and_survive_a_restart()
    {
        var (reg, agent, id) = Setup();
        var cmd = reg.Queue(id, AgentCommandTypes.Message, "hello", "admin");
        reg.Accept(agent, Report, null);
        reg.AcceptResults(agent, [new CommandResult(cmd.Id, true, new string('x', 5000), _clock.Now)]);

        var again = new AgentRegistry(new SecretBox(new FakeMachineProtector()), _clock, NullLogger<AgentRegistry>.Instance);
        var c = again.Commands(again.Get(id)!).Single();
        Assert.Equal(CommandStatus.Done, c.Status);
        Assert.Equal(2000, c.Output!.Length);
        Assert.NotNull(c.DeliveredUtc);
    }

    [Fact]
    public void History_from_an_older_server_without_delivery_time_still_has_a_status()
    {
        var log = new CommandLog(new AgentCommand(Guid.NewGuid(), AgentCommandTypes.GpUpdate, null, _clock.Now, "admin"), null);
        Assert.Equal(CommandStatus.Received, CommandStatus.Of(log, _clock.Now.AddMinutes(1)));
        Assert.Equal(CommandStatus.NoReply, CommandStatus.Of(log, _clock.Now.AddHours(1)));
    }

    [Fact]
    public void The_system_repair_gets_three_hours_before_no_reply()
    {
        var (reg, agent, id) = Setup();
        reg.Queue(id, AgentCommandTypes.RepairSystem, null, "admin");
        reg.Queue(id, AgentCommandTypes.RepairPrinter, null, "admin");
        reg.Accept(agent, Report, null);
        _clock.Now = _clock.Now.AddHours(1);
        var list = reg.Commands(agent);
        Assert.Equal(CommandStatus.Received, list.Single(c => c.Type == AgentCommandTypes.RepairSystem).Status);
        Assert.Equal(CommandStatus.NoReply, list.Single(c => c.Type == AgentCommandTypes.RepairPrinter).Status);
        _clock.Now = _clock.Now.AddHours(2.1);
        Assert.Equal(CommandStatus.NoReply, reg.Commands(agent).Single(c => c.Type == AgentCommandTypes.RepairSystem).Status);
    }

    [Fact]
    public void Close_program_needs_a_valid_program()
    {
        var (reg, _, id) = Setup();
        Assert.Throws<ArgumentException>(() => reg.Queue(id, AgentCommandTypes.CloseProgram, null, "admin"));
        Assert.Throws<ArgumentException>(() => reg.Queue(id, AgentCommandTypes.CloseProgram, "12:a;b", "admin"));
        Assert.Equal("4321:chrome", reg.Queue(id, AgentCommandTypes.CloseProgram, "4321:chrome", "admin").Argument);
    }

    [Fact]
    public void The_performance_policy_is_saved_normalized_and_sent_to_agents()
    {
        var (reg, agent, _) = Setup();
        Assert.Equal(new PerformancePolicy().CpuPercent, reg.Accept(agent, Report, null).Performance!.CpuPercent);

        reg.SavePerformance(new PerformancePolicy(LowerPriority: false, CpuPercent: 5, Minutes: 15, NeverTouch: ["erp.exe", " ", "ERP", "cad"]));
        var again = new AgentRegistry(new SecretBox(new FakeMachineProtector()), _clock, NullLogger<AgentRegistry>.Instance);
        var p = again.Performance();
        Assert.False(p.LowerPriority);
        Assert.Equal(20, p.CpuPercent);           // kept in range
        Assert.Equal(15, p.Minutes);
        Assert.Equal(["erp", "cad"], p.NeverTouch);
        Assert.False(reg.Accept(agent, Report, null).Performance!.LowerPriority);
    }

    [Fact]
    public void Automatic_actions_are_kept_newest_first_up_to_fifty()
    {
        var (reg, agent, id) = Setup();
        for (var i = 0; i < 6; i++)
            reg.Accept(agent, Report with
            {
                PerformanceActions = [.. Enumerable.Range(0, 10).Select(j => new PerformanceAction(_clock.Now.AddMinutes(i * 10 + j), "lower-priority", $"app{i * 10 + j}", "x"))],
            }, null);
        var actions = reg.Actions(reg.Get(id)!);
        Assert.Equal(50, actions.Count);
        Assert.Equal("app59", actions[0].Target);
        Assert.Equal("app10", actions[^1].Target);
        Assert.Null(reg.Get(id)!.Last!.PerformanceActions);   // not kept twice
    }
}
