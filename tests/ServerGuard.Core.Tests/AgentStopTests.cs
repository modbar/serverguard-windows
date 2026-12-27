using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Agents;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
public class AgentStopTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-stop-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 12, 27, 10, 0, 0, TimeSpan.Zero));
    private readonly AgentRegistry _agents;
    private readonly AlertService _alerts;
    private readonly AgentLiveness _live = new();
    private readonly AgentWatch _watch;

    public AgentStopTests()
    {
        JsonFile.DataDirectory = _dir;
        _agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), _clock, NullLogger<AgentRegistry>.Instance);
        _alerts = new AlertService(new Notifier(new SecretBox(new FakeMachineProtector()), NullLogger<Notifier>.Instance), _clock, NullLogger<AlertService>.Instance);
        _watch = new AgentWatch(_agents, _alerts, _live, _clock, startedUtc: _clock.Now.AddDays(-1));
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private AgentRecord Enroll(string name = "PC01", params string[] ips)
    {
        var e = _agents.Enroll(new EnrollRequest(_agents.EnrollmentKey(), name, "contoso.local", "Windows 11", "1.23.0"), "10.147.17.20")!;
        var rec = _agents.Get(e.AgentId)!;
        Report(rec, ips.Length > 0 ? ips : ["10.147.17.20"]);
        return rec;
    }

    private void Report(AgentRecord rec, IReadOnlyList<string>? ips = null, DefenderStatus? defender = null, IReadOnlyList<string>? firewallOff = null) =>
        _agents.Accept(rec, new AgentReport
        {
            MachineName = rec.MachineName, Os = "Windows 11", AgentVersion = "1.23.0", IpAddresses = ips ?? ["10.147.17.20"],
            Defender = defender, FirewallOff = firewallOff,
        }, "10.147.17.20");

    private static DefenderStatus Def(bool av = true, bool rt = true, bool tamper = true) => new(av, rt, 1, "1.0", null, 0, tamper);

    private List<string> Open() => _alerts.List(openOnly: true).Select(a => a.Key).ToList();

    private IReadOnlySet<Guid> Evaluate()
    {
        var active = new HashSet<string>();
        var stopped = _watch.Evaluate(active);
        foreach (var prefix in AgentWatch.Prefixes) _alerts.ResolveOthers(prefix, active);
        return stopped;
    }

    [Fact]
    public void Stopped_service_alerts_after_ten_minutes_and_a_quick_restart_does_not()
    {
        var pc = Enroll();
        _agents.Goodbye(pc, GoodbyeReasons.Stopped);
        _clock.Now = _clock.Now.AddMinutes(9);
        Assert.Empty(Evaluate());
        Assert.DoesNotContain($"agent-stopped:{pc.Id}", Open());

        _clock.Now = _clock.Now.AddMinutes(2);
        Assert.Contains(pc.Id, Evaluate());
        var alert = _alerts.List(true).Single(a => a.Key == $"agent-stopped:{pc.Id}");
        Assert.Equal(Severity.Critical, alert.Severity);
        Assert.Contains("stopped", alert.Detail);

        // The agent is back (an update or reinstall): resolved, and the goodbye is forgotten.
        Report(pc);
        Assert.Empty(Evaluate());
        Assert.DoesNotContain($"agent-stopped:{pc.Id}", Open());
        Assert.Null(pc.Goodbye);
    }

    [Fact]
    public void Shutdown_needs_an_hour_of_evidence_and_no_goodbye_needs_ten_minutes()
    {
        var pc = Enroll();
        var start = _clock.Now;
        _agents.Goodbye(pc, GoodbyeReasons.Shutdown);
        // A long Windows Update at shutdown keeps ZeroTier up for half an hour: not the agent being stopped.
        _live.SeenOnZeroTier(pc.Id, "Branch A", start.AddMinutes(30));
        _clock.Now = start.AddMinutes(31);
        Assert.Empty(Evaluate());
        // The PC came back an hour later and its agent never reported.
        _live.SeenOnZeroTier(pc.Id, "Branch A", start.AddMinutes(70));
        _clock.Now = start.AddMinutes(71);
        Assert.Contains(pc.Id, Evaluate());
        Assert.Contains("ZeroTier (Branch A)", _alerts.List(true).Single(a => a.Key == $"agent-stopped:{pc.Id}").Detail);

        // No goodbye (killed, or an older agent): evidence before the last report + 10 minutes is not enough.
        var other = Enroll("PC02");
        var last = _clock.Now;
        _live.SeenOnDomain(@"CONTOSO\pc02$", last.AddMinutes(5));
        _clock.Now = last.AddMinutes(12);
        Assert.DoesNotContain(other.Id, Evaluate());
        _live.SeenOnDomain("PC02$@CONTOSO.LOCAL", last.AddMinutes(11));
        Assert.Contains(other.Id, Evaluate());
        Assert.Contains("domain", _alerts.List(true).Single(a => a.Key == $"agent-stopped:{other.Id}").Detail);
    }

    [Fact]
    public void Account_names_map_to_machines()
    {
        Assert.Equal("PC01", AgentLiveness.MachineOf("PC01$"));
        Assert.Equal("PC01", AgentLiveness.MachineOf("pc01$@contoso.local"));
        Assert.Equal("PC01", AgentLiveness.MachineOf(@"CONTOSO\PC01$"));
        Assert.Null(AgentLiveness.MachineOf("ali@contoso.local"));
        Assert.Null(AgentLiveness.MachineOf("$"));
        Assert.Null(AgentLiveness.MachineOf(null));
    }

    [Fact]
    public void ZeroTier_members_match_by_name_or_an_unnamed_address_and_only_authorized()
    {
        var seen = new DateTimeOffset(2026, 12, 27, 10, 5, 0, TimeSpan.Zero);
        ZtMember M(string? name, bool ok = true, DateTimeOffset? at = null, params string[] ips) => new("a1b2c3d4e5", name, ok, ips, at ?? seen, null, null);
        Assert.NotNull(AgentLiveness.Match([M(null, ips: "10.147.17.20")], "PC01", ["10.147.17.20"]));
        Assert.NotNull(AgentLiveness.Match([M("pc01")], "PC01", []));
        // Same address, another PC's name (a second branch network on the same range, or a reused address): not this PC.
        Assert.Null(AgentLiveness.Match([M("PC07", ips: "10.147.17.20")], "PC01", ["10.147.17.20"]));
        Assert.Null(AgentLiveness.Match([M("pc01", ok: false)], "PC01", []));
        // Two members named like it: the newest one counts.
        Assert.Equal(seen.AddHours(1), AgentLiveness.Match([M("PC01"), M("PC01", at: seen.AddHours(1))], "PC01", [])!.LastSeen);
    }

    [Fact]
    public void Server_restart_or_outage_is_not_the_agent_stopping()
    {
        var pc = Enroll();
        // ServerGuard was down 15 minutes: agents back off while ZeroTier and the DC keep seeing their PCs.
        var restarted = _clock.Now.AddMinutes(15);
        var watch = new AgentWatch(_agents, _alerts, _live, _clock, startedUtc: restarted);
        _live.SeenOnZeroTier(pc.Id, "Branch A", restarted.AddMinutes(1));
        _clock.Now = restarted.AddMinutes(2);
        Assert.Empty(watch.Evaluate(new HashSet<string>()));
        // Still silent well after the grace period, and seen after it: now it counts.
        _live.SeenOnZeroTier(pc.Id, "Branch A", restarted.AddMinutes(31));
        _clock.Now = restarted.AddMinutes(32);
        Assert.Contains(pc.Id, watch.Evaluate(new HashSet<string>()));
    }

    [Fact]
    public void Only_the_first_goodbye_after_a_report_counts()
    {
        var pc = Enroll();
        var start = _clock.Now;
        _agents.Goodbye(pc, GoodbyeReasons.Shutdown);
        // Someone with the agent secret keeps sending "shutdown" to push the hour forward.
        _clock.Now = start.AddMinutes(50);
        _agents.Goodbye(pc, GoodbyeReasons.Shutdown);
        Assert.Equal(start, pc.Goodbye!.At);
        _live.SeenOnDomain("PC01$", start.AddMinutes(65));
        _clock.Now = start.AddMinutes(66);
        Assert.Contains(pc.Id, Evaluate());
    }

    [Fact]
    public void Paused_device_does_not_alert()
    {
        var pc = Enroll();
        Assert.True(_agents.SetQuiet(pc.Id, 60, "mod"));
        _agents.Goodbye(pc, GoodbyeReasons.Stopped);
        _clock.Now = _clock.Now.AddMinutes(30);
        Assert.Empty(Evaluate());
        Assert.True(_watch.Quiet(pc.Id));
        _clock.Now = _clock.Now.AddMinutes(31);
        Assert.Contains(pc.Id, Evaluate());
        Assert.Throws<ArgumentOutOfRangeException>(() => _agents.SetQuiet(pc.Id, 5, "mod"));
        Assert.Throws<ArgumentOutOfRangeException>(() => _agents.SetQuiet(pc.Id, 481, "mod"));
        Assert.True(_agents.SetQuiet(pc.Id, 0, "mod"));
        Assert.Null(pc.QuietUntilUtc);
        Assert.False(_agents.SetQuiet(Guid.NewGuid(), 60, "mod"));
    }

    [Fact]
    public void Protection_turned_off_alerts_until_back_on_or_acknowledged()
    {
        var pc = Enroll();
        Report(pc, defender: Def(), firewallOff: []);
        Evaluate();
        Assert.Empty(Open());

        Report(pc, defender: Def(av: false, rt: false, tamper: false), firewallOff: ["Public", "Domain"]);
        Evaluate();
        var open = _alerts.List(true);
        Assert.Contains(open, a => a.Key == $"guard-fw:{pc.Id}" && a.Severity == Severity.Critical && a.Title.Contains("Domain, Public"));
        Assert.Contains(open, a => a.Key == $"guard-av:{pc.Id}" && a.Severity == Severity.Critical);
        Assert.Contains(open, a => a.Key == $"guard-tamper:{pc.Id}" && a.Severity == Severity.Warning);

        // Firewall back on: resolved. Tamper Protection off on purpose: acknowledging accepts it.
        Report(pc, defender: Def(av: false, rt: false, tamper: false), firewallOff: []);
        _alerts.Acknowledge($"guard-tamper:{pc.Id}", "mod");
        Evaluate();
        Evaluate();
        Assert.Equal([$"guard-av:{pc.Id}"], Open());
        Report(pc, defender: Def(av: false, rt: false, tamper: false), firewallOff: []);
        Evaluate();
        Assert.Equal([$"guard-av:{pc.Id}"], Open());
        Assert.True(_watch.AntivirusOff(pc.Id));
    }

    [Fact]
    public void Protection_never_on_does_not_alert_and_older_agents_send_no_firewall()
    {
        var pc = Enroll();
        Report(pc, defender: Def(tamper: false), firewallOff: ["Domain", "Private", "Public"]);
        Report(pc, defender: Def(tamper: false), firewallOff: null);
        Evaluate();
        Assert.Empty(Open());
    }
}
