using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Crypto;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Auditing;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

public class LiveFeedTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 27, 9, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Feed_keeps_order_resumes_after_an_id_and_wakes_waiters()
    {
        var clock = new ManualClock(T0);
        var feed = new LiveFeed(clock, capacity: 3);
        var a = feed.Publish(new LiveEvent(LiveKinds.Device, LiveSeverity.Info, "PC01 came online", Device: "PC01"));
        feed.Publish(new LiveEvent(LiveKinds.Device, LiveSeverity.Info, "PC02 came online"));
        Assert.Equal(a.Seq + 1, feed.After(a.Seq).Single().Seq);
        Assert.Equal(T0, a.At);

        // A waiter wakes when something is published.
        var wait = feed.WaitAsync(feed.LastSeq, CancellationToken.None);
        Assert.False(wait.IsCompleted);
        feed.Publish(new LiveEvent(LiveKinds.Admin, LiveSeverity.Info, "x"));
        await wait.WaitAsync(TimeSpan.FromSeconds(2));

        // The ring keeps the newest events only.
        feed.Publish(new LiveEvent(LiveKinds.Admin, LiveSeverity.Info, "y"));
        Assert.Equal(3, feed.After(0).Count);
        Assert.DoesNotContain(feed.After(0), e => e.Title == "PC01 came online");

        // The last hour, for a page that just opened.
        clock.Now = T0.AddHours(2);
        feed.Publish(new LiveEvent(LiveKinds.Admin, LiveSeverity.Info, "new"));
        Assert.Equal("new", Assert.Single(feed.Recent(TimeSpan.FromHours(1))).Title);
    }

    [Fact]
    public void Branch_is_filled_from_the_device()
    {
        var feed = new LiveFeed(new ManualClock(T0)) { BranchOf = d => d == "CAI-PC01" ? "Cairo" : null };
        Assert.Equal("Cairo", feed.Publish(new LiveEvent(LiveKinds.Device, LiveSeverity.Info, "t", Device: "CAI-PC01")).Branch);
        Assert.Null(feed.Publish(new LiveEvent(LiveKinds.Device, LiveSeverity.Info, "t", Device: "SRV01")).Branch);
    }

    [Fact]
    public void Admin_events_need_the_audit_permission()
    {
        var admin = new LiveEvent(LiveKinds.Admin, LiveSeverity.Info, "x") { Policy = Policies.ViewAudit };
        var alert = new LiveEvent(LiveKinds.Security, LiveSeverity.Critical, "y");
        Assert.True(LiveEvents.Visible(alert, [Policies.ViewDashboard]));
        Assert.False(LiveEvents.Visible(admin, [Policies.ViewDashboard]));
        Assert.True(LiveEvents.Visible(admin, [Policies.ViewDashboard, Policies.ViewAudit]));
    }

    [Fact]
    public void A_burst_of_failed_sign_ins_becomes_one_line_per_user_and_address()
    {
        var batch = new List<SecEvent>();
        for (var i = 0; i < 300; i++) batch.Add(new SecEvent(i, 4625, T0.AddSeconds(i), TargetUser: "ahmed", SourceIp: "10.147.17.20", Workstation: "CAI-PC01"));
        batch.Add(new SecEvent(400, 4625, T0, TargetUser: "mona", SourceIp: "10.147.17.21"));
        batch.Add(new SecEvent(401, 4740, T0, TargetUser: "ahmed", Workstation: "CONTOSO"));
        batch.Add(new SecEvent(402, 1102, T0, Log: "Security", SubjectUser: "eve"));
        batch.Add(new SecEvent(403, 4728, T0, TargetUser: "bob", GroupName: "Domain Admins", SubjectUser: "eve"));
        batch.Add(new SecEvent(404, 4769, T0, TargetUser: "svc")); // service tickets: too many, skipped
        var live = LiveEvents.FromSecEvents(batch);
        Assert.Equal(5, live.Count);
        var ahmed = live.Single(e => e.User == "ahmed" && e.Title.Contains("10.147.17.20"));
        Assert.All(live, e => Assert.Null(e.Ip)); // a sign-in address is often a company PC or a branch gateway: no Block button
        Assert.All(live, e => Assert.Equal(Policies.ViewAudit, e.Policy)); // same people as the Security page
        Assert.Contains("300", ahmed.Title);
        Assert.Equal(LiveSeverity.Warning, ahmed.Severity);
        Assert.Equal("CAI-PC01", ahmed.Device);
        Assert.Contains(live, e => e.User == "ahmed" && e.Title.Contains("locked", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(LiveSeverity.Critical, live.Single(e => e.Title.Contains("cleared", StringComparison.OrdinalIgnoreCase)).Severity);
        Assert.Contains("Domain Admins", live.Single(e => e.User == "bob").Title);
        Assert.All(live, e => Assert.Equal(LiveKinds.Account, e.Kind));
    }

    [Fact]
    public void A_password_spray_or_mass_lockout_is_one_line()
    {
        var batch = new List<SecEvent>();
        for (var i = 0; i < 2000; i++) batch.Add(new SecEvent(i, 4625, T0, TargetUser: "user" + i, SourceIp: "203.0.113.9"));
        for (var i = 0; i < 40; i++) batch.Add(new SecEvent(5000 + i, 4740, T0, TargetUser: "user" + i));
        var live = LiveEvents.FromSecEvents(batch);
        Assert.Equal(2, live.Count);
        Assert.Contains(live, e => e.Title.Contains("2000") && e.Title.Contains("203.0.113.9") && e.Severity == LiveSeverity.Critical);
        Assert.Contains(live, e => e.Title.Contains("40") && e.Title.Contains("locked", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Resume_after_a_restart_starts_fresh()
    {
        var feed = new LiveFeed(new ManualClock(T0));
        var e = feed.Publish(new LiveEvent(LiveKinds.Admin, LiveSeverity.Info, "x"));
        Assert.Equal($"{feed.Epoch}:{e.Seq}", e.Id);
        Assert.Equal(e.Seq, feed.ResumeFrom(e.Id));
        Assert.Equal(-1, feed.ResumeFrom(null));
        Assert.Equal(-1, feed.ResumeFrom("garbage"));
        Assert.Equal(-1, feed.ResumeFrom($"{feed.Epoch}:4800")); // newer than anything here
        Assert.Equal(-1, feed.ResumeFrom($"other:{e.Seq}")); // another run of the service
    }

    [Fact]
    public void Block_is_offered_only_for_attacker_addresses()
    {
        var at = T0;
        Alert A(string key, string category, string? source) => new(key, Severity.Critical, category, "t", null, source, at, at, null, null, 1);
        Assert.Equal("10.147.17.50", LiveEvents.FromAlert(A("det:brute:10.147.17.50", "security", "10.147.17.50"), false).Ip);
        Assert.Null(LiveEvents.FromAlert(A("snmp:down:10.147.17.254", "network", "10.147.17.254"), false).Ip); // a switch is not an attacker
        Assert.Null(LiveEvents.FromAlert(A("sophos:sync", "security", "10.147.17.1"), false).Ip);
        Assert.Null(LiveEvents.FromAlert(A("backup:nightly", "backup", "backup"), false).Device); // "backup" is not a device
        Assert.Equal("PC01", LiveEvents.FromAlert(A($"defender-threat:{Guid.NewGuid()}", "security", "PC01"), false).Device);
    }

    [Fact]
    public void Devices_coming_online_and_going_offline()
    {
        var before = new Dictionary<string, bool> { ["PC01"] = true, ["PC02"] = false, ["PC03"] = true };
        var now = new Dictionary<string, bool> { ["PC01"] = false, ["PC02"] = true, ["PC03"] = true, ["PC04"] = true };
        var changes = LiveEvents.DeviceChanges(before, now);
        Assert.Equal(3, changes.Count);
        Assert.Contains(changes, e => e.Device == "PC01" && e.Severity == LiveSeverity.Warning);
        Assert.Contains(changes, e => e.Device == "PC02" && e.Severity == LiveSeverity.Info);
        Assert.Contains(changes, e => e.Device == "PC04"); // new device
        Assert.Empty(LiveEvents.DeviceChanges(null, now)); // first look: no flood at start-up
    }

    [Collection("JsonFile")]
    public class Sources : IDisposable
    {
        private readonly string _previous = JsonFile.DataDirectory;
        private readonly TempDir _dir = new();
        public Sources() => JsonFile.DataDirectory = _dir.Path;

        public void Dispose()
        {
            JsonFile.DataDirectory = _previous;
            _dir.Dispose();
        }

        [Fact]
        public void Alerts_show_when_they_open_escalate_and_close()
        {
            var clock = new ManualClock(T0);
            var feed = new LiveFeed(clock);
            var alerts = new AlertService(new Notifier(new SecretBox(new FakeMachineProtector()), NullLogger<Notifier>.Instance), clock, NullLogger<AlertService>.Instance, feed);
            var agent = Guid.NewGuid();
            alerts.Raise($"defender-threat:{agent}", Severity.Critical, "security", "PC01: 1 active threat(s) detected", "Trojan", "PC01");
            alerts.Raise($"defender-threat:{agent}", Severity.Critical, "security", "PC01: 1 active threat(s) detected", "Trojan", "PC01"); // same: no new line
            alerts.Raise("det:brute:10.147.17.50", Severity.Warning, "security", "Password guessing", null, "10.147.17.50");
            alerts.Resolve($"defender-threat:{agent}");
            var all = feed.After(0);
            Assert.Equal(3, all.Count);
            Assert.Equal(agent, all[0].AgentId);
            Assert.Equal(LiveSeverity.Critical, all[0].Severity);
            Assert.Equal("10.147.17.50", all[1].Ip);
            Assert.Null(all[0].Ip);
            Assert.Equal(LiveSeverity.Info, all[2].Severity);
            Assert.Contains("Resolved", all[2].Title);
        }

        [Fact]
        public async Task Audit_entries_show_as_admin_actions()
        {
            var feed = new LiveFeed(new ManualClock(T0));
            var log = new LiveAuditLog(new ListAuditLog(), feed);
            await log.AppendAsync(new AuditEvent(@"CONTOSO\boss", "agent.isolate", "PC01", null, true, "10.147.17.2"));
            await log.AppendAsync(new AuditEvent("ServerGuard", "security.ip.autoblock", "10.147.17.50", "brute force", true));
            var all = feed.After(0);
            Assert.All(all, e => Assert.Equal(Policies.ViewAudit, e.Policy));
            Assert.Equal(LiveKinds.Admin, all[0].Kind);
            Assert.Equal(@"CONTOSO\boss", all[0].User);
            Assert.Contains("agent.isolate", all[0].Title);
            Assert.Equal(LiveKinds.System, all[1].Kind);
        }
    }
}
