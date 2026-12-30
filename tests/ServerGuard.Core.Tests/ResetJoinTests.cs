using ServerGuard.Core.Agents;
using ServerGuard.Core.Join;

namespace ServerGuard.Core.Tests;

public class ResetJoinContractTests
{
    [Fact]
    public void Reset_commands_need_agent_1_25()
    {
        Assert.Contains(AgentCommandTypes.ResetAndJoin, AgentCommandTypes.All);
        Assert.Contains(AgentCommandTypes.RetryJoin, AgentCommandTypes.All);
        Assert.False(AgentFeatures.Supports("1.24.0", AgentCommandTypes.ResetAndJoin));
        Assert.False(AgentFeatures.Supports("1.24.9", AgentCommandTypes.RetryJoin));
        Assert.True(AgentFeatures.Supports("1.25.0", AgentCommandTypes.ResetAndJoin));
        Assert.True(AgentFeatures.Supports("1.25.0", AgentCommandTypes.RetryJoin));
    }

    [Fact]
    public void Join_tokens_are_recognised_and_hashed()
    {
        var t = JoinTokens.New();
        Assert.StartsWith("sgjt_", t);
        Assert.True(t.Length >= 45);
        Assert.True(JoinTokens.IsToken(t));
        Assert.False(JoinTokens.IsToken("ABCD-EFGH-IJKL"));
        Assert.False(JoinTokens.IsToken(null));
        Assert.Equal(JoinTokens.Hash(t), JoinTokens.Hash(t));
        Assert.NotEqual(t, JoinTokens.Hash(t));
        Assert.NotEqual(JoinTokens.Hash(t), JoinTokens.Hash(JoinTokens.New()));
    }

    [Fact]
    public void Open_states()
    {
        Assert.True(ResetJobStates.IsOpen(ResetJobStates.Resetting));
        Assert.True(ResetJobStates.IsOpen(ResetJobStates.Requested));
        Assert.True(ResetJobStates.IsOpen(ResetJobStates.Joining));
        Assert.False(ResetJobStates.IsOpen(ResetJobStates.Completed));
        Assert.False(ResetJobStates.IsOpen(ResetJobStates.Failed));
        Assert.False(ResetJobStates.IsOpen(ResetJobStates.Cancelled));
    }
}

[Collection("JsonFile")]
public class ResetJoinServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-reset-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = Infrastructure.Storage.JsonFile.DataDirectory;
    internal readonly ManualClock _clock = new(new DateTimeOffset(2026, 12, 29, 9, 0, 0, TimeSpan.Zero));
    internal readonly Infrastructure.Storage.SecretBox _secrets = new(new FakeMachineProtector());
    internal readonly Infrastructure.Agents.AgentRegistry _agents;
    internal readonly Infrastructure.Monitoring.AlertService _alerts;
    internal readonly FakeProvisioner Provisioner = new();
    internal readonly Infrastructure.Join.JoinService Join;
    internal readonly Infrastructure.Join.ResetJoinService Resets;
    private readonly FakePackages _packages = new();
    internal readonly List<string> Computers = [];

    public ResetJoinServiceTests()
    {
        Infrastructure.Storage.JsonFile.DataDirectory = _dir;
        _agents = new(_secrets, _clock, Microsoft.Extensions.Logging.Abstractions.NullLogger<Infrastructure.Agents.AgentRegistry>.Instance);
        _alerts = new(new Infrastructure.Monitoring.Notifier(new Infrastructure.Storage.SecretBox(new FakeMachineProtector()),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Infrastructure.Monitoring.Notifier>.Instance), _clock,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Infrastructure.Monitoring.AlertService>.Instance);
        var ps = new FakeExecutor
        {
            Responder = c => c.Name switch
            {
                "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DNSRoot"] = "contoso.local", ["NetBIOSName"] = "CONTOSO", ["DistinguishedName"] = "DC=contoso,DC=local" }),
                "Get-ADDomainController" => FakeExecutor.Ok(new Dictionary<string, object?> { ["HostName"] = "DC01.contoso.local", ["IPv4Address"] = "10.147.17.10" }),
                "Get-ADComputer" => FakeExecutor.Ok([.. Computers.Select(n => new Dictionary<string, object?> { ["Name"] = n, ["DistinguishedName"] = $"CN={n},DC=contoso,DC=local" })]),
                _ => FakeExecutor.Ok(),
            },
        };
        var domain = new Directory.DomainService(ps);
        Join = new(_secrets, new Directory.DirectoryService(ps), domain, _agents, Provisioner, _clock,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Infrastructure.Join.JoinService>.Instance);
        Resets = new(Join, _agents, _secrets, _packages, ct => domain.GetDomainInfoAsync(ct), _clock,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Infrastructure.Join.ResetJoinService>.Instance);
        Join.Resets = Resets;
    }

    public void Dispose()
    {
        Infrastructure.Storage.JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    internal sealed class FakePackages : Infrastructure.Join.IResetKitPackages
    {
        public Dictionary<Guid, ResetKitInstaller> Items { get; } = [];
        public ResetKitInstaller? Find(Guid packageId, string role) =>
            Items.TryGetValue(packageId, out var p) ? p with { Role = role } : null;
    }

    internal sealed class FakeProvisioner : Infrastructure.Join.IOfflineJoinProvisioner
    {
        public List<(string Domain, string Name, string? Ou, bool Reuse)> Calls { get; } = [];
        public Task<byte[]> ProvisionAsync(string domain, string computerName, string? ouDn, bool reuse, CancellationToken ct)
        {
            Calls.Add((domain, computerName, ouDn, reuse));
            return Task.FromResult("ODJ"u8.ToArray());
        }
    }

    internal async Task<Infrastructure.Join.BranchView> Branch(string prefix = "BR1", bool zt = false) =>
        await Join.CreateBranchAsync(new Infrastructure.Join.BranchRequest("Branch " + prefix, prefix, "OU=Branches,DC=contoso,DC=local", false, zt), default);

    internal void Kit(bool zerotier = false)
    {
        var any = Guid.NewGuid();
        _packages.Items[any] = new ResetKitInstaller("", any, "AnyDesk.exe", new string('a', 64), "exe", "--install x --silent");
        Guid? zt = null;
        if (zerotier)
        {
            zt = Guid.NewGuid();
            _packages.Items[zt.Value] = new ResetKitInstaller("", zt.Value, "ZeroTier One.msi", new string('b', 64), "msi", "");
        }
        Resets.SaveSettings(new ResetKitSettings(any, zt));
    }

    internal Infrastructure.Agents.AgentRecord Pc(string name = "DESKTOP-AB12", string? domain = "WORKGROUP", string version = "1.25.0", string os = "Windows 11 Pro")
    {
        var e = _agents.Enroll(new EnrollRequest(_agents.EnrollmentKey(), name, domain, os, version), "10.147.17.20")!;
        var rec = _agents.Get(e.AgentId)!;
        _agents.Accept(rec, new AgentReport { MachineName = name, Domain = domain, Os = os, AgentVersion = version, IpAddresses = ["10.147.17.20"] }, "10.147.17.20");
        return rec;
    }

    internal void Report(Infrastructure.Agents.AgentRecord rec, string name, string? domain) =>
        _agents.Accept(rec, new AgentReport { MachineName = name, Domain = domain, Os = "Windows 11 Pro", AgentVersion = "1.25.0", IpAddresses = ["10.147.17.20"] }, "10.147.17.20");

    /// <summary>Takes a started job through install/reset, the agent coming back and the join, to completed. Returns the new agent.</summary>
    internal async Task<Infrastructure.Agents.AgentRecord> CompleteAsync(Infrastructure.Agents.AgentRecord pc, Infrastructure.Join.ResetJobView job, string installedState)
    {
        var token = Resets.Kit(pc.Id, job.Id, "https://x", null).JoinToken;
        Resets.Report(pc.Id, new(job.Id, installedState, true, null));
        _clock.Now = _clock.Now.AddMinutes(40);
        var back = Pc(job.NewName, domain: "WORKGROUP");
        Resets.Evaluate(new HashSet<string>(), _alerts);
        var res = await Join.RequestAsync(new JoinRequest(token, job.NewName, "Windows 11 Pro", "Professional", "SN1", ["00155D010203"], null, "1.27.0"),
            "10.147.17.20", "https://x", null, null, default);
        await Join.CompleteAsync(new JoinCompletion(token, res.RequestId, true, "Joined"), default);
        _clock.Now = _clock.Now.AddMinutes(5);
        Report(back, job.NewName, "CONTOSO");
        Resets.Evaluate(new HashSet<string>(), _alerts);
        Assert.Equal(ResetJobStates.Completed, Resets.Jobs(pc.Id).Single().State);
        return back;
    }

    [Fact]
    public async Task ResetJob_RestoreBackup_OrdersRestoreOnCompleted()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        var set = Guid.NewGuid();
        List<(Guid Agent, Guid Set)> ordered = [];
        Resets.CurrentBackupSet = id => id == pc.Id ? set : null;
        Resets.OnCompletedRestore = (a, s) => { ordered.Add((a, s)); return Task.CompletedTask; };
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false, RestoreBackup: true), "admin", default);
        Assert.Equal(set, job.RestoreSetId);
        var back = await CompleteAsync(pc, job, ResetJobStates.Resetting);
        Assert.Equal([(back.Id, set)], ordered);
        Resets.Evaluate(new HashSet<string>(), _alerts); // once only
        Assert.Single(ordered);
    }

    [Fact]
    public async Task ResetJob_NoSet_NoRestore()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        List<Guid> ordered = [];
        Resets.CurrentBackupSet = _ => null;
        Resets.OnCompletedRestore = (a, s) => { ordered.Add(s); return Task.CompletedTask; };
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false, RestoreBackup: true), "admin", default);
        Assert.Null(job.RestoreSetId);
        await CompleteAsync(pc, job, ResetJobStates.Resetting);
        Assert.Empty(ordered);
        // Not asked: nothing either.
        var pc2 = Pc("DESKTOP-CD34");
        Resets.CurrentBackupSet = _ => Guid.NewGuid();
        var job2 = await Resets.StartAsync(pc2.Id, new(b.Id, "DESKTOP-CD34", false), "admin", default);
        Assert.Null(job2.RestoreSetId);
    }

    [Fact]
    public async Task Start_refuses_wrong_confirmation_servers_and_old_agents()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        await Assert.ThrowsAsync<ArgumentException>(() => Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-XX", false), "admin", default));
        await Assert.ThrowsAsync<ArgumentException>(() => Resets.StartAsync(pc.Id, new(Guid.NewGuid(), "DESKTOP-AB12", false), "admin", default));
        var server = Pc("SRV01", os: "Windows Server 2022 Standard");
        await Assert.ThrowsAsync<ArgumentException>(() => Resets.StartAsync(server.Id, new(b.Id, "SRV01", false), "admin", default));
        var old = Pc("OLD01", version: "1.24.0");
        await Assert.ThrowsAsync<ArgumentException>(() => Resets.StartAsync(old.Id, new(b.Id, "OLD01", false), "admin", default));
    }

    [Fact]
    public async Task Start_needs_the_kit_packages()
    {
        var b = await Branch(zt: true);
        var pc = Pc();
        var ex = await Assert.ThrowsAsync<ArgumentException>(() => Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default));
        Assert.Contains("AnyDesk", ex.Message);
        Kit(zerotier: false);
        ex = await Assert.ThrowsAsync<ArgumentException>(() => Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default));
        Assert.Contains("ZeroTier", ex.Message);
    }

    [Fact]
    public async Task Start_keeps_the_name_of_a_domain_member()
    {
        var b = await Branch();
        Kit();
        var pc = Pc("CAI-PC-007", domain: "CONTOSO");
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "cai-pc-007", false), "admin", default);
        Assert.True(job.KeepName);
        Assert.Equal("CAI-PC-007", job.NewName);
        Assert.Equal(1, Join.Branches().Single().NextNumber);
        var cmd = Assert.Single(pc.Pending);
        Assert.Equal(AgentCommandTypes.ResetAndJoin, cmd.Type);
        Assert.Equal(job.Id.ToString("N"), cmd.Argument);
    }

    [Fact]
    public async Task Start_reserves_the_branch_next_name_for_a_workgroup_pc()
    {
        var b = await Branch();
        Kit();
        Computers.Add("BR1-PC-001");
        var pc = Pc();
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", true), "admin", default);
        Assert.False(job.KeepName);
        Assert.Equal("BR1-PC-002", job.NewName);
        Assert.Equal(3, Join.Branches().Single().NextNumber);
        Assert.Equal(job.Id.ToString("N") + "|no-data-drive-ok", pc.Pending.Single().Argument);
        Assert.Equal(ResetJobStates.Requested, job.State);
    }

    [Fact]
    public async Task Second_start_while_open_is_refused()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default);
        await Assert.ThrowsAsync<Infrastructure.Join.ResetInProgressException>(() => Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default));
        Assert.Single(pc.Pending);
    }

    [Fact]
    public async Task Kit_is_only_for_the_job_agent()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        var other = Pc("DESKTOP-ZZ");
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default);
        Assert.Throws<KeyNotFoundException>(() => Resets.Kit(other.Id, job.Id, "https://10.147.17.5:8443", null));
        var kit = Resets.Kit(pc.Id, job.Id, "https://10.147.17.5:8443", "AB12");
        Assert.Equal("BR1-PC-001", kit.ComputerName);
        Assert.True(JoinTokens.IsToken(kit.JoinToken));
        Assert.Equal(_agents.EnrollmentKey(), kit.EnrollmentKey);
        Assert.Equal("AB12", kit.Thumbprint);
        Assert.Contains(kit.Installers, i => i.Role == ResetKitRoles.AnyDesk && i.FileName == "AnyDesk.exe");
        Assert.Null(kit.ZeroTierNetworkId);
        Assert.Equal(kit.JoinToken, Resets.Kit(pc.Id, job.Id, "https://10.147.17.5:8443", "AB12").JoinToken);
    }

    [Fact]
    public async Task Report_moves_forward_only_and_quiets_alerts_when_resetting()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default);
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.StagingKit, true, null));
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Checking, true, null));
        Assert.Equal(ResetJobStates.StagingKit, Resets.Jobs(pc.Id).Single().State);
        Resets.Report(Guid.NewGuid(), new(job.Id, ResetJobStates.Resetting, true, null));
        Assert.Equal(ResetJobStates.StagingKit, Resets.Jobs(pc.Id).Single().State);
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Resetting, true, "wipe started"));
        Assert.Equal(ResetJobStates.Resetting, Resets.Jobs(pc.Id).Single().State);
        Assert.True(pc.QuietUntilUtc > _clock.Now.AddHours(3));
        Assert.False(Resets.Cancel(job.Id, "admin"));
    }

    [Fact]
    public async Task Failed_check_fails_the_job_and_kills_the_token()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default);
        var token = Resets.Kit(pc.Id, job.Id, "https://x", null).JoinToken;
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Checking, false, "Windows RE is disabled."));
        var view = Resets.Jobs(pc.Id).Single();
        Assert.Equal(ResetJobStates.Failed, view.State);
        Assert.Contains(view.Steps, s => !s.Ok && s.Detail == "Windows RE is disabled.");
        Assert.Null(Resets.JobForToken(token));
        // A new attempt is allowed once the old one is closed.
        await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default);
    }

    [Fact]
    public async Task Not_back_after_3_hours_raises_one_alert()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default);
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Resetting, true, null));
        var active = new HashSet<string>();
        _clock.Now = _clock.Now.AddHours(2);
        Resets.Evaluate(active, _alerts);
        Assert.Empty(active);
        _clock.Now = _clock.Now.AddHours(1).AddMinutes(1);
        Resets.Evaluate(active, _alerts);
        Assert.Equal([$"reset-not-back:{job.Id}"], active);
        Resets.Evaluate(active, _alerts);
        Assert.Single(_alerts.List(openOnly: true), a => a.Key == $"reset-not-back:{job.Id}");
    }

    [Fact]
    public async Task Cancel_only_before_resetting_and_kills_the_token()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default);
        var token = Resets.Kit(pc.Id, job.Id, "https://x", null).JoinToken;
        Assert.NotNull(Resets.JobForToken(token));
        Assert.True(Resets.Cancel(job.Id, "admin"));
        Assert.Equal(ResetJobStates.Cancelled, Resets.Jobs(pc.Id).Single().State);
        Assert.Null(Resets.JobForToken(token));
    }

    [Fact]
    public async Task Completed_when_the_pc_reports_joined_under_its_new_name()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default);
        var token = Resets.Kit(pc.Id, job.Id, "https://x", null).JoinToken;
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Resetting, true, null));
        _clock.Now = _clock.Now.AddMinutes(40);
        var back = Pc("BR1-PC-001", domain: "WORKGROUP");
        Resets.Evaluate(new HashSet<string>(), _alerts);
        Assert.Equal(ResetJobStates.AgentBack, Resets.Jobs(pc.Id).Single().State);

        var res = await Join.RequestAsync(new JoinRequest(token, "BR1-PC-001", "Windows 11 Pro", "Professional", "SN1", ["00155D010203"], null, "1.25.0"),
            "10.147.17.20", "https://x", null, null, default);
        await Join.CompleteAsync(new JoinCompletion(token, res.RequestId, true, "Joined"), default);
        _clock.Now = _clock.Now.AddMinutes(5);
        Report(back, "BR1-PC-001", "CONTOSO");
        Resets.Evaluate(new HashSet<string>(), _alerts);
        Assert.Equal(ResetJobStates.Completed, Resets.Jobs(pc.Id).Single().State);
    }
    [Fact]
    public async Task Retry_join_goes_to_the_agent_that_came_back()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default);
        Assert.Throws<ArgumentException>(() => Resets.RetryJoin(pc.Id, "admin"));
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Resetting, true, null));
        _clock.Now = _clock.Now.AddMinutes(30);
        var back = Pc("BR1-PC-001");
        Resets.Evaluate(new HashSet<string>(), _alerts);
        Resets.Report(back.Id, new(job.Id, ResetJobStates.Joining, false, "The domain is not reachable."));
        var view = Assert.Single(Resets.Jobs(back.Id));
        Assert.Equal(job.Id, view.Id);
        Assert.Equal(back.Id, view.NewAgentId);
        Resets.RetryJoin(back.Id, "admin");
        var cmd = back.Pending.Single(c => c.Type == AgentCommandTypes.RetryJoin);
        Assert.Equal(job.Id.ToString("N"), cmd.Argument);
    }

    [Fact]
    public async Task Resetting_is_refused_once_the_job_was_cancelled()
    {
        var (_, pc, job, _) = await Started();
        Assert.True(Resets.Report(pc.Id, new(job.Id, ResetJobStates.StagingKit, true, null)));
        Assert.True(Resets.Cancel(job.Id, "admin"));
        Assert.False(Resets.Report(pc.Id, new(job.Id, ResetJobStates.Resetting, true, null)));
        Assert.Equal(ResetJobStates.Cancelled, Resets.Jobs(pc.Id).Single().State);
    }

    [Fact]
    public async Task The_old_agent_reporting_before_the_wipe_is_not_taken_as_back()
    {
        var (_, pc, job, _) = await Started(domain: "CONTOSO");
        Assert.True(job.KeepName);
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Resetting, true, null));
        _clock.Now = _clock.Now.AddMinutes(1);
        Report(pc, "DESKTOP-AB12", "CONTOSO");
        Resets.Evaluate(new HashSet<string>(), _alerts);
        var view = Resets.Jobs(pc.Id).Single();
        Assert.Equal(ResetJobStates.Resetting, view.State);
        Assert.Null(view.NewAgentId);
    }

    [Fact]
    public async Task An_open_job_fails_when_its_token_expires()
    {
        var (_, pc, job, token) = await Started();
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Resetting, true, null));
        _clock.Now = _clock.Now.AddDays(7).AddMinutes(1);
        var active = new HashSet<string>();
        Resets.Evaluate(active, _alerts);
        Assert.Equal(ResetJobStates.Failed, Resets.Jobs(pc.Id).Single().State);
        Assert.Empty(active);
        Assert.Null(Resets.JobForToken(token));
    }

    [Fact]
    public void Reset_commands_are_queued_only_by_the_reset_job()
    {
        var pc = Pc();
        Assert.Throws<ArgumentException>(() => _agents.Queue(pc.Id, AgentCommandTypes.ResetAndJoin, Guid.NewGuid().ToString("N"), "mcp"));
        Assert.Throws<ArgumentException>(() => _agents.Queue(pc.Id, AgentCommandTypes.RetryJoin, Guid.NewGuid().ToString("N"), "mcp"));
        Assert.Empty(pc.Pending);
    }

    [Fact]
    public async Task The_agent_cannot_report_the_steps_only_the_server_sees()
    {
        var (_, pc, job, _) = await Started();
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Resetting, true, null));
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Completed, true, "done"));
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.AgentBack, true, null));
        Assert.Equal(ResetJobStates.Resetting, Resets.Jobs(pc.Id).Single().State);

        _clock.Now = _clock.Now.AddMinutes(30);
        var back = Pc("BR1-PC-001");
        Resets.Evaluate(new HashSet<string>(), _alerts);
        // Retry join's output is kept as a step, but only the join itself moves the job to joining and completed.
        Assert.True(Resets.Report(back.Id, new(job.Id, ResetJobStates.Joining, true, "Joined")));
        Assert.True(Resets.Report(back.Id, new(job.Id, ResetJobStates.Completed, true, null)));
        var view = Resets.Jobs(pc.Id).Single();
        Assert.Equal(ResetJobStates.AgentBack, view.State);
        Assert.Contains(view.Steps, s => s.State == ResetJobStates.Joining && s.Detail == "Joined");
        Assert.Null(view.DoneUtc);
    }

    [Fact]
    public async Task The_late_alert_says_how_far_the_pc_got()
    {
        var (_, pc, job, token) = await Started();
        Resets.Report(pc.Id, new(job.Id, ResetJobStates.Resetting, true, null));
        _clock.Now = _clock.Now.AddMinutes(30);
        Pc("BR1-PC-001");
        Resets.Evaluate(new HashSet<string>(), _alerts);
        _clock.Now = _clock.Now.AddHours(3);
        var active = new HashSet<string>();
        Resets.Evaluate(active, _alerts);
        var alert = Assert.Single(_alerts.List(openOnly: true), a => active.Contains(a.Key));
        Assert.Equal("DESKTOP-AB12 is back as BR1-PC-001 but has not joined the domain", alert.Title);

        // The next stage gets its own alert (the monitor resolves the keys no longer active).
        await Join.RequestAsync(Req(token), "10.147.17.20", "https://x", null, null, default);
        var next = new HashSet<string>();
        Resets.Evaluate(next, _alerts);
        Assert.DoesNotContain(alert.Key, next);
        alert = Assert.Single(_alerts.List(openOnly: true), a => next.Contains(a.Key));
        Assert.StartsWith(Infrastructure.Join.ResetJoinService.AlertPrefix, alert.Key);
        Assert.Equal("DESKTOP-AB12 is back as BR1-PC-001 but its domain join has not finished", alert.Title);
    }

    [Fact]
    public async Task The_old_agent_record_goes_once_the_job_is_completed()
    {
        var b = await Branch();
        Kit();
        var pc = Pc();
        var job = await Resets.StartAsync(pc.Id, new(b.Id, "DESKTOP-AB12", false), "admin", default);
        var back = await CompleteAsync(pc, job, ResetJobStates.Resetting);
        Assert.Null(_agents.Get(pc.Id));
        Assert.NotNull(_agents.Get(back.Id));
        Assert.Equal(job.Id, Resets.Jobs(back.Id).Single().Id);
    }

    private static JoinRequest Req(string key, string name = "BR1-PC-001") =>
        new(key, name, "Windows 11 Pro", "Professional", "SN1", ["00155D010203"], null, "1.25.0");

    private async Task<(Infrastructure.Join.BranchView Branch, Infrastructure.Agents.AgentRecord Pc, Infrastructure.Join.ResetJobView Job, string Token)> Started(string? domain = "WORKGROUP", string name = "DESKTOP-AB12")
    {
        var b = await Branch();
        Kit();
        var pc = Pc(name, domain);
        var job = await Resets.StartAsync(pc.Id, new(b.Id, name, false), "admin", default);
        return (b, pc, job, Resets.Kit(pc.Id, job.Id, "https://x", null).JoinToken);
    }

    [Fact]
    public async Task Token_join_gets_the_reserved_name_without_advancing()
    {
        var (b, _, job, token) = await Started();
        var next = Join.Branches().Single().NextNumber;
        var res = await Join.RequestAsync(Req(token, "DESKTOP-NEW"), "10.147.17.20", "https://x", null, null, default);
        Assert.Equal(job.NewName, res.ComputerName);
        Assert.Equal(next, Join.Branches().Single().NextNumber);
        Assert.Equal(("contoso.local", job.NewName, "OU=Branches,DC=contoso,DC=local", false), Provisioner.Calls.Single());
        Assert.Equal(ResetJobStates.Joining, Resets.Jobs(job.AgentId).Single().State);
        Assert.Equal(b.Id, Join.History().Single().BranchId);
    }

    [Fact]
    public async Task Token_join_of_a_domain_member_reuses_its_account()
    {
        var (_, _, job, token) = await Started(domain: "CONTOSO", name: "CAI-PC-007");
        var res = await Join.RequestAsync(Req(token, "CAI-PC-007"), "10.147.17.20", "https://x", null, null, default);
        Assert.Equal("CAI-PC-007", res.ComputerName);
        Assert.Equal(("contoso.local", "CAI-PC-007", (string?)null, true), Provisioner.Calls.Single());
        Assert.True(job.KeepName);
    }

    [Fact]
    public async Task Token_retries_get_the_same_name_until_success()
    {
        var (_, _, job, token) = await Started();
        var first = await Join.RequestAsync(Req(token), "10.147.17.20", "https://x", null, null, default);
        await Join.CompleteAsync(new JoinCompletion(token, first.RequestId, false, "djoin failed"), default);
        var second = await Join.RequestAsync(Req(token), "10.147.17.20", "https://x", null, null, default);
        Assert.Equal(first.ComputerName, second.ComputerName);
        Assert.Equal(first.RequestId, second.RequestId);
        Assert.True(Provisioner.Calls[1].Reuse);
        await Join.CompleteAsync(new JoinCompletion(token, second.RequestId, true, "Joined"), default);
        await Assert.ThrowsAsync<Infrastructure.Join.JoinDeniedException>(() => Join.RequestAsync(Req(token), "10.147.17.20", "https://x", null, null, default));
        Assert.Contains(Resets.Jobs(job.AgentId).Single().Steps, s => s.State == ResetJobStates.Joining && !s.Ok && s.Detail == "djoin failed");
    }

    [Fact]
    public async Task Token_denied_after_cancel_or_expiry_or_for_another_branch_key()
    {
        var (_, pc, job, token) = await Started();
        _clock.Now = _clock.Now.AddDays(7).AddMinutes(1);
        await Assert.ThrowsAsync<Infrastructure.Join.JoinDeniedException>(() => Join.RequestAsync(Req(token), "10.147.17.20", "https://x", null, null, default));
        _clock.Now = _clock.Now.AddDays(-7).AddMinutes(-1);
        Assert.True(Resets.Cancel(job.Id, "admin"));
        await Assert.ThrowsAsync<Infrastructure.Join.JoinDeniedException>(() => Join.RequestAsync(Req(token), "10.147.17.20", "https://x", null, null, default));
        await Assert.ThrowsAsync<Infrastructure.Join.JoinDeniedException>(() => Join.RequestAsync(Req("sgjt_" + new string('x', 43)), "10.147.17.20", "https://x", null, null, default));
        Assert.Empty(Provisioner.Calls);
        Assert.NotNull(pc);
    }

    [Fact]
    public async Task Completion_with_a_token_must_be_for_its_own_request()
    {
        var (b, _, _, token) = await Started();
        var other = await Join.RequestAsync(Req(b.Key, "DESKTOP-OTHER") with { Serial = "SN-OTHER", Macs = ["AABBCCDDEEFF"] }, "10.147.17.21", "https://x", null, null, default);
        await Assert.ThrowsAsync<Infrastructure.Join.JoinDeniedException>(() => Join.CompleteAsync(new JoinCompletion(token, other.RequestId, true, "x"), default));
    }

    [Fact]
    public async Task Reset_network_prefers_the_current_one()
    {
        var b = await Branch("ZT1", zt: true);
        var n1 = await Join.SaveZeroTierNetworkAsync(null, new Infrastructure.Join.ZeroTierNetworkUpdate("one", "manual", "a1b2c3d4e5f60701", null, null, "10.147.17.5", MaxDevices: 2), default);
        var n2 = await Join.SaveZeroTierNetworkAsync(null, new Infrastructure.Join.ZeroTierNetworkUpdate("two", "manual", "a1b2c3d4e5f60702", null, null, "10.147.17.6"), default);
        Assert.Equal("a1b2c3d4e5f60701", Join.ResetZeroTierNetwork(b.Id, "NEW-PC", hadZeroTier: false));
        var r = await Join.RequestAsync(Req(b.Key, "DESKTOP-Z") with { ZeroTierNodeId = "abcdef0123", ZeroTierNetworkId = "a1b2c3d4e5f60702" }, "10.147.17.30", "https://x", null, null, default);
        await Join.CompleteAsync(new JoinCompletion(b.Key, r.RequestId, true, "ok"), default);
        Assert.Equal("a1b2c3d4e5f60702", Join.ResetZeroTierNetwork(b.Id, r.ComputerName, hadZeroTier: true));
        Assert.Null(Join.ResetZeroTierNetwork((await Branch("HQ1")).Id, "X", hadZeroTier: false));
        Assert.Equal("a1b2c3d4e5f60701", Join.ResetZeroTierNetwork((await Branch("HQ2")).Id, "X", hadZeroTier: true));
        Assert.NotEqual(n1.Id, n2.Id);
    }
}

public class ResetJoinRulesTests
{
    [Fact]
    public void Generic_command_endpoint_refuses_reset_types()
    {
        Assert.False(ResetJoinRules.AllowedOnGenericEndpoint(AgentCommandTypes.ResetAndJoin));
        Assert.False(ResetJoinRules.AllowedOnGenericEndpoint(AgentCommandTypes.RetryJoin));
        Assert.True(ResetJoinRules.AllowedOnGenericEndpoint(AgentCommandTypes.Restart));
    }

    [Fact]
    public void Software_packages_become_kit_installers_only_when_ready()
    {
        var ready = new ServerGuard.Software.SoftwarePackage { Name = "AnyDesk", FileName = "AnyDesk.exe", Kind = "exe", Sha256 = new string('c', 64), Size = 10, InstallArgs = "--silent" };
        var notReady = new ServerGuard.Software.SoftwarePackage { Name = "ZeroTier One", FileName = "zt.msi", Kind = "msi" };
        var adapter = new ServerGuard.Software.SoftwareResetKitPackages(() => [ready, notReady]);
        var i = adapter.Find(ready.Id, ResetKitRoles.AnyDesk)!;
        Assert.Equal((ResetKitRoles.AnyDesk, "AnyDesk.exe", "exe", "--silent"), (i.Role, i.FileName, i.Kind, i.InstallArgs));
        Assert.Null(adapter.Find(notReady.Id, ResetKitRoles.ZeroTier));
        Assert.Null(adapter.Find(Guid.NewGuid(), ResetKitRoles.ZeroTier));
    }
}
