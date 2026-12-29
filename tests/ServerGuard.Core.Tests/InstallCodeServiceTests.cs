using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Software;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Software;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
public class InstallCodeServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-inst-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 12, 29, 10, 0, 0, TimeSpan.Zero));
    private readonly AgentRegistry _agents;
    private readonly AlertService _alerts;
    private readonly ListAuditLog _audit = new();
    private readonly InstallCodeService _codes;
    private IReadOnlyList<string>? _dcs = ["DC01.contoso.local"];

    private static readonly string[] Help = ["Helpdesk"];
    private static readonly string[] Super = ["SuperAdmin"];

    public InstallCodeServiceTests()
    {
        JsonFile.DataDirectory = _dir;
        _agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), _clock, NullLogger<AgentRegistry>.Instance);
        _alerts = new AlertService(new Notifier(new SecretBox(new FakeMachineProtector()), NullLogger<Notifier>.Instance), _clock, NullLogger<AlertService>.Instance);
        _codes = new InstallCodeService(_agents, _audit, _alerts, _clock, _ => Task.FromResult<IReadOnlyList<string>?>(_dcs));
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private AgentRecord Enroll(string name, string os = "Windows 11 Pro")
    {
        var e = _agents.Enroll(new EnrollRequest(_agents.EnrollmentKey(), name, "contoso.local", os, "1.25.0"), "10.147.17.20")!;
        var rec = _agents.Get(e.AgentId)!;
        _agents.Accept(rec, new AgentReport { MachineName = name, Os = os, AgentVersion = "1.25.0", IpAddresses = ["10.147.17.20"] }, "10.147.17.20");
        return rec;
    }

    private static InstallRedeemRequest Req(string code, string sha = "AA", string scan = ScanOutcomes.Clean, string? pin = null) =>
        new(code, "setup.exe", sha, "Contoso Ltd", 1000, scan, scan == ScanOutcomes.Detected ? "Trojan:Win32/Contoso.A" : null, pin);

    private Task<InstallCodeIssued> Issue(AgentRecord a, string[]? roles = null, string user = "tech1") =>
        _codes.IssueAsync(user, roles ?? Help, a.Id, "telegram", CancellationToken.None);

    private Task<InstallRedeemResponse> Redeem(AgentRecord a, InstallRedeemRequest r) => _codes.RedeemAsync(a, r, CancellationToken.None);

    private List<string> Actions() => _audit.Events.Select(e => e.Action).ToList();

    [Fact]
    public async Task Issue_then_redeem_on_same_device_ok()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc);
        Assert.Equal("PC-12", issued.Machine);
        Assert.Equal(_clock.Now + InstallRules.CodeLifetime, issued.ExpiresUtc);
        var r = await Redeem(pc, Req(issued.Code));
        Assert.True(r.Ok);
        Assert.Equal("tech1", r.IssuedTo);
        Assert.True((await Redeem(pc, Req(InstallRules.Display(issued.Code)))).Ok);
        Assert.Contains("install.code.issued", Actions());
        Assert.Contains("install.code.used", Actions());
    }

    [Fact]
    public async Task Code_from_other_device_is_wrong()
    {
        var pc12 = Enroll("PC-12");
        var pc13 = Enroll("PC-13");
        var issued = await Issue(pc12);
        var r = await Redeem(pc13, Req(issued.Code));
        Assert.False(r.Ok);
        Assert.Equal(InstallReasons.Wrong, r.Reason);
        Assert.Contains("install.code.wrong", Actions());
        Assert.True((await Redeem(pc12, Req(issued.Code))).Ok);
    }

    [Fact]
    public async Task Expired_after_15_minutes()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc);
        _clock.Now += InstallRules.CodeLifetime + TimeSpan.FromSeconds(1);
        Assert.Equal(InstallReasons.Expired, (await Redeem(pc, Req(issued.Code))).Reason);
    }

    [Fact]
    public async Task New_code_kills_old()
    {
        var pc = Enroll("PC-12");
        var old = await Issue(pc);
        var fresh = await Issue(pc);
        if (old.Code == fresh.Code) return; // one in a million
        Assert.Equal(InstallReasons.Wrong, (await Redeem(pc, Req(old.Code))).Reason);
        Assert.True((await Redeem(pc, Req(fresh.Code))).Ok);
    }

    [Fact]
    public async Task Five_wrong_blocks_for_15_minutes()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc);
        var wrong = issued.Code == "000000" ? "111111" : "000000";
        for (var i = 0; i < InstallRules.MaxWrong; i++) Assert.Equal(InstallReasons.Wrong, (await Redeem(pc, Req(wrong))).Reason);
        Assert.Equal(InstallReasons.Blocked, (await Redeem(pc, Req(issued.Code))).Reason);
        _clock.Now += InstallRules.BlockTime + TimeSpan.FromSeconds(1);
        Assert.Equal(InstallReasons.Wrong, (await Redeem(pc, Req(issued.Code))).Reason); // the code was cancelled
        var again = await Issue(pc);
        Assert.True((await Redeem(pc, Req(again.Code))).Ok);
    }

    [Fact]
    public async Task Helpdesk_cannot_issue_for_server_and_nobody_for_dc()
    {
        var srv = Enroll("SRV-01", "Windows Server 2022 Standard");
        var dc = Enroll("DC01", "Windows Server 2022 Standard");
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => Issue(srv));
        Assert.Equal("SRV-01", (await Issue(srv, Super)).Machine);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => Issue(dc, Super));
    }

    [Fact]
    public async Task Server_counts_as_dc_when_dc_list_is_unreadable()
    {
        var srv = Enroll("SRV-01", "Windows Server 2022 Standard");
        _dcs = null;
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => Issue(srv, Super));
    }

    [Fact]
    public async Task Redeem_refused_when_device_became_a_dc()
    {
        var srv = Enroll("SRV-01", "Windows Server 2022 Standard");
        var issued = await Issue(srv, Super);
        _dcs = ["SRV-01.contoso.local"];
        Assert.Equal(InstallReasons.NotAllowed, (await Redeem(srv, Req(issued.Code))).Reason);
    }

    [Fact]
    public async Task Eleventh_code_in_an_hour_refused()
    {
        var pc = Enroll("PC-12");
        for (var i = 0; i < InstallRules.MaxCodesPerHour; i++) await Issue(pc);
        await Assert.ThrowsAsync<InvalidOperationException>(() => Issue(pc));
        _clock.Now += TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1);
        await Issue(pc);
    }

    [Fact]
    public async Task Revoke_ends_code()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc);
        await _codes.RevokeAsync(pc, issued.Code, CancellationToken.None);
        Assert.Equal(InstallReasons.Wrong, (await Redeem(pc, Req(issued.Code))).Reason);
        Assert.Contains("install.code.revoked", Actions());
    }

    [Fact]
    public async Task Detected_without_pin_needs_override()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc, Super);
        Assert.Equal(InstallReasons.OverrideNeeded, (await Redeem(pc, Req(issued.Code, scan: ScanOutcomes.Detected))).Reason);
    }

    [Fact]
    public async Task Override_by_helpdesk_refused()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc);
        var (res, pin, _) = await _codes.RequestOverrideAsync(pc, new InstallOverrideRequest(issued.Code, "setup.exe", "AA", "Trojan:Win32/Contoso.A"), CancellationToken.None);
        Assert.False(res.Ok);
        Assert.Equal(InstallReasons.OverrideNotAllowed, res.Reason);
        Assert.Null(pin);
    }

    [Fact]
    public async Task Override_with_wrong_code_refused()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc, Super);
        var wrong = issued.Code == "000000" ? "111111" : "000000";
        var (res, pin, _) = await _codes.RequestOverrideAsync(pc, new InstallOverrideRequest(wrong, "setup.exe", "AA", "x"), CancellationToken.None);
        Assert.Equal(InstallReasons.Wrong, res.Reason);
        Assert.Null(pin);
    }

    [Fact]
    public async Task Override_pin_bound_to_hash_and_single_use()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc, Super, "boss");
        var (res, pin, owner) = await _codes.RequestOverrideAsync(pc, new InstallOverrideRequest(issued.Code, "setup.exe", "AA", "Trojan:Win32/Contoso.A"), CancellationToken.None);
        Assert.True(res.Ok);
        Assert.Equal("boss", owner);
        Assert.NotNull(pin);
        Assert.Equal(InstallReasons.BadPin, (await Redeem(pc, Req(issued.Code, "BB", ScanOutcomes.Detected, pin))).Reason);
        Assert.True((await Redeem(pc, Req(issued.Code, "AA", ScanOutcomes.Detected, pin))).Ok);
        Assert.Equal(InstallReasons.BadPin, (await Redeem(pc, Req(issued.Code, "AA", ScanOutcomes.Detected, pin))).Reason);
        Assert.Contains("install.override.requested", Actions());
        Assert.Contains("install.override.used", Actions());
    }

    [Fact]
    public async Task Override_pin_expires_after_5_minutes()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc, Super);
        var (_, pin, _) = await _codes.RequestOverrideAsync(pc, new InstallOverrideRequest(issued.Code, "setup.exe", "AA", "x"), CancellationToken.None);
        _clock.Now += InstallRules.PinLifetime + TimeSpan.FromSeconds(1);
        Assert.Equal(InstallReasons.BadPin, (await Redeem(pc, Req(issued.Code, "AA", ScanOutcomes.Detected, pin))).Reason);
    }

    [Fact]
    public async Task Result_is_audited_and_override_raises_warning()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc, Super);
        var (_, pin, _) = await _codes.RequestOverrideAsync(pc, new InstallOverrideRequest(issued.Code, "setup.exe", "AA", "x"), CancellationToken.None);
        await Redeem(pc, Req(issued.Code, "AA", ScanOutcomes.Detected, pin));
        await _codes.ReportAsync(pc, new InstallResultReport(issued.Code, "setup.exe", "AA", 0, "finished"), CancellationToken.None);
        Assert.Contains("install.run", Actions());
        Assert.Contains(_alerts.List(true), a => a.Key == $"install-override:{pc.Id}");
    }

    [Fact]
    public void FindDevice_exact_then_close_names()
    {
        Enroll("PC-12");
        Enroll("PC-120");
        Enroll("LAPTOP-3");
        Assert.Equal(["PC-12"], _codes.FindDevice("pc-12").Select(a => a.MachineName));
        Assert.Equal(2, _codes.FindDevice("PC").Count);
        Assert.Empty(_codes.FindDevice("printer"));
    }

    [Fact]
    public async Task I3_three_wrong_pins_void_the_pin_and_pins_per_code_are_limited()
    {
        var pc = Enroll("PC-12");
        var issued = await Issue(pc, Super);
        var (_, pin, _) = await _codes.RequestOverrideAsync(pc, new InstallOverrideRequest(issued.Code, "setup.exe", "AA", "x"), CancellationToken.None);
        var wrong = pin == "000000" ? "111111" : "000000";
        for (var i = 0; i < 3; i++) Assert.Equal(InstallReasons.BadPin, (await Redeem(pc, Req(issued.Code, "AA", ScanOutcomes.Detected, wrong))).Reason);
        Assert.Equal(InstallReasons.BadPin, (await Redeem(pc, Req(issued.Code, "AA", ScanOutcomes.Detected, pin))).Reason); // voided
        await _codes.RequestOverrideAsync(pc, new InstallOverrideRequest(issued.Code, "setup.exe", "AA", "x"), CancellationToken.None);
        await _codes.RequestOverrideAsync(pc, new InstallOverrideRequest(issued.Code, "setup.exe", "AA", "x"), CancellationToken.None);
        var (res, fourth, _) = await _codes.RequestOverrideAsync(pc, new InstallOverrideRequest(issued.Code, "setup.exe", "AA", "x"), CancellationToken.None);
        Assert.False(res.Ok);
        Assert.Equal(InstallReasons.Blocked, res.Reason);
        Assert.Null(fourth);
    }
}
