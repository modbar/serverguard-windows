using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.ChatApprovals;
using ServerGuard.Core.Crypto;
using ServerGuard.Core.Security;
using ServerGuard.Governance.Approvals;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

internal sealed class FakeThreats : IThreatActions
{
    public List<(string Key, string Code, string User)> Ran { get; } = [];
    public List<string?> Targets { get; } = [];
    public string NextTarget { get; set; } = "a:PC01";

    public string? Target(Alert a) => a.Key.StartsWith("defender-threat:", StringComparison.Ordinal) ? NextTarget : null;

    public IReadOnlyList<ThreatButton> Buttons(Alert a, string? target) =>
        target is not null ? [new("rm", "🧹 Remove"), new("iso", "🔒 Isolate")] : [];

    public bool CanAct(IReadOnlyList<string> roles, string code) => roles.Contains(Roles.SuperAdmin);

    public bool NeedsCode(string code) => code is "iso" or "uni" or "blk";

    public string? OpenPath(Alert a) => "/devices";

    public Task<ThreatResult> RunAsync(Alert a, string? target, string code, string user, long telegramId, CancellationToken ct)
    {
        lock (Ran)
        {
            Ran.Add((a.Key, code, user));
            Targets.Add(target);
        }
        return Task.FromResult(code switch
        {
            "iso" => new ThreatResult(true, "🔒 Isolated PC01", [new ThreatButton("uni", "🔓 Release")]),
            "uni" => new ThreatResult(true, "🔓 Released PC01"),
            _ => new ThreatResult(true, "🧹 Removing threats on PC01"),
        });
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class ThreatChatTests : IDisposable
{
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _dir = new();
    private const long Boss = 111, Ali = 333;
    private static readonly string AgentKey = "defender-threat:" + Guid.Parse("11111111-1111-1111-1111-111111111111");

    public ThreatChatTests() => JsonFile.DataDirectory = _dir.Path;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }

    private sealed record World(ChatApprovalService Chat, FakeTelegram Tg, FakeTeams Teams, AlertService Alerts, FakeThreats Threats, ManualClock Clock, byte[] Secret);

    private static async Task<World> SetupAsync()
    {
        var ct = CancellationToken.None;
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 27, 0, 10, 0, TimeSpan.Zero));
        var box = new SecretBox(new FakeMachineProtector());
        var notifier = new Notifier(box, NullLogger<Notifier>.Instance);
        var approvals = new ApprovalService(BitLockerServiceTests.Alerts(), clock);
        var tg = new FakeTelegram();
        var teams = new FakeTeams();
        var mfa = new MemoryMfaStore();
        var secret = Totp.GenerateSecret();
        await mfa.SaveAsync(new MfaRecord(@"CONTOSO\boss", secret, true, clock.GetUtcNow()));
        var alerts = new AlertService(notifier, clock, NullLogger<AlertService>.Instance);
        var threats = new FakeThreats();
        var chat = new ChatApprovalService(approvals, notifier, box, mfa, new ListAuditLog(), tg, teams, clock, NullLogger<ChatApprovalService>.Instance,
            null, alerts, threats);
        notifier.Save(new NotificationSettings(Telegram: new TelegramSettings(false, "123:ABC", null)));
        chat.SaveSettings(new ChatApprovalSettings(Telegram: true, Teams: true, TeamsUrl: "https://teams.example/hook", PublicUrl: "https://sg.contoso.local:8443"));
        tg.Message(Boss, (await chat.NewCodeAsync(@"CONTOSO\boss", [Roles.SuperAdmin], ct)).Code);
        tg.Message(Ali, (await chat.NewCodeAsync(@"CONTOSO\ali", [Roles.Helpdesk], ct)).Code);
        await chat.PollAsync(0, ct);
        return new World(chat, tg, teams, alerts, threats, clock, secret);
    }

    private static IEnumerable<TgButton> Flat(IReadOnlyList<IReadOnlyList<TgButton>>? b) => b?.SelectMany(r => r) ?? [];

    private static (long Id, string Rm, string Iso) Card(World w)
    {
        var card = Assert.Single(w.Tg.Sent, s => s.Chat == Boss && Flat(s.Buttons).Any(b => b.Data?.StartsWith("t:", StringComparison.Ordinal) == true));
        var buttons = Flat(card.Buttons).ToList();
        return (card.Id, buttons.Single(b => b.Data?.StartsWith("t:rm:", StringComparison.Ordinal) == true).Data!,
            buttons.Single(b => b.Data?.StartsWith("t:iso:", StringComparison.Ordinal) == true).Data!);
    }

    [Fact]
    public async Task Threat_card_goes_to_device_admins_and_shows_who_acted()
    {
        var w = await SetupAsync();
        var ct = CancellationToken.None;
        w.Alerts.Raise(AgentKey, Severity.Critical, "security", "PC01: 1 active threat(s) detected", "Trojan:Win32/Test", "PC01");
        w.Alerts.Raise("disk:PC01:C", Severity.Warning, "disk", "PC01 C: almost full");
        await w.Chat.SyncAsync(ct);
        await w.Chat.SyncAsync(ct);

        var (id, rm, _) = Card(w);
        Assert.Contains("PC01", w.Tg.Sent.Single(s => s.Id == id).Text);
        Assert.Contains(Flat(w.Tg.Sent.Single(s => s.Id == id).Buttons), b => b.Url == "https://sg.contoso.local:8443/devices");
        Assert.True(rm.Length < 64);
        Assert.DoesNotContain(w.Tg.Sent, s => s.Chat == Ali && s.Buttons is not null); // no device rights
        var post = Assert.Single(w.Teams.Posted);
        Assert.Contains("PC01", post.ToJsonString());
        Assert.Contains("Open in ServerGuard", post.ToJsonString());

        // A link without device rights cannot use a forged press.
        w.Tg.Press(Ali, rm);
        await w.Chat.PollAsync(0, ct);
        Assert.Empty(w.Threats.Ran);

        w.Tg.Press(Boss, rm);
        await w.Chat.PollAsync(0, ct);
        Assert.Equal((AgentKey, "rm", @"CONTOSO\boss"), Assert.Single(w.Threats.Ran));
        var edit = w.Tg.Edited.Last(e => e.Id == id);
        Assert.Contains("Removing threats on PC01", edit.Text);
        Assert.Contains(@"CONTOSO\boss", edit.Text);
        Assert.NotNull(w.Tg.EditedButtons.Last()); // the card keeps its buttons while the alert is open
    }

    [Fact]
    public async Task Isolate_needs_the_authenticator_code_then_offers_release()
    {
        var w = await SetupAsync();
        var ct = CancellationToken.None;
        w.Alerts.Raise(AgentKey, Severity.Critical, "security", "PC01: 1 active threat(s) detected", null, "PC01");
        await w.Chat.SyncAsync(ct);
        var (_, _, iso) = Card(w);

        w.Tg.Press(Boss, iso);
        await w.Chat.PollAsync(0, ct);
        Assert.Empty(w.Threats.Ran);
        Assert.Contains("6-digit", w.Tg.LastTo(Boss));

        var good = Totp.Compute(w.Secret, w.Clock.GetUtcNow());
        w.Tg.Message(Boss, good == "000000" ? "111111" : "000000");
        await w.Chat.PollAsync(0, ct);
        Assert.Empty(w.Threats.Ran);
        Assert.Contains("Wrong code", w.Tg.LastTo(Boss));

        w.Tg.Message(Boss, good);
        await w.Chat.PollAsync(0, ct);
        Assert.Equal("iso", Assert.Single(w.Threats.Ran).Code);
        var release = Assert.Single(Flat(w.Tg.Sent.Last(s => s.Chat == Boss).Buttons)).Data!;
        Assert.StartsWith("t:uni:", release);

        // The same code again does not isolate twice: a new press is needed.
        w.Tg.Message(Boss, good);
        await w.Chat.PollAsync(0, ct);
        Assert.Single(w.Threats.Ran);
    }

    [Fact]
    public async Task Resolved_or_old_alerts_close_their_cards()
    {
        var w = await SetupAsync();
        var ct = CancellationToken.None;
        w.Alerts.Raise(AgentKey, Severity.Critical, "security", "PC01: 1 active threat(s) detected", null, "PC01");
        await w.Chat.SyncAsync(ct);
        var (id, rm, _) = Card(w);

        w.Alerts.Resolve(AgentKey);
        await w.Chat.SyncAsync(ct);
        var closed = w.Tg.Edited.Last(e => e.Id == id);
        Assert.Contains("Resolved", closed.Text);
        Assert.Null(w.Tg.EditedButtons.Last());
        w.Tg.Press(Boss, rm);
        await w.Chat.PollAsync(0, ct);
        Assert.Empty(w.Threats.Ran);
        Assert.Contains("no longer open", w.Tg.Answers.Last());

        // Buttons stop working 24 hours after the card went out.
        var key2 = "defender-threat:" + Guid.NewGuid();
        w.Alerts.Raise(key2, Severity.Critical, "security", "PC02: 1 active threat(s) detected", null, "PC02");
        await w.Chat.SyncAsync(ct);
        var card2 = w.Tg.Sent.Last(s => s.Chat == Boss && s.Text.Contains("PC02"));
        w.Clock.Now = w.Clock.Now.AddHours(25);
        await w.Chat.SyncAsync(ct);
        Assert.Contains("expired", w.Tg.Edited.Last(e => e.Id == card2.Id).Text);
        w.Tg.Press(Boss, Flat(card2.Buttons).First(b => b.Data is not null).Data!);
        await w.Chat.PollAsync(0, ct);
        Assert.Empty(w.Threats.Ran);

        // An alert that is already older than a day gets no card.
        var before = w.Tg.Sent.Count;
        w.Alerts.Raise("defender-threat:" + Guid.NewGuid(), Severity.Critical, "security", "PC03: old", null, "PC03");
        w.Clock.Now = w.Clock.Now.AddHours(25);
        await w.Chat.SyncAsync(ct);
        Assert.DoesNotContain(w.Tg.Sent.Skip(before), s => s.Text.Contains("PC03"));
    }

    [Fact]
    public async Task The_card_acts_on_the_device_chosen_when_it_was_sent()
    {
        var w = await SetupAsync();
        var ct = CancellationToken.None;
        w.Alerts.Raise(AgentKey, Severity.Critical, "security", "PC01: 1 active threat(s) detected", null, "PC01");
        await w.Chat.SyncAsync(ct);
        var (_, rm, _) = Card(w);
        w.Threats.NextTarget = "a:OTHER-PC"; // a later event would point somewhere else
        w.Tg.Press(Boss, rm);
        await w.Chat.PollAsync(0, ct);
        Assert.Equal("a:PC01", Assert.Single(w.Threats.Targets));
    }

    [Fact]
    public async Task A_used_code_cannot_be_used_again_for_another_action()
    {
        var w = await SetupAsync();
        var ct = CancellationToken.None;
        w.Alerts.Raise(AgentKey, Severity.Critical, "security", "PC01: 1 active threat(s) detected", null, "PC01");
        w.Alerts.Raise("defender-threat:" + Guid.NewGuid(), Severity.Critical, "security", "PC02: 1 active threat(s) detected", null, "PC02");
        await w.Chat.SyncAsync(ct);
        var isos = w.Tg.Sent.Where(s => s.Chat == Boss).SelectMany(s => Flat(s.Buttons)).Where(b => b.Data?.StartsWith("t:iso:", StringComparison.Ordinal) == true).ToList();
        Assert.Equal(2, isos.Count);
        var code = Totp.Compute(w.Secret, w.Clock.GetUtcNow());
        w.Tg.Press(Boss, isos[0].Data!);
        w.Tg.Message(Boss, code);
        w.Tg.Press(Boss, isos[1].Data!);
        w.Tg.Message(Boss, code);
        await w.Chat.PollAsync(0, ct);
        Assert.Single(w.Threats.Ran);
        Assert.Contains("already used", w.Tg.LastTo(Boss));
    }

    [Fact]
    public async Task Relinking_the_Telegram_account_drops_a_pending_code_wait()
    {
        var w = await SetupAsync();
        var ct = CancellationToken.None;
        w.Alerts.Raise(AgentKey, Severity.Critical, "security", "PC01: 1 active threat(s) detected", null, "PC01");
        await w.Chat.SyncAsync(ct);
        var (_, _, iso) = Card(w);
        w.Tg.Press(Boss, iso);
        await w.Chat.PollAsync(0, ct);
        w.Tg.Message(Boss, (await w.Chat.NewCodeAsync(@"CONTOSOoss", [Roles.SuperAdmin], ct)).Code); // linked again
        await w.Chat.PollAsync(0, ct);
        w.Tg.Message(Boss, Totp.Compute(w.Secret, w.Clock.GetUtcNow()));
        await w.Chat.PollAsync(0, ct);
        Assert.Empty(w.Threats.Ran);
    }

    [Fact]
    public async Task Isolate_needs_roles_refreshed_within_a_week()
    {
        var w = await SetupAsync();
        var ct = CancellationToken.None;
        w.Clock.Now = w.Clock.Now.AddDays(8); // the link is still active (30 days) but its roles are old
        w.Alerts.Raise(AgentKey, Severity.Critical, "security", "PC01: 1 active threat(s) detected", null, "PC01");
        await w.Chat.SyncAsync(ct);
        var (_, rm, iso) = Card(w);
        w.Tg.Press(Boss, iso);
        await w.Chat.PollAsync(0, ct);
        Assert.Contains("Open ServerGuard", w.Tg.Answers.Last());
        w.Tg.Press(Boss, rm);
        await w.Chat.PollAsync(0, ct);
        Assert.Equal("rm", Assert.Single(w.Threats.Ran).Code);
    }
}
