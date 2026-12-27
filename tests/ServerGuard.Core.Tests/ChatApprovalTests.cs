using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.ChatApprovals;
using ServerGuard.Core.Crypto;
using ServerGuard.Core.Security;
using ServerGuard.Governance.Approvals;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

internal sealed class FakeTelegram : ITelegramApi
{
    private readonly Lock _gate = new();
    private long _nextId = 100;
    public Queue<TgUpdate> Incoming { get; } = new();
    public List<(long Chat, long Id, string Text, IReadOnlyList<IReadOnlyList<TgButton>>? Buttons)> Sent { get; } = [];
    public List<(long Chat, long Id, string Text)> Edited { get; } = [];
    public List<string?> Answers { get; } = [];
    private long _update;

    public void Message(long from, string text) =>
        Incoming.Enqueue(new TgUpdate(++_update, new TgUser(from, "u" + from, null), from, "private", text));

    public void Press(long from, string data) =>
        Incoming.Enqueue(new TgUpdate(++_update, new TgUser(from, "u" + from, null), from, "private", null, "cb" + _update, data, 1));

    public string LastTo(long chat)
    {
        lock (_gate) return Sent.Last(s => s.Chat == chat).Text;
    }

    public Task<IReadOnlyList<TgUpdate>> GetUpdatesAsync(string token, long offset, int timeoutSeconds, CancellationToken ct)
    {
        var list = new List<TgUpdate>();
        while (Incoming.TryDequeue(out var u)) if (u.UpdateId >= offset) list.Add(u);
        return Task.FromResult<IReadOnlyList<TgUpdate>>(list);
    }

    public Task<long> SendAsync(string token, long chatId, string text, IReadOnlyList<IReadOnlyList<TgButton>>? buttons, CancellationToken ct)
    {
        lock (_gate)
        {
            Sent.Add((chatId, ++_nextId, text, buttons));
            return Task.FromResult(_nextId);
        }
    }

    public List<IReadOnlyList<IReadOnlyList<TgButton>>?> EditedButtons { get; } = [];

    public Task EditAsync(string token, long chatId, long messageId, string text, IReadOnlyList<IReadOnlyList<TgButton>>? buttons, CancellationToken ct)
    {
        lock (_gate)
        {
            Edited.Add((chatId, messageId, text));
            EditedButtons.Add(buttons);
        }
        return Task.CompletedTask;
    }

    public Task AnswerAsync(string token, string callbackId, string? text, CancellationToken ct)
    {
        lock (_gate) Answers.Add(text);
        return Task.CompletedTask;
    }

    public Task<string?> BotNameAsync(string token, CancellationToken ct) => Task.FromResult<string?>("sg_test_bot");
}

internal sealed class FakeTeams : ITeamsApi
{
    public List<JsonObject> Posted { get; } = [];
    public Task PostAsync(string url, JsonObject payload, CancellationToken ct)
    {
        lock (Posted) Posted.Add(payload);
        return Task.CompletedTask;
    }
}

internal sealed class MemoryMfaStore : IMfaStore
{
    public Dictionary<string, MfaRecord> Records { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Task<MfaRecord?> GetAsync(string user, CancellationToken ct = default) => Task.FromResult(Records.GetValueOrDefault(user));
    public Task SaveAsync(MfaRecord record, CancellationToken ct = default) { Records[record.User] = record; return Task.CompletedTask; }
    public Task DeleteAsync(string user, CancellationToken ct = default) { Records.Remove(user); return Task.CompletedTask; }
}

public class TelegramParseTests
{
    [Fact]
    public void Reads_messages_and_button_presses()
    {
        using var msg = JsonDocument.Parse("""{"update_id":5,"message":{"message_id":9,"from":{"id":42,"first_name":"Omar","username":"omar_it"},"chat":{"id":42,"type":"private"},"text":"/start 12345678"}}""");
        var m = TelegramApi.Parse(msg.RootElement);
        Assert.Equal(5, m.UpdateId);
        Assert.Equal(42, m.From!.Id);
        Assert.Equal("@omar_it", m.From.Display);
        Assert.Equal("private", m.ChatType);
        Assert.Equal("/start 12345678", m.Text);
        Assert.Null(m.CallbackId);

        using var cb = JsonDocument.Parse("""{"update_id":6,"callback_query":{"id":"777","from":{"id":42,"first_name":"Omar"},"data":"a:0123","message":{"message_id":11,"chat":{"id":42,"type":"private"}}}}""");
        var c = TelegramApi.Parse(cb.RootElement);
        Assert.Equal("777", c.CallbackId);
        Assert.Equal("a:0123", c.CallbackData);
        Assert.Equal(11, c.CallbackMessageId);
        Assert.Equal("Omar", c.From!.Display);

        using var other = JsonDocument.Parse("""{"update_id":7,"edited_message":{}}""");
        Assert.Null(TelegramApi.Parse(other.RootElement).From);
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class ChatApprovalServiceTests : IDisposable
{
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _dir = new();

    public ChatApprovalServiceTests() => JsonFile.DataDirectory = _dir.Path;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }

    private const long Boss = 111, Ali = 333, Stranger = 999;

    [Fact]
    public async Task Approvers_decide_in_Telegram_with_their_authenticator_code_and_Teams_gets_cards()
    {
        var ct = CancellationToken.None;
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 8, 10, 0, 0, TimeSpan.Zero));
        var box = new SecretBox(new FakeMachineProtector());
        var notifier = new Notifier(box, NullLogger<Notifier>.Instance);
        var approvals = new ApprovalService(BitLockerServiceTests.Alerts(), clock);
        approvals.SaveSettings(new ApprovalSettings(["offboard"], [Roles.SuperAdmin]));
        var tg = new FakeTelegram();
        var teams = new FakeTeams();
        var mfa = new MemoryMfaStore();
        var audit = new ListAuditLog();
        var secret = Totp.GenerateSecret();
        await mfa.SaveAsync(new MfaRecord(@"CONTOSO\boss", secret, true, clock.GetUtcNow()));
        var chat = new ChatApprovalService(approvals, notifier, box, mfa, audit, tg, teams, clock, NullLogger<ChatApprovalService>.Instance);

        // Settings: Telegram needs the bot token of the notification settings; URLs must be https.
        Assert.Throws<ArgumentException>(() => chat.SaveSettings(new ChatApprovalSettings(Telegram: true)));
        notifier.Save(new NotificationSettings(Telegram: new TelegramSettings(false, "123:ABC", null)));
        Assert.Throws<ArgumentException>(() => chat.SaveSettings(new ChatApprovalSettings(Teams: true, TeamsUrl: "http://teams.example/hook")));
        Assert.Throws<ArgumentException>(() => chat.SaveSettings(new ChatApprovalSettings(PublicUrl: "https://sg:8443/?x=1")));
        var saved = chat.SaveSettings(new ChatApprovalSettings(Telegram: true, Teams: true, TeamsUrl: "https://teams.example/hook", PublicUrl: "https://sg.contoso.local:8443/"));
        Assert.Equal(ChatApprovalService.Masked, saved.TeamsUrl);
        Assert.DoesNotContain("teams.example", File.ReadAllText(_dir.File("chat", "settings.json"))); // stored encrypted
        chat.SaveSettings(saved with { LinkDays = 30 }); // saving the masked value keeps the stored URL
        Assert.Equal("https://teams.example/hook", chat.Settings().TeamsUrl);

        // Linking: a one-time code from ServerGuard, sent to the bot.
        var code = await chat.NewCodeAsync(@"CONTOSO\boss", [Roles.SuperAdmin], ct);
        Assert.Equal($"https://t.me/sg_test_bot?start={code.Code}", code.DeepLink);
        tg.Message(Stranger, "12345678");
        tg.Message(Boss, "/start " + code.Code);
        var aliCode = await chat.NewCodeAsync(@"CONTOSO\ali", [Roles.Helpdesk], ct);
        tg.Message(Ali, aliCode.Code);
        Assert.Equal(3, await chat.PollAsync(0, ct));
        Assert.Contains("Wrong or expired", tg.LastTo(Stranger));
        Assert.Contains(@"Linked to CONTOSO\boss", tg.LastTo(Boss));
        tg.Message(Stranger, code.Code); // single use
        await chat.PollAsync(0, ct);
        Assert.Contains("Wrong or expired", tg.LastTo(Stranger));
        Assert.Equal(2, chat.AllLinks().Count);
        Assert.True(chat.AllLinks().Single(l => l.User == @"CONTOSO\boss").CanApprove);

        // A pending request reaches the approver (not the requester) once, with buttons; Teams gets a card with an Open link.
        var a = approvals.Create("offboard", "POST", "/api/lifecycle/offboard", null, """{"samAccountName":"mona"}""", @"CONTOSO\ali", null, "left the company");
        await chat.SyncAsync(ct);
        await chat.SyncAsync(ct);
        var toBoss = Assert.Single(tg.Sent, s => s.Chat == Boss && s.Buttons is not null);
        Assert.DoesNotContain(tg.Sent, s => s.Chat == Ali && s.Buttons is not null);
        Assert.Contains("left the company", toBoss.Text);
        Assert.Equal($"a:{a.Id:N}", toBoss.Buttons![0][0].Data);
        Assert.Equal($"https://sg.contoso.local:8443/approvals?id={a.Id}", toBoss.Buttons[1][0].Url);
        var card = Assert.Single(teams.Posted);
        Assert.Contains($"approvals?id={a.Id}", card.ToJsonString());
        Assert.Contains("application/vnd.microsoft.card.adaptive", card.ToJsonString());

        // Strangers cannot press; approving asks for the authenticator code; a wrong code is refused and audited.
        tg.Press(Stranger, $"a:{a.Id:N}");
        tg.Press(Boss, $"a:{a.Id:N}");
        await chat.PollAsync(0, ct);
        Assert.Contains("not linked", tg.Answers[0]);
        Assert.Contains("6-digit", tg.LastTo(Boss));
        var good = Totp.Compute(secret, clock.GetUtcNow());
        var bad = good == "000000" ? "111111" : "000000";
        tg.Message(Boss, bad);
        await chat.PollAsync(0, ct);
        Assert.Contains("Wrong code", tg.LastTo(Boss));
        Assert.Equal(ApprovalStatus.Pending, approvals.Get(a.Id).Status);
        Assert.Contains(audit.Events, e => e.Action == "approval.telegram.code" && !e.Success);
        tg.Message(Boss, good);
        await chat.PollAsync(0, ct);
        var decided = approvals.Get(a.Id);
        Assert.Equal(ApprovalStatus.Approved, decided.Status);
        Assert.Equal(@"CONTOSO\boss", decided.DecidedBy);
        Assert.Equal("via Telegram", decided.Note);
        Assert.Contains(audit.Events, e => e.Action == "approval.approve" && e.Actor == @"CONTOSO\boss" && e.Details!.Contains("via Telegram"));

        // The approver's message is updated, the requester is told, Teams gets the outcome.
        await chat.SyncAsync(ct);
        Assert.Contains(tg.Edited, e => e.Chat == Boss && e.Text.Contains("Approved"));
        Assert.Contains("Run it from the Approvals page", tg.LastTo(Ali));
        Assert.Equal(2, teams.Posted.Count);
        Assert.Contains("Approved", teams.Posted[1].ToJsonString());

        // Reject is one tap; a requester cannot approve their own request; a second press after the decision fails.
        var b = approvals.Create("offboard", "POST", "/api/lifecycle/offboard", null, """{"samAccountName":"sara"}""", @"CONTOSO\ali", null);
        var own = approvals.Create("offboard", "POST", "/api/lifecycle/offboard", null, """{"samAccountName":"hany"}""", @"CONTOSO\boss", null);
        await chat.SyncAsync(ct);
        Assert.DoesNotContain(tg.Sent, s => s.Chat == Boss && s.Text.Contains("hany"));
        tg.Press(Boss, $"r:{b.Id:N}");
        tg.Press(Boss, $"r:{own.Id:N}");
        tg.Press(Boss, $"r:{b.Id:N}");
        await chat.PollAsync(0, ct);
        Assert.Equal(ApprovalStatus.Rejected, approvals.Get(b.Id).Status);
        Assert.Contains("cannot approve your own", tg.Answers[^2]);
        Assert.Contains("already rejected", tg.Answers[^1]);

        // Brute force: five wrong codes lock the chat for 15 minutes, even with the right code.
        var c = approvals.Create("offboard", "POST", "/api/lifecycle/offboard", null, """{"samAccountName":"nour"}""", @"CONTOSO\ali", null);
        tg.Press(Boss, $"a:{c.Id:N}");
        for (var i = 0; i < 5; i++) tg.Message(Boss, bad);
        await chat.PollAsync(0, ct);
        tg.Message(Boss, Totp.Compute(secret, clock.GetUtcNow()));
        await chat.PollAsync(0, ct);
        Assert.Contains("Too many wrong codes", tg.LastTo(Boss));
        Assert.Equal(ApprovalStatus.Pending, approvals.Get(c.Id).Status);

        // Opening ServerGuard refreshes the link; without that it expires after LinkDays.
        clock.Now = clock.Now.AddDays(31);
        tg.Press(Boss, $"r:{c.Id:N}");
        await chat.PollAsync(0, ct);
        Assert.Contains("expired", tg.Answers[^1]);
        var mine = await chat.MineAsync(@"CONTOSO\boss", [Roles.SuperAdmin], ct);
        Assert.True(mine.Link!.Active);
        Assert.True(mine.CanApprove);

        // Unlink from the chat.
        tg.Message(Boss, "/unlink");
        await chat.PollAsync(0, ct);
        Assert.Null((await chat.MineAsync(@"CONTOSO\boss", [Roles.SuperAdmin], ct)).Link);
        Assert.Contains(audit.Events, e => e.Action == "approval.telegram.link");
    }
}
