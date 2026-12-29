using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.ChatApprovals;
using ServerGuard.Core.Security;
using ServerGuard.Core.Software;
using ServerGuard.Governance.Approvals;
using ServerGuard.Core.Crypto;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class ChatInstallCodeTests : IDisposable
{
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _dir = new();
    private const long Tech = 222, Boss = 111, Stranger = 999;

    private sealed class FakeCodes : IInstallCodeChat
    {
        public List<(string User, IReadOnlyList<string> Roles, string Device)> Calls { get; } = [];
        public Task<string> ChatReplyAsync(string user, IReadOnlyList<string> roles, string deviceText, CancellationToken ct)
        {
            Calls.Add((user, roles, deviceText));
            return Task.FromResult(deviceText.Length == 0 ? "usage" : $"🔐 Install code for {deviceText}: 482 913");
        }
    }

    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 12, 29, 10, 0, 0, TimeSpan.Zero));
    private readonly FakeTelegram _tg = new();
    private readonly FakeCodes _codes = new();
    private readonly ChatApprovalService _chat;

    public ChatInstallCodeTests()
    {
        JsonFile.DataDirectory = _dir.Path;
        var box = new SecretBox(new FakeMachineProtector());
        var notifier = new Notifier(box, NullLogger<Notifier>.Instance);
        notifier.Save(new NotificationSettings(Telegram: new TelegramSettings(false, "123:ABC", null)));
        var approvals = new ApprovalService(BitLockerServiceTests.Alerts(), _clock);
        _chat = new ChatApprovalService(approvals, notifier, box, new MemoryMfaStore(), new ListAuditLog(), _tg, new FakeTeams(), _clock,
            NullLogger<ChatApprovalService>.Instance, installCodes: () => _codes);
        _chat.SaveSettings(new ChatApprovalSettings(Telegram: true, LinkDays: 30));
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }

    private async Task Link(long chat, string user, string role)
    {
        var code = await _chat.NewCodeAsync(user, [role], CancellationToken.None);
        _tg.Message(chat, code.Code);
        await _chat.PollAsync(0, CancellationToken.None);
    }

    private async Task<string> Send(long chat, string text)
    {
        _tg.Message(chat, text);
        await _chat.PollAsync(0, CancellationToken.None);
        return _tg.LastTo(chat);
    }

    [Fact]
    public async Task Install_command_asks_the_code_service_with_the_link_roles()
    {
        await Link(Tech, @"CONTOSO\tech1", Roles.Helpdesk);
        var reply = await Send(Tech, "/install PC-12");
        Assert.Contains("PC-12", reply);
        Assert.Contains("482 913", reply);
        var call = Assert.Single(_codes.Calls);
        Assert.Equal(@"CONTOSO\tech1", call.User);
        Assert.Equal([Roles.Helpdesk], call.Roles);
        Assert.Equal("PC-12", call.Device);
    }

    [Fact]
    public async Task Install_without_device_gets_usage()
    {
        await Link(Tech, @"CONTOSO\tech1", Roles.Helpdesk);
        Assert.Equal("usage", await Send(Tech, "/install"));
    }

    [Fact]
    public async Task Stale_roles_get_no_code()
    {
        await Link(Tech, @"CONTOSO\tech1", Roles.Helpdesk);
        _clock.Now += TimeSpan.FromDays(8);
        var reply = await Send(Tech, "/install PC-12");
        Assert.Contains("Open ServerGuard once", reply);
        Assert.Empty(_codes.Calls);
    }

    [Fact]
    public async Task Unlinked_account_gets_no_code()
    {
        var reply = await Send(Stranger, "/install PC-12");
        Assert.Contains("not linked", reply);
        Assert.Empty(_codes.Calls);
    }

    [Fact]
    public async Task Messages_to_a_user_and_to_a_role()
    {
        await Link(Tech, @"CONTOSO\tech1", Roles.Helpdesk);
        await Link(Boss, @"CONTOSO\boss", Roles.SuperAdmin);
        await Link(333, @"CONTOSO\boss2", Roles.SuperAdmin);
        Assert.True(await _chat.MessageUserAsync(@"contoso\TECH1", "pin 731 205", CancellationToken.None));
        Assert.Equal("pin 731 205", _tg.LastTo(Tech));
        Assert.False(await _chat.MessageUserAsync(@"CONTOSO\nobody", "x", CancellationToken.None));
        Assert.Equal(1, await _chat.MessageRoleAsync(Roles.SuperAdmin, "info", @"CONTOSO\boss", CancellationToken.None));
        Assert.Equal("info", _tg.LastTo(333));
        Assert.NotEqual("info", _tg.LastTo(Boss));
    }
}
