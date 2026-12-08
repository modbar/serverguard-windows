using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Governance.Approvals;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.ChatApprovals;

/// <param name="Telegram">Send pending requests to the approvers who linked their Telegram (uses the bot of the notification settings).</param>
/// <param name="RequireCode">Approving from Telegram needs the 6-digit code of the approver's ServerGuard authenticator app.</param>
/// <param name="TeamsUrl">Teams Workflows/incoming-webhook URL (stored encrypted, shown masked).</param>
/// <param name="PublicUrl">How people reach ServerGuard (https://server:8443): used for the "Open" buttons.</param>
/// <param name="LinkDays">A Telegram link stops working this many days after the approver last opened ServerGuard.</param>
public sealed record ChatApprovalSettings(
    bool Telegram = false, bool RequireCode = true, bool Teams = false, string? TeamsUrl = null, string? PublicUrl = null,
    int LinkDays = 30, bool NotifyRequester = true);

public sealed class ChatLink
{
    public string User { get; set; } = "";
    /// <summary>ServerGuard roles when the user last opened ServerGuard (roles come from AD groups at sign-in).</summary>
    public List<string> Roles { get; set; } = [];
    public long TelegramId { get; set; }
    public string? TelegramName { get; set; }
    public DateTimeOffset LinkedUtc { get; set; }
    public DateTimeOffset RefreshedUtc { get; set; }
}

public sealed record ChatLinkView(string User, string? TelegramName, DateTimeOffset LinkedUtc, DateTimeOffset RefreshedUtc, DateTimeOffset ExpiresUtc, bool Active, bool CanApprove);

public sealed record LinkCode(string Code, DateTimeOffset ExpiresUtc, string? DeepLink);

public sealed record MyChatStatus(bool TelegramEnabled, string? BotName, ChatLinkView? Link, bool CanApprove);

public sealed record ChatSent(long ChatId, long MessageId);

/// <summary>Sends approvals to Telegram and Teams, and carries out decisions made in Telegram.</summary>
public sealed class ChatApprovalService(
    ApprovalService approvals, Notifier notifier, SecretBox secrets, IMfaStore mfa, IAuditLog audit,
    ITelegramApi telegram, ITeamsApi teams, TimeProvider clock, ILogger<ChatApprovalService> logger,
    Func<Approval, bool, string, IReadOnlyList<string>, string?, CancellationToken, Task>? decideElevation = null)
{
    public const string Masked = "********";
    private const int MaxCodeFailures = 5;

    private sealed class State
    {
        public long Offset { get; set; }
        public Dictionary<Guid, List<ChatSent>> Sent { get; set; } = [];
        public List<Guid> TeamsPosted { get; set; } = [];
        public List<Guid> Finished { get; set; } = [];
    }

    private readonly string _settingsFile = JsonFile.PathOf("chat", "settings.json");
    private readonly string _linksFile = JsonFile.PathOf("chat", "links.json");
    private readonly string _stateFile = JsonFile.PathOf("chat", "state.json");
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Lock _memory = new();
    private readonly Dictionary<string, (string User, List<string> Roles, DateTimeOffset Expires)> _codes = [];
    private readonly Dictionary<long, (Guid Approval, DateTimeOffset Expires)> _awaiting = [];
    private readonly Dictionary<long, (int Count, DateTimeOffset Since)> _failures = [];
    private string? _botName;

    // ---------------- settings ----------------

    public ChatApprovalSettings Settings()
    {
        var s = JsonFile.Load<ChatApprovalSettings>(_settingsFile) ?? new ChatApprovalSettings();
        return s with { TeamsUrl = secrets.Unprotect(s.TeamsUrl) };
    }

    public ChatApprovalSettings MaskedSettings()
    {
        var s = Settings();
        return s with { TeamsUrl = string.IsNullOrEmpty(s.TeamsUrl) ? null : Masked };
    }

    public ChatApprovalSettings SaveSettings(ChatApprovalSettings s)
    {
        var current = Settings();
        var url = string.IsNullOrWhiteSpace(s.TeamsUrl) ? null : s.TeamsUrl.Trim() == Masked ? current.TeamsUrl : s.TeamsUrl.Trim();
        if (url is not null && (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)) throw new ArgumentException("The Teams URL must start with https://.");
        if (s.Teams && url is null) throw new ArgumentException("Paste the Teams webhook URL first.");
        var pub = string.IsNullOrWhiteSpace(s.PublicUrl) ? null : s.PublicUrl.Trim().TrimEnd('/');
        if (pub is not null && (!Uri.TryCreate(pub, UriKind.Absolute, out var p) || p.Scheme != Uri.UriSchemeHttps || p.Query.Length > 0))
            throw new ArgumentException("The ServerGuard address must look like https://server.company.local:8443");
        if (s.LinkDays is < 1 or > 365) throw new ArgumentException("Link days must be 1-365.");
        if (s.Telegram && string.IsNullOrWhiteSpace(notifier.Load().Telegram?.BotToken))
            throw new ArgumentException("Add the Telegram bot token in Settings > Notifications first.");
        var clean = s with { TeamsUrl = url, PublicUrl = pub };
        JsonFile.Save(_settingsFile, clean with { TeamsUrl = secrets.Protect(url) });
        return clean with { TeamsUrl = url is null ? null : Masked };
    }

    private string? BotToken() => notifier.Load().Telegram?.BotToken is { Length: > 0 } t ? t : null;

    // ---------------- links ----------------

    private List<ChatLink> Links() => JsonFile.Load<List<ChatLink>>(_linksFile) ?? [];

    private void SaveLinks(List<ChatLink> links) => JsonFile.Save(_linksFile, links);

    private bool Active(ChatLink l, ChatApprovalSettings s) => clock.GetUtcNow() < l.RefreshedUtc.AddDays(s.LinkDays);

    private ChatLinkView View(ChatLink l, ChatApprovalSettings s) =>
        new(l.User, l.TelegramName, l.LinkedUtc, l.RefreshedUtc, l.RefreshedUtc.AddDays(s.LinkDays), Active(l, s), ApprovalService.CanApprove(l.Roles, approvals.Settings()));

    public IReadOnlyList<ChatLinkView> AllLinks()
    {
        var s = Settings();
        return [.. Links().OrderBy(l => l.User, StringComparer.OrdinalIgnoreCase).Select(l => View(l, s))];
    }

    /// <summary>The signed-in user's link; opening ServerGuard refreshes the roles and the expiry of the link.</summary>
    public async Task<MyChatStatus> MineAsync(string user, IReadOnlyList<string> roles, CancellationToken ct)
    {
        var s = Settings();
        ChatLink? link;
        await _gate.WaitAsync(ct);
        try
        {
            var links = Links();
            link = links.FirstOrDefault(l => ApprovalService.SameUser(l.User, user));
            if (link is not null)
            {
                link.Roles = [.. roles];
                link.RefreshedUtc = clock.GetUtcNow();
                SaveLinks(links);
            }
        }
        finally { _gate.Release(); }
        return new MyChatStatus(s.Telegram && BotToken() is not null, s.Telegram ? await BotNameAsync(ct) : null,
            link is null ? null : View(link, s), ApprovalService.CanApprove(roles, approvals.Settings()));
    }

    private async Task<string?> BotNameAsync(CancellationToken ct)
    {
        if (_botName is not null || BotToken() is not { } token) return _botName;
        try { _botName = await telegram.BotNameAsync(token, ct); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException) { logger.LogWarning(ex, "Telegram getMe failed"); }
        return _botName;
    }

    /// <summary>A one-time code (10 minutes) the user sends to the bot to link their Telegram.</summary>
    public async Task<LinkCode> NewCodeAsync(string user, IReadOnlyList<string> roles, CancellationToken ct)
    {
        if (!Settings().Telegram || BotToken() is null) throw new InvalidOperationException("Telegram approvals are not switched on.");
        var code = RandomNumberGenerator.GetInt32(10_000_000, 100_000_000).ToString(CultureInfo.InvariantCulture);
        var expires = clock.GetUtcNow().AddMinutes(10);
        lock (_memory)
        {
            foreach (var k in _codes.Where(c => ApprovalService.SameUser(c.Value.User, user) || c.Value.Expires < clock.GetUtcNow()).Select(c => c.Key).ToList()) _codes.Remove(k);
            _codes[code] = (user, [.. roles], expires);
        }
        var bot = await BotNameAsync(ct);
        return new LinkCode(code, expires, bot is null ? null : $"https://t.me/{bot}?start={code}");
    }

    public async Task<bool> UnlinkAsync(string user, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var links = Links();
            if (links.RemoveAll(l => ApprovalService.SameUser(l.User, user)) == 0) return false;
            SaveLinks(links);
            return true;
        }
        finally { _gate.Release(); }
    }

    // ---------------- messages ----------------

    private static string Local(DateTimeOffset t) => t.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

    public static string RequestText(Approval a) =>
        $"🔐 مطلوب موافقة / Approval needed\n\n{a.Kind}\nطلب من / Requested by: {a.RequestedBy}\n{a.Summary}" +
        (a.Reason is { Length: > 0 } r ? $"\nالسبب / Reason: {r}" : "") + $"\n{Local(a.RequestedUtc)}";

    public static string Outcome(Approval a) => a.Status switch
    {
        ApprovalStatus.Approved or ApprovalStatus.Used => $"✅ اتوافق عليه / Approved — {a.DecidedBy}{(a.Note is { Length: > 0 } n ? $" ({n})" : "")}",
        ApprovalStatus.Rejected => $"❌ اترفض / Rejected — {a.DecidedBy}{(a.Note is { Length: > 0 } n ? $" ({n})" : "")}",
        ApprovalStatus.Expired => "⌛ انتهت المهلة / Expired",
        ApprovalStatus.Cancelled => "🚫 اتلغى / Cancelled by the requester",
        _ => a.Status,
    };

    private string? OpenUrl(ChatApprovalSettings s, Guid id) => s.PublicUrl is { } p ? $"{p}/approvals?id={id}" : null;

    public static JsonObject TeamsCard(Approval a, string? openUrl, bool decided)
    {
        var facts = new JsonArray
        {
            new JsonObject { ["title"] = "Requested by", ["value"] = a.RequestedBy },
            new JsonObject { ["title"] = "Action", ["value"] = a.Kind },
            new JsonObject { ["title"] = "Details", ["value"] = a.Summary ?? "" },
        };
        if (a.Reason is { Length: > 0 } reason) facts.Add(new JsonObject { ["title"] = "Reason", ["value"] = reason });
        var body = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "TextBlock", ["wrap"] = true, ["weight"] = "Bolder", ["size"] = "Medium",
                ["text"] = decided ? $"{Outcome(a)}: {a.Kind}" : $"🔐 Approval needed: {a.Kind}",
            },
            new JsonObject { ["type"] = "FactSet", ["facts"] = facts },
        };
        var card = new JsonObject
        {
            ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json", ["type"] = "AdaptiveCard", ["version"] = "1.4", ["body"] = body,
        };
        if (openUrl is not null && !decided)
            card["actions"] = new JsonArray { new JsonObject { ["type"] = "Action.OpenUrl", ["title"] = "Open in ServerGuard", ["url"] = openUrl } };
        return new JsonObject
        {
            ["type"] = "message",
            ["attachments"] = new JsonArray { new JsonObject { ["contentType"] = "application/vnd.microsoft.card.adaptive", ["content"] = card } },
        };
    }

    // ---------------- outgoing: new and finished requests ----------------

    /// <summary>Sends new pending requests to linked approvers and Teams; updates the messages of decided ones.</summary>
    public async Task SyncAsync(CancellationToken ct)
    {
        var s = Settings();
        var token = s.Telegram ? BotToken() : null;
        var teamsUrl = s.Teams ? s.TeamsUrl : null;
        if (token is null && teamsUrl is null) return;
        await _gate.WaitAsync(ct);
        try
        {
            var st = JsonFile.Load<State>(_stateFile) ?? new State();
            var links = Links();
            var apSettings = approvals.Settings();
            var all = approvals.List();
            var changed = false;

            foreach (var a in all.Where(a => a.Status == ApprovalStatus.Pending && !st.Finished.Contains(a.Id)))
            {
                if (token is not null)
                {
                    var sent = st.Sent.TryGetValue(a.Id, out var list) ? list : st.Sent[a.Id] = [];
                    foreach (var l in links.Where(l => Active(l, s) && ApprovalService.CanApprove(l.Roles, apSettings) && !ApprovalService.SameUser(l.User, a.RequestedBy)))
                    {
                        if (sent.Any(x => x.ChatId == l.TelegramId)) continue;
                        try
                        {
                            List<TgButton> row = [new("✅ موافقة / Approve", Data: $"a:{a.Id:N}"), new("❌ رفض / Reject", Data: $"r:{a.Id:N}")];
                            var buttons = new List<IReadOnlyList<TgButton>> { row };
                            if (OpenUrl(s, a.Id) is { } url) buttons.Add([new TgButton("🔗 افتح / Open", Url: url)]);
                            var id = await telegram.SendAsync(token, l.TelegramId, RequestText(a), buttons, ct);
                            sent.Add(new ChatSent(l.TelegramId, id));
                            changed = true;
                        }
                        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { logger.LogWarning(ex, "Telegram send to {User} failed", l.User); }
                    }
                }
                if (teamsUrl is not null && !st.TeamsPosted.Contains(a.Id))
                {
                    try
                    {
                        await teams.PostAsync(teamsUrl, TeamsCard(a, OpenUrl(s, a.Id), decided: false), ct);
                        st.TeamsPosted.Add(a.Id);
                        changed = true;
                    }
                    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { logger.LogWarning(ex, "Teams post failed"); }
                }
            }

            // Decided, expired or cancelled: update every message that went out, tell the requester, post the outcome.
            var tracked = st.Sent.Keys.Concat(st.TeamsPosted).Distinct().ToList();
            foreach (var id in tracked)
            {
                var a = all.FirstOrDefault(x => x.Id == id);
                if (a is not null && a.Status == ApprovalStatus.Pending) continue;
                if (a is not null)
                {
                    if (token is not null && st.Sent.TryGetValue(id, out var msgs))
                        foreach (var m in msgs)
                        {
                            try { await telegram.EditAsync(token, m.ChatId, m.MessageId, RequestText(a) + "\n\n" + Outcome(a), ct); }
                            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { logger.LogDebug(ex, "Telegram edit failed"); }
                        }
                    if (token is not null && s.NotifyRequester && a.Status is ApprovalStatus.Approved or ApprovalStatus.Rejected
                        && links.FirstOrDefault(l => Active(l, s) && ApprovalService.SameUser(l.User, a.RequestedBy)) is { } requester)
                    {
                        var next = a.Status == ApprovalStatus.Approved
                            ? $"\nشغّله من صفحة الموافقات خلال {apSettings.ExecuteWindowMinutes} دقيقة.\nRun it from the Approvals page within {apSettings.ExecuteWindowMinutes} minutes."
                            : "";
                        try { await telegram.SendAsync(token, requester.TelegramId, $"{Outcome(a)}\n{a.Kind}: {a.Summary}{next}", null, ct); }
                        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { logger.LogDebug(ex, "Telegram notify failed"); }
                    }
                    if (teamsUrl is not null && st.TeamsPosted.Contains(id))
                    {
                        try { await teams.PostAsync(teamsUrl, TeamsCard(a, null, decided: true), ct); }
                        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { logger.LogDebug(ex, "Teams post failed"); }
                    }
                }
                st.Sent.Remove(id);
                st.TeamsPosted.Remove(id);
                st.Finished.Add(id);
                changed = true;
            }
            if (st.Finished.Count > 1000) st.Finished.RemoveRange(0, st.Finished.Count - 1000);
            if (changed) JsonFile.Save(_stateFile, st);
        }
        finally { _gate.Release(); }
    }

    // ---------------- incoming: Telegram ----------------

    /// <summary>Reads what people sent to the bot and acts on it. Returns the number of updates handled.</summary>
    public async Task<int> PollAsync(int timeoutSeconds, CancellationToken ct)
    {
        var s = Settings();
        if (!s.Telegram || BotToken() is not { } token) return 0;
        var offset = (JsonFile.Load<State>(_stateFile) ?? new State()).Offset;
        var updates = await telegram.GetUpdatesAsync(token, offset, timeoutSeconds, ct);
        foreach (var u in updates)
        {
            try { await HandleAsync(token, s, u, ct); }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException) { logger.LogWarning(ex, "Telegram update {Id} failed", u.UpdateId); }
            await _gate.WaitAsync(ct);
            try
            {
                var st = JsonFile.Load<State>(_stateFile) ?? new State();
                st.Offset = Math.Max(st.Offset, u.UpdateId + 1);
                JsonFile.Save(_stateFile, st);
            }
            finally { _gate.Release(); }
        }
        return updates.Count;
    }

    private bool Blocked(long chat)
    {
        lock (_memory)
        {
            if (_failures.TryGetValue(chat, out var f) && clock.GetUtcNow() - f.Since > TimeSpan.FromMinutes(15)) _failures.Remove(chat);
            return _failures.TryGetValue(chat, out f) && f.Count >= MaxCodeFailures;
        }
    }

    private void Failed(long chat)
    {
        lock (_memory) _failures[chat] = _failures.TryGetValue(chat, out var f) ? (f.Count + 1, f.Since) : (1, clock.GetUtcNow());
    }

    private async Task HandleAsync(string token, ChatApprovalSettings s, TgUpdate u, CancellationToken ct)
    {
        if (u.From is not { } from) return;
        ChatLink? link = Links().FirstOrDefault(l => l.TelegramId == from.Id);

        if (u.CallbackId is { } cbId)
        {
            var data = u.CallbackData ?? "";
            if (link is null || !Active(link, s))
            {
                await telegram.AnswerAsync(token, cbId, link is null ? "This Telegram account is not linked to ServerGuard." : "Your link expired: open ServerGuard once to renew it.", ct);
                return;
            }
            if (data.Length != 34 || data[1] != ':' || !Guid.TryParseExact(data[2..], "N", out var id) || data[0] is not ('a' or 'r'))
            {
                await telegram.AnswerAsync(token, cbId, null, ct);
                return;
            }
            if (data[0] == 'r')
            {
                await telegram.AnswerAsync(token, cbId, await DecideAsync(link, id, false, ct), ct);
                return;
            }
            if (!s.RequireCode)
            {
                await telegram.AnswerAsync(token, cbId, await DecideAsync(link, id, true, ct), ct);
                return;
            }
            if (Blocked(from.Id))
            {
                await telegram.AnswerAsync(token, cbId, "Too many wrong codes. Try again in 15 minutes.", ct);
                return;
            }
            lock (_memory) _awaiting[from.Id] = (id, clock.GetUtcNow().AddMinutes(3));
            await telegram.AnswerAsync(token, cbId, null, ct);
            await telegram.SendAsync(token, from.Id, "🔑 ابعت الكود (6 أرقام) من تطبيق التحقق بتاع ServerGuard عشان توافق.\nSend the 6-digit code from your ServerGuard authenticator app to approve.", null, ct);
            return;
        }

        if (u.ChatType != "private" || u.Text is not { } raw) return;
        var text = raw.Trim();
        if (text.StartsWith("/start", StringComparison.OrdinalIgnoreCase)) text = text[6..].Trim();
        if (text.Equals("/unlink", StringComparison.OrdinalIgnoreCase))
        {
            if (link is not null) await UnlinkAsync(link.User, ct);
            await telegram.SendAsync(token, from.Id, link is null ? "Not linked." : "اتفصل حسابك. / Unlinked.", null, ct);
            return;
        }
        if (text.Length == 8 && text.All(char.IsAsciiDigit))
        {
            await LinkAsync(token, from, text, ct);
            return;
        }
        if (text.Length == 6 && text.All(char.IsAsciiDigit) && link is not null)
        {
            (Guid Approval, DateTimeOffset Expires) wait;
            lock (_memory)
            {
                if (!_awaiting.TryGetValue(from.Id, out wait) || wait.Expires < clock.GetUtcNow())
                {
                    _awaiting.Remove(from.Id);
                    wait = default;
                }
            }
            if (wait == default)
            {
                await telegram.SendAsync(token, from.Id, "Press Approve on a request first.", null, ct);
                return;
            }
            if (Blocked(from.Id))
            {
                await telegram.SendAsync(token, from.Id, "Too many wrong codes. Try again in 15 minutes.", null, ct);
                return;
            }
            var record = await mfa.GetAsync(link.User, ct);
            if (record is not { Confirmed: true } || !Totp.Verify(record.Secret, text, clock.GetUtcNow()))
            {
                Failed(from.Id);
                await audit.AppendAsync(new AuditEvent(link.User, "approval.telegram.code", wait.Approval.ToString(), "wrong code", false, $"telegram:{from.Id}"));
                await telegram.SendAsync(token, from.Id, record is null ? "You have no authenticator set up in ServerGuard." : "❌ الكود غلط. / Wrong code.", null, ct);
                return;
            }
            lock (_memory) _awaiting.Remove(from.Id);
            await telegram.SendAsync(token, from.Id, await DecideAsync(link, wait.Approval, true, ct), null, ct);
            return;
        }
        await telegram.SendAsync(token, from.Id, link is null
            ? "اربط حسابك من ServerGuard: صفحة الموافقات ← Telegram، وابعت الكود هنا.\nLink your account from ServerGuard (Approvals page) and send the code here."
            : $"مربوط بـ {link.User}. الطلبات هتوصلك هنا. /unlink للفصل.\nLinked to {link.User}. Requests arrive here. /unlink to unlink.", null, ct);
    }

    private async Task LinkAsync(string token, TgUser from, string code, CancellationToken ct)
    {
        if (Blocked(from.Id))
        {
            await telegram.SendAsync(token, from.Id, "Too many wrong codes. Try again in 15 minutes.", null, ct);
            return;
        }
        (string User, List<string> Roles)? found = null;
        lock (_memory)
        {
            if (_codes.Remove(code, out var e) && e.Expires >= clock.GetUtcNow()) found = (e.User, e.Roles);
        }
        if (found is not { } entry)
        {
            Failed(from.Id);
            await telegram.SendAsync(token, from.Id, "❌ الكود غلط أو خلص. اعمل كود جديد من ServerGuard.\nWrong or expired code: make a new one in ServerGuard.", null, ct);
            return;
        }
        await _gate.WaitAsync(ct);
        try
        {
            var links = Links();
            links.RemoveAll(l => l.TelegramId == from.Id || ApprovalService.SameUser(l.User, entry.User));
            var now = clock.GetUtcNow();
            links.Add(new ChatLink { User = entry.User, Roles = entry.Roles, TelegramId = from.Id, TelegramName = from.Display, LinkedUtc = now, RefreshedUtc = now });
            SaveLinks(links);
        }
        finally { _gate.Release(); }
        await audit.AppendAsync(new AuditEvent(entry.User, "approval.telegram.link", from.Display, $"telegram id {from.Id}", true, $"telegram:{from.Id}"));
        await telegram.SendAsync(token, from.Id, $"✅ اتربط حسابك بـ {entry.User}. طلبات الموافقة هتوصلك هنا.\nLinked to {entry.User}. Approval requests will arrive here.", null, ct);
    }

    /// <summary>Approves or rejects as the linked user, with the roles they had when they last opened ServerGuard.</summary>
    private async Task<string> DecideAsync(ChatLink link, Guid id, bool approve, CancellationToken ct)
    {
        try
        {
            var a = approvals.Get(id);
            const string note = "via Telegram";
            if (a.Kind == ApprovalKinds.Elevation)
            {
                if (decideElevation is null) return "Open ServerGuard to decide this request.";
                if (!ApprovalService.CanApprove(link.Roles, approvals.Settings())) throw new UnauthorizedAccessException("You are not an approver.");
                if (a.Status != ApprovalStatus.Pending) throw new InvalidOperationException($"This request is already {a.Status}.");
                if (ApprovalService.SameUser(a.RequestedBy, link.User)) throw new InvalidOperationException("You cannot approve your own request.");
                await decideElevation(a, approve, link.User, link.Roles, note, ct);
            }
            else approvals.Decide(id, new ApprovalDecision(approve, note), link.User, link.Roles);
            await audit.AppendAsync(new AuditEvent(link.User, approve ? "approval.approve" : "approval.reject", a.Kind,
                $"{a.RequestedBy}: {a.Summary} — via Telegram", true, $"telegram:{link.TelegramId}"));
            _ = Task.Run(() => SyncAsync(CancellationToken.None), CancellationToken.None);
            return approve ? "✅ اتوافق عليه. / Approved." : "❌ اترفض. / Rejected.";
        }
        catch (Exception ex) when (ex is KeyNotFoundException or InvalidOperationException or UnauthorizedAccessException or ArgumentException)
        {
            return ex.Message;
        }
    }

    /// <summary>Sends a test card to Teams and a test message to the signed-in user's Telegram.</summary>
    public async Task<IReadOnlyDictionary<string, string>> TestAsync(string user, CancellationToken ct)
    {
        var s = Settings();
        var results = new Dictionary<string, string>();
        if (s.TeamsUrl is { } url)
        {
            var sample = new Approval(Guid.Empty, "test", "POST", "/api/test", null, null, "", user, clock.GetUtcNow(), ApprovalStatus.Pending, "ServerGuard test card");
            try { await teams.PostAsync(url, TeamsCard(sample, s.PublicUrl is { } p ? p + "/approvals" : null, false), ct); results["teams"] = "ok"; }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { results["teams"] = ex.Message; }
        }
        if (s.Telegram && BotToken() is { } token)
        {
            var link = Links().FirstOrDefault(l => ApprovalService.SameUser(l.User, user));
            if (link is null) results["telegram"] = "Link your own Telegram first.";
            else
            {
                try { await telegram.SendAsync(token, link.TelegramId, "✅ ServerGuard test.", null, ct); results["telegram"] = "ok"; }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { results["telegram"] = ex.Message; }
            }
        }
        return results;
    }
}

/// <summary>Two loops: send/update messages every few seconds, and long-poll Telegram for button presses and codes.</summary>
public sealed class ChatApprovalWorker(ChatApprovalService chat, ILogger<ChatApprovalWorker> logger) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => Task.WhenAll(SyncLoop(stoppingToken), PollLoop(stoppingToken));

    private async Task SyncLoop(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        while (await timer.WaitForNextTickAsync(ct))
        {
            try { await chat.SyncAsync(ct); }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                logger.LogWarning(ex, "Chat approvals sync failed");
            }
        }
    }

    private async Task PollLoop(CancellationToken ct)
    {
        var delay = TimeSpan.FromSeconds(5);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (await chat.PollAsync(25, ct) == 0 && !chat.Settings().Telegram) await Task.Delay(TimeSpan.FromSeconds(15), ct);
                delay = TimeSpan.FromSeconds(5);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or InvalidOperationException or System.Text.Json.JsonException)
            {
                logger.LogWarning("Telegram polling failed: {Message}", ex.Message);
                await Task.Delay(delay, ct);
                delay = TimeSpan.FromSeconds(Math.Min(300, delay.TotalSeconds * 2));
            }
        }
    }
}
