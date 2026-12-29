using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Core.Software;
using ServerGuard.Governance.Approvals;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.ChatApprovals;

/// <param name="Telegram">Send pending requests to the approvers who linked their Telegram (uses the bot of the notification settings).</param>
/// <param name="RequireCode">Approving from Telegram needs the 6-digit code of the approver's ServerGuard authenticator app.</param>
/// <param name="TeamsUrl">Teams Workflows/incoming-webhook URL (stored encrypted, shown masked).</param>
/// <param name="PublicUrl">How people reach ServerGuard (https://server:8443): used for the "Open" buttons.</param>
/// <param name="LinkDays">A Telegram link stops working this many days after the approver last opened ServerGuard.</param>
/// <param name="ThreatButtons">Threat alerts go to linked admins with buttons to act on them (remove, scan, isolate, block).</param>
public sealed record ChatApprovalSettings(
    bool Telegram = false, bool RequireCode = true, bool Teams = false, string? TeamsUrl = null, string? PublicUrl = null,
    int LinkDays = 30, bool NotifyRequester = true, bool ThreatButtons = true);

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
    Func<Approval, bool, string, IReadOnlyList<string>, string?, CancellationToken, Task>? decideElevation = null,
    AlertService? alerts = null, IThreatActions? threats = null, Func<IInstallCodeChat?>? installCodes = null) : IChatMessenger
{
    public const string Masked = "********";
    private const int MaxCodeFailures = 5;

    private sealed class State
    {
        public long Offset { get; set; }
        public Dictionary<Guid, List<ChatSent>> Sent { get; set; } = [];
        public List<Guid> TeamsPosted { get; set; } = [];
        public List<Guid> Finished { get; set; } = [];
        public List<ThreatCard> Threats { get; set; } = [];
    }

    private readonly string _settingsFile = JsonFile.PathOf("chat", "settings.json");
    private readonly string _linksFile = JsonFile.PathOf("chat", "links.json");
    private readonly string _stateFile = JsonFile.PathOf("chat", "state.json");
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Lock _memory = new();
    private readonly Dictionary<string, (string User, List<string> Roles, DateTimeOffset Expires)> _codes = [];
    /// <summary>Waiting for an authenticator code: an approval (Threat null) or a threat action on a card (Threat = its code).</summary>
    private readonly Dictionary<long, (Guid Id, string? Threat, DateTimeOffset Expires)> _awaiting = [];
    private readonly Dictionary<long, (int Count, DateTimeOffset Since)> _failures = [];
    /// <summary>The last authenticator time step each user spent on a threat action: a code works once.</summary>
    private readonly Dictionary<string, long> _usedSteps = new(StringComparer.OrdinalIgnoreCase);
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
            var gone = links.Where(l => ApprovalService.SameUser(l.User, user)).Select(l => l.TelegramId).ToList();
            if (gone.Count == 0) return false;
            links.RemoveAll(l => ApprovalService.SameUser(l.User, user));
            SaveLinks(links);
            lock (_memory) foreach (var id in gone) _awaiting.Remove(id);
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
                            try { await telegram.EditAsync(token, m.ChatId, m.MessageId, RequestText(a) + "\n\n" + Outcome(a), null, ct); }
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
            if (await SyncThreatsAsync(st, s, token, teamsUrl, links, ct)) changed = true;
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
            if (data.StartsWith("t:", StringComparison.Ordinal))
            {
                await ThreatPressAsync(token, s, link, cbId, data, ct);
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
            lock (_memory) _awaiting[from.Id] = (id, null, clock.GetUtcNow().AddMinutes(3));
            await telegram.AnswerAsync(token, cbId, null, ct);
            await telegram.SendAsync(token, from.Id, "🔑 ابعت الكود (6 أرقام) من تطبيق التحقق بتاع ServerGuard عشان توافق.\nSend the 6-digit code from your ServerGuard authenticator app to approve.", null, ct);
            return;
        }

        if (u.ChatType != "private" || u.Text is not { } raw) return;
        var text = raw.Trim();
        if (text.StartsWith("/start", StringComparison.OrdinalIgnoreCase)) text = text[6..].Trim();
        if ((text.Equals("/install", StringComparison.OrdinalIgnoreCase) || text.StartsWith("/install ", StringComparison.OrdinalIgnoreCase))
            && installCodes?.Invoke() is { } codes)
        {
            string reply;
            if (link is null || !Active(link, s)) reply = link is null ? "This Telegram account is not linked to ServerGuard." : "Your link expired: open ServerGuard once to renew it.";
            else if (clock.GetUtcNow() - link.RefreshedUtc > ThreatRolesWindow)
                reply = "Open ServerGuard once (your roles are more than 7 days old), then try again. / افتح ServerGuard مرة الأول.";
            else reply = await codes.ChatReplyAsync(link.User, link.Roles, text[8..].Trim(), ct);
            await telegram.SendAsync(token, from.Id, reply, null, ct);
            return;
        }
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
            (Guid Id, string? Threat, DateTimeOffset Expires) wait;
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
            if (wait.Threat is not null && record is { Confirmed: true } && Step(record.Secret, text, clock.GetUtcNow()) is { } step)
            {
                bool reused;
                lock (_memory) reused = _usedSteps.TryGetValue(link.User, out var last) && step <= last;
                if (reused)
                {
                    await telegram.SendAsync(token, from.Id, "⏳ الكود ده اتستخدم قبل كده: استنى الكود الجاي.\nThis code was already used: wait for the next one.", null, ct);
                    return;
                }
                lock (_memory) _usedSteps[link.User] = step;
            }
            if (record is not { Confirmed: true } || !Totp.Verify(record.Secret, text, clock.GetUtcNow()))
            {
                Failed(from.Id);
                await audit.AppendAsync(new AuditEvent(link.User, wait.Threat is null ? "approval.telegram.code" : "threat.telegram.code", wait.Id.ToString(), "wrong code", false, $"telegram:{from.Id}"));
                await telegram.SendAsync(token, from.Id, record is null ? "You have no authenticator set up in ServerGuard." : "❌ الكود غلط. / Wrong code.", null, ct);
                return;
            }
            lock (_memory) _awaiting.Remove(from.Id);
            if (wait.Threat is { } threatCode)
            {
                await RunThreatAsync(token, s, link, wait.Id, threatCode, ct);
                return;
            }
            await telegram.SendAsync(token, from.Id, await DecideAsync(link, wait.Id, true, ct), null, ct);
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
            lock (_memory) _awaiting.Remove(from.Id); // a code asked for under the old link must not run under the new one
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

    // ---------------- threat cards ----------------

    private static readonly TimeSpan ThreatWindow = TimeSpan.FromHours(24);
    /// <summary>Isolate, release and block use the roles of the last ServerGuard visit: they must be this fresh.</summary>
    private static readonly TimeSpan ThreatRolesWindow = TimeSpan.FromDays(7);

    /// <summary>The authenticator time step (30 s) this code belongs to, if it matches now or one step either side.</summary>
    private static long? Step(byte[] secret, string code, DateTimeOffset now)
    {
        for (var off = -1; off <= 1; off++)
        {
            var t = now.AddSeconds(30 * off);
            if (Totp.Compute(secret, t) == code) return t.ToUnixTimeSeconds() / 30;
        }
        return null;
    }

    /// <summary>Why this person may not run this action now, or null.</summary>
    private string? Refused(ChatLink link, string code)
    {
        if (!threats!.CanAct(link.Roles, code)) return "Your ServerGuard roles do not allow this.";
        if (threats.NeedsCode(code) && clock.GetUtcNow() - link.RefreshedUtc > ThreatRolesWindow)
            return "Open ServerGuard once (your roles are more than 7 days old), then try again. / افتح ServerGuard مرة الأول.";
        return null;
    }

    public static string ThreatText(Alert a) =>
        $"🚨 {a.Title}" + (a.Detail is { Length: > 0 } d ? $"\n{(d.Length > 600 ? d[..600] + "…" : d)}" : "") + $"\n{Local(a.RaisedUtc)}";

    private static string CardText(ThreatCard c) =>
        c.Text + (c.Done.Count > 0 ? "\n\n" + string.Join("\n", c.Done) : "") + (c.Closed is { } x ? "\n\n" + x : "");

    private string? ThreatUrl(ChatApprovalSettings s, Alert a) => s.PublicUrl is { } p && threats?.OpenPath(a) is { } path ? p + path : null;

    /// <summary>The buttons this person may use on this card (none once it is closed).</summary>
    private List<IReadOnlyList<TgButton>>? CardButtons(ThreatCard c, Alert? a, ChatLink? l, ChatApprovalSettings s)
    {
        if (c.Closed is not null || a is null || threats is null) return null;
        var rows = new List<IReadOnlyList<TgButton>>();
        var mine = threats.Buttons(a, c.Target).Where(b => l is not null && threats.CanAct(l.Roles, b.Code)).Select(b => new TgButton(b.Text, Data: $"t:{b.Code}:{c.Id:N}")).ToList();
        if (mine.Count > 0) rows.Add(mine);
        if (ThreatUrl(s, a) is { } url) rows.Add([new TgButton("🔗 افتح / Open", Url: url)]);
        return rows;
    }

    public static JsonObject ThreatTeamsCard(Alert a, string? openUrl)
    {
        var card = new JsonObject
        {
            ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json", ["type"] = "AdaptiveCard", ["version"] = "1.4",
            ["body"] = new JsonArray { new JsonObject { ["type"] = "TextBlock", ["wrap"] = true, ["text"] = ThreatText(a) } },
        };
        if (openUrl is not null)
            card["actions"] = new JsonArray { new JsonObject { ["type"] = "Action.OpenUrl", ["title"] = "Open in ServerGuard", ["url"] = openUrl } };
        return new JsonObject
        {
            ["type"] = "message",
            ["attachments"] = new JsonArray { new JsonObject { ["contentType"] = "application/vnd.microsoft.card.adaptive", ["content"] = card } },
        };
    }

    /// <summary>Sends a card for each new threat alert, and closes cards whose alert resolved or whose 24 hours passed. Runs under the gate.</summary>
    private async Task<bool> SyncThreatsAsync(State st, ChatApprovalSettings s, string? token, string? teamsUrl, List<ChatLink> links, CancellationToken ct)
    {
        if (alerts is null || threats is null) return false;
        var changed = false;
        var now = clock.GetUtcNow();
        var all = alerts.List(openOnly: false);
        if (s.ThreatButtons)
            foreach (var a in all.Where(a => a.Open && now - a.RaisedUtc < ThreatWindow))
            {
                if (st.Threats.Any(c => c.Key == a.Key && c.RaisedUtc == a.RaisedUtc)) continue;
                var target = threats.Target(a);
                var buttons = target is null ? [] : threats.Buttons(a, target);
                if (buttons.Count == 0) continue;
                var card = new ThreatCard { Id = Guid.NewGuid(), Key = a.Key, RaisedUtc = a.RaisedUtc, SentUtc = now, Target = target, Text = ThreatText(a) };
                st.Threats.Add(card);
                changed = true;
                if (token is not null)
                    foreach (var l in links.Where(l => Active(l, s) && buttons.Any(b => threats.CanAct(l.Roles, b.Code))))
                    {
                        try { card.Messages.Add(new ChatSent(l.TelegramId, await telegram.SendAsync(token, l.TelegramId, card.Text, CardButtons(card, a, l, s), ct))); }
                        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { logger.LogWarning(ex, "Telegram threat card to {User} failed", l.User); }
                    }
                if (teamsUrl is not null)
                {
                    try { await teams.PostAsync(teamsUrl, ThreatTeamsCard(a, ThreatUrl(s, a)), ct); }
                    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { logger.LogWarning(ex, "Teams threat card failed"); }
                }
            }
        foreach (var c in st.Threats.Where(c => c.Closed is null))
        {
            var a = all.FirstOrDefault(x => x.Key == c.Key && x.RaisedUtc == c.RaisedUtc);
            var why = a is not { Open: true } ? "✅ اتحل / Resolved"
                : now - c.SentUtc >= ThreatWindow ? "⌛ الزراير خلصت مدتها (24 ساعة) / Buttons expired after 24 hours: use ServerGuard" : null;
            if (why is null) continue;
            c.Closed = why;
            c.ClosedUtc = now;
            changed = true;
            await EditCardAsync(token, c, a, s, links, ct);
        }
        if (st.Threats.RemoveAll(c => c.ClosedUtc is { } t && now - t > TimeSpan.FromDays(7)) > 0) changed = true;
        return changed;
    }

    private async Task EditCardAsync(string? token, ThreatCard c, Alert? a, ChatApprovalSettings s, List<ChatLink> links, CancellationToken ct)
    {
        if (token is null) return;
        foreach (var m in c.Messages)
        {
            try { await telegram.EditAsync(token, m.ChatId, m.MessageId, CardText(c), CardButtons(c, a, links.FirstOrDefault(l => l.TelegramId == m.ChatId), s), ct); }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { logger.LogDebug(ex, "Telegram threat card edit failed"); }
        }
    }

    /// <summary>The card and its open alert, or why the press no longer works. A follow-up (release isolation) still works after the card closed.</summary>
    private async Task<(ThreatCard? Card, Alert? Alert, string? Error)> FindThreatAsync(Guid cardId, string code, CancellationToken ct)
    {
        const string gone = "This alert is no longer open (resolved, or its buttons expired after 24 hours). / التنبيه ده خلص.";
        await _gate.WaitAsync(ct);
        try
        {
            var card = (JsonFile.Load<State>(_stateFile) ?? new State()).Threats.FirstOrDefault(c => c.Id == cardId);
            var alert = card is null ? null : alerts!.List(openOnly: false).FirstOrDefault(a => a.Key == card.Key && a.RaisedUtc == card.RaisedUtc);
            if (card is null || alert is null) return (null, null, gone);
            if (card.FollowUps.Contains(code)) return (card, alert, null);
            if (card.Closed is not null || !alert.Open || clock.GetUtcNow() - card.SentUtc >= ThreatWindow) return (null, null, gone);
            if (!threats!.Buttons(alert, card.Target).Any(b => b.Code == code)) return (null, null, "This action is not offered for this alert.");
            return (card, alert, null);
        }
        finally { _gate.Release(); }
    }

    private async Task ThreatPressAsync(string token, ChatApprovalSettings s, ChatLink link, string cbId, string data, CancellationToken ct)
    {
        var parts = data.Split(':');
        if (threats is null || alerts is null || parts.Length != 3 || !Guid.TryParseExact(parts[2], "N", out var cardId))
        {
            await telegram.AnswerAsync(token, cbId, null, ct);
            return;
        }
        var code = parts[1];
        if (Refused(link, code) is { } no)
        {
            await telegram.AnswerAsync(token, cbId, no, ct);
            return;
        }
        var (_, _, error) = await FindThreatAsync(cardId, code, ct);
        if (error is not null)
        {
            await telegram.AnswerAsync(token, cbId, error, ct);
            return;
        }
        if (threats.NeedsCode(code) && s.RequireCode)
        {
            if (Blocked(link.TelegramId))
            {
                await telegram.AnswerAsync(token, cbId, "Too many wrong codes. Try again in 15 minutes.", ct);
                return;
            }
            lock (_memory) _awaiting[link.TelegramId] = (cardId, code, clock.GetUtcNow().AddMinutes(3));
            await telegram.AnswerAsync(token, cbId, null, ct);
            await telegram.SendAsync(token, link.TelegramId, "🔑 ابعت الكود (6 أرقام) من تطبيق التحقق بتاع ServerGuard عشان تكمّل.\nSend the 6-digit code from your ServerGuard authenticator app to go ahead.", null, ct);
            return;
        }
        await telegram.AnswerAsync(token, cbId, "⏳", ct);
        await RunThreatAsync(token, s, link, cardId, code, ct);
    }

    private async Task RunThreatAsync(string token, ChatApprovalSettings s, ChatLink link, Guid cardId, string code, CancellationToken ct)
    {
        var (card, alert, error) = await FindThreatAsync(cardId, code, ct);
        if (error is not null || alert is null || card is null)
        {
            await telegram.SendAsync(token, link.TelegramId, error ?? "?", null, ct);
            return;
        }
        // Checked again here: roles or the link may have changed while the code was awaited.
        if (Refused(link, code) is { } no)
        {
            await telegram.SendAsync(token, link.TelegramId, no, null, ct);
            return;
        }
        ThreatResult result;
        try { result = await threats!.RunAsync(alert, card.Target, code, link.User, link.TelegramId, ct); }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or KeyNotFoundException or UnauthorizedAccessException or IOException)
        {
            result = new ThreatResult(false, "❌ " + ex.Message);
        }
        if (!result.Ok)
        {
            await telegram.SendAsync(token, link.TelegramId, result.Text, null, ct);
            return;
        }
        await _gate.WaitAsync(ct);
        try
        {
            var st = JsonFile.Load<State>(_stateFile) ?? new State();
            if (st.Threats.FirstOrDefault(x => x.Id == cardId) is { } c)
            {
                c.Done.Add($"{result.Text} — {link.User} {Local(clock.GetUtcNow())}");
                foreach (var f in result.FollowUp ?? []) if (!c.FollowUps.Contains(f.Code)) c.FollowUps.Add(f.Code);
                JsonFile.Save(_stateFile, st);
                await EditCardAsync(token, c, alert, s, Links(), ct);
            }
        }
        finally { _gate.Release(); }
        if (result.FollowUp is { Count: > 0 } follow)
            await telegram.SendAsync(token, link.TelegramId, result.Text, [[.. follow.Select(b => new TgButton(b.Text, Data: $"t:{b.Code}:{cardId:N}"))]], ct);
    }

    // ---------------- messages to people (install-code PINs and notices) ----------------

    public async Task<bool> MessageUserAsync(string user, string text, CancellationToken ct)
    {
        var s = Settings();
        if (!s.Telegram || BotToken() is not { } token) return false;
        var link = Links().FirstOrDefault(l => ApprovalService.SameUser(l.User, user) && Active(l, s));
        if (link is null) return false;
        try { await telegram.SendAsync(token, link.TelegramId, text, null, ct); return true; }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { logger.LogWarning(ex, "Telegram message to {User} failed", user); return false; }
    }

    public async Task<int> MessageRoleAsync(string role, string text, string? exceptUser, CancellationToken ct)
    {
        var s = Settings();
        if (!s.Telegram || BotToken() is not { } token) return 0;
        var sent = 0;
        foreach (var l in Links().Where(l => Active(l, s) && l.Roles.Contains(role, StringComparer.OrdinalIgnoreCase)
                     && (exceptUser is null || !ApprovalService.SameUser(l.User, exceptUser))))
        {
            try { await telegram.SendAsync(token, l.TelegramId, text, null, ct); sent++; }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { logger.LogWarning(ex, "Telegram message to {User} failed", l.User); }
        }
        return sent;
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
