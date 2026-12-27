using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ServerGuard.ChatApprovals;

public sealed record TgUser(long Id, string? Username, string? FirstName)
{
    public string Display => Username is { Length: > 0 } u ? "@" + u : FirstName ?? Id.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>The parts of a Telegram update this module uses: a private message, or a button press.</summary>
public sealed record TgUpdate(long UpdateId, TgUser? From, long? ChatId, string? ChatType, string? Text,
    string? CallbackId = null, string? CallbackData = null, long? CallbackMessageId = null);

public sealed record TgButton(string Text, string? Data = null, string? Url = null);

public interface ITelegramApi
{
    Task<IReadOnlyList<TgUpdate>> GetUpdatesAsync(string token, long offset, int timeoutSeconds, CancellationToken ct);
    Task<long> SendAsync(string token, long chatId, string text, IReadOnlyList<IReadOnlyList<TgButton>>? buttons, CancellationToken ct);
    /// <summary>Replaces the text; the buttons are replaced too (null removes them).</summary>
    Task EditAsync(string token, long chatId, long messageId, string text, IReadOnlyList<IReadOnlyList<TgButton>>? buttons, CancellationToken ct);
    Task AnswerAsync(string token, string callbackId, string? text, CancellationToken ct);
    Task<string?> BotNameAsync(string token, CancellationToken ct);
}

public interface ITeamsApi
{
    Task PostAsync(string url, JsonObject payload, CancellationToken ct);
}

/// <summary>Telegram Bot API over HTTPS (long polling: only outbound connections).</summary>
public sealed class TelegramApi : ITelegramApi
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(70) };

    private static async Task<JsonElement> Call(string token, string method, object body, CancellationToken ct)
    {
        using var res = await Http.PostAsJsonAsync($"https://api.telegram.org/bot{token}/{method}", body, ct);
        var text = await res.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(text.Length == 0 ? "{}" : text);
        var root = doc.RootElement;
        if (!res.IsSuccessStatusCode || !root.TryGetProperty("ok", out var ok) || !ok.GetBoolean())
        {
            var desc = root.TryGetProperty("description", out var d) ? d.GetString() : res.ReasonPhrase;
            throw new HttpRequestException($"Telegram {method}: {(int)res.StatusCode} {desc}");
        }
        return root.GetProperty("result").Clone();
    }

    public async Task<IReadOnlyList<TgUpdate>> GetUpdatesAsync(string token, long offset, int timeoutSeconds, CancellationToken ct)
    {
        var result = await Call(token, "getUpdates", new { offset, timeout = timeoutSeconds, allowed_updates = new[] { "message", "callback_query" } }, ct);
        return [.. result.EnumerateArray().Select(Parse)];
    }

    /// <summary>Reads one update (pure: unit-tested).</summary>
    public static TgUpdate Parse(JsonElement u)
    {
        var id = u.GetProperty("update_id").GetInt64();
        static TgUser? User(JsonElement e, string name) =>
            e.TryGetProperty(name, out var f) && f.ValueKind == JsonValueKind.Object
                ? new TgUser(f.GetProperty("id").GetInt64(), Str(f, "username"), Str(f, "first_name")) : null;
        static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        static (long? Id, string? Type) Chat(JsonElement msg) =>
            msg.TryGetProperty("chat", out var c) ? (c.GetProperty("id").GetInt64(), Str(c, "type")) : (null, null);

        if (u.TryGetProperty("callback_query", out var cb))
        {
            long? chat = null, messageId = null;
            string? type = null;
            if (cb.TryGetProperty("message", out var m))
            {
                (chat, type) = Chat(m);
                if (m.TryGetProperty("message_id", out var mid)) messageId = mid.GetInt64();
            }
            return new TgUpdate(id, User(cb, "from"), chat, type, null, Str(cb, "id"), Str(cb, "data"), messageId);
        }
        if (u.TryGetProperty("message", out var msg))
        {
            var (chat, type) = Chat(msg);
            return new TgUpdate(id, User(msg, "from"), chat, type, Str(msg, "text"));
        }
        return new TgUpdate(id, null, null, null, null);
    }

    private static JsonObject Keyboard(IReadOnlyList<IReadOnlyList<TgButton>> buttons) => new()
    {
        ["inline_keyboard"] = new JsonArray([.. buttons.Select(row => (JsonNode)new JsonArray([.. row.Select(b =>
            (JsonNode)(b.Url is { } url ? new JsonObject { ["text"] = b.Text, ["url"] = url } : new JsonObject { ["text"] = b.Text, ["callback_data"] = b.Data }))]))]),
    };

    public async Task<long> SendAsync(string token, long chatId, string text, IReadOnlyList<IReadOnlyList<TgButton>>? buttons, CancellationToken ct)
    {
        var body = new JsonObject { ["chat_id"] = chatId, ["text"] = text, ["disable_web_page_preview"] = true };
        if (buttons is { Count: > 0 }) body["reply_markup"] = Keyboard(buttons);
        var result = await Call(token, "sendMessage", body, ct);
        return result.GetProperty("message_id").GetInt64();
    }

    public Task EditAsync(string token, long chatId, long messageId, string text, IReadOnlyList<IReadOnlyList<TgButton>>? buttons, CancellationToken ct)
    {
        var body = new JsonObject { ["chat_id"] = chatId, ["message_id"] = messageId, ["text"] = text, ["disable_web_page_preview"] = true };
        if (buttons is { Count: > 0 }) body["reply_markup"] = Keyboard(buttons);
        return Call(token, "editMessageText", body, ct);
    }

    public Task AnswerAsync(string token, string callbackId, string? text, CancellationToken ct) =>
        Call(token, "answerCallbackQuery", new { callback_query_id = callbackId, text }, ct);

    public async Task<string?> BotNameAsync(string token, CancellationToken ct)
    {
        var me = await Call(token, "getMe", new { }, ct);
        return me.TryGetProperty("username", out var u) ? u.GetString() : null;
    }
}

/// <summary>Posts an Adaptive Card to a Teams channel (Workflows "post to a channel when a webhook request is received", or an incoming webhook).</summary>
public sealed class TeamsApi : ITeamsApi
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };

    public async Task PostAsync(string url, JsonObject payload, CancellationToken ct)
    {
        using var res = await Http.PostAsJsonAsync(url, payload, ct);
        if (!res.IsSuccessStatusCode) throw new HttpRequestException($"Teams returned {(int)res.StatusCode}: {await res.Content.ReadAsStringAsync(ct)}");
    }
}
