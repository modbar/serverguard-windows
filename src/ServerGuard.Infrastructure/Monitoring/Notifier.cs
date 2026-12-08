using System.Net;
using System.Net.Http.Json;
using System.Net.Mail;
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Logging;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Monitoring;

public sealed record EmailSettings(bool Enabled = false, string? Host = null, int Port = 587, bool UseSsl = true, string? User = null,
    string? Password = null, string? From = null, IReadOnlyList<string>? To = null);

public sealed record TelegramSettings(bool Enabled = false, string? BotToken = null, string? ChatId = null);

public sealed record WebhookSettings(bool Enabled = false, string? Url = null);

public sealed record SyslogSettings(bool Enabled = false, string? Host = null, int Port = 514, string Protocol = "udp", bool ForwardAudit = true);

/// <summary>Notification channels. Secrets (password, token, URL) are stored DPAPI-encrypted and never returned to the browser.</summary>
public sealed record NotificationSettings(
    Severity MinSeverity = Severity.Warning, EmailSettings? Email = null, TelegramSettings? Telegram = null,
    WebhookSettings? Webhook = null, SyslogSettings? Syslog = null);

public sealed class Notifier(SecretBox secrets, ILogger<Notifier> logger)
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };

    private readonly string _file = JsonFile.PathOf("monitoring", "notifications.json");
    private readonly Lock _gate = new();

    /// <summary>Settings with secrets decrypted (server-side use only).</summary>
    public NotificationSettings Load()
    {
        var s = JsonFile.Load<NotificationSettings>(_file) ?? new NotificationSettings();
        return s with
        {
            Email = s.Email is { } e ? e with { Password = secrets.Unprotect(e.Password) } : new EmailSettings(),
            Telegram = s.Telegram is { } t ? t with { BotToken = secrets.Unprotect(t.BotToken) } : new TelegramSettings(),
            Webhook = s.Webhook is { } w ? w with { Url = secrets.Unprotect(w.Url) } : new WebhookSettings(),
            Syslog = s.Syslog ?? new SyslogSettings(),
        };
    }

    /// <summary>For the UI: secrets replaced by a marker.</summary>
    public NotificationSettings Masked()
    {
        var s = Load();
        static string? M(string? v) => string.IsNullOrEmpty(v) ? null : "********";
        return s with
        {
            Email = s.Email! with { Password = M(s.Email!.Password) },
            Telegram = s.Telegram! with { BotToken = M(s.Telegram!.BotToken) },
            Webhook = s.Webhook! with { Url = M(s.Webhook!.Url) },
        };
    }

    /// <summary>Saves settings; a secret left as "********" or empty keeps the stored value.</summary>
    public void Save(NotificationSettings incoming)
    {
        lock (_gate)
        {
            var current = Load();
            static string? Keep(string? v, string? old) => string.IsNullOrEmpty(v) || v == "********" ? old : v;
            var e = incoming.Email ?? new EmailSettings();
            var t = incoming.Telegram ?? new TelegramSettings();
            var w = incoming.Webhook ?? new WebhookSettings();
            if (w.Url is { Length: > 0 } u && u != "********" && !u.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Webhook URL must use https://");
            var syslog = incoming.Syslog ?? new SyslogSettings();
            if (syslog.Protocol is not ("udp" or "tcp")) throw new ArgumentException("Syslog protocol must be udp or tcp.");
            JsonFile.Save(_file, incoming with
            {
                Email = e with { Password = secrets.Protect(Keep(e.Password, current.Email!.Password)) },
                Telegram = t with { BotToken = secrets.Protect(Keep(t.BotToken, current.Telegram!.BotToken)) },
                Webhook = w with { Url = secrets.Protect(Keep(w.Url, current.Webhook!.Url)) },
                Syslog = syslog,
            });
        }
    }

    public async Task NotifyAsync(Alert alert)
    {
        var s = Load();
        if (s.Syslog is { Enabled: true } sys) await SendSyslogAsync(sys, Syslog.SeverityOf(alert.Severity), $"ALERT {alert.Severity}: {alert.Title} - {alert.Detail}", "alert");
        if (alert.Severity < s.MinSeverity) return;
        var icon = alert.Severity switch { Severity.Critical => "🔴", Severity.Warning => "🟠", _ => "🔵" };
        var text = $"{icon} ServerGuard [{Environment.MachineName}] {alert.Severity}: {alert.Title}\n{alert.Detail}";
        await SendAllAsync(s, $"ServerGuard {alert.Severity}: {alert.Title}", text);
    }

    /// <summary>Sends a test message on every enabled channel and reports per-channel results.</summary>
    public async Task<IReadOnlyDictionary<string, string>> TestAsync()
    {
        var s = Load();
        var results = new Dictionary<string, string>();
        const string text = "✅ ServerGuard test notification. If you see this, the channel works.";
        if (s.Email!.Enabled) results["email"] = await Try(() => SendEmailAsync(s.Email, "ServerGuard test", text));
        if (s.Telegram!.Enabled) results["telegram"] = await Try(() => SendTelegramAsync(s.Telegram, text));
        if (s.Webhook!.Enabled) results["webhook"] = await Try(() => SendWebhookAsync(s.Webhook, text));
        if (s.Syslog!.Enabled) results["syslog"] = await Try(() => SendSyslogCoreAsync(s.Syslog, 6, text, "test"));
        return results;

        static async Task<string> Try(Func<Task> f)
        {
            try { await f(); return "ok"; }
            catch (Exception ex) { return ex.Message; }
        }
    }

    /// <summary>
    /// Sends a report with file attachments by email (to <paramref name="emailTo"/> or the configured recipients) and/or
    /// Telegram (sendDocument). Returns per-channel results ("ok" or the error).
    /// </summary>
    public async Task<IReadOnlyDictionary<string, string>> SendDocumentsAsync(string subject, string text,
        IReadOnlyList<(string Name, string ContentType, byte[] Data)> files, bool email, bool telegram,
        IReadOnlyList<string>? emailTo = null, CancellationToken ct = default)
    {
        var s = Load();
        var results = new Dictionary<string, string>();
        if (email)
        {
            var e = s.Email!;
            if (emailTo is { Count: > 0 }) e = e with { To = emailTo };
            results["email"] = await Try(async () =>
            {
                if (string.IsNullOrWhiteSpace(e.Host) || string.IsNullOrWhiteSpace(e.From) || e.To is not { Count: > 0 })
                    throw new InvalidOperationException("Email host, from and to are required (Monitoring > Notifications).");
                using var client = new SmtpClient(e.Host, e.Port) { EnableSsl = e.UseSsl, Timeout = 120_000 };
                if (!string.IsNullOrEmpty(e.User)) client.Credentials = new NetworkCredential(e.User, e.Password);
                using var msg = new MailMessage { From = new MailAddress(e.From), Subject = subject, Body = text, BodyEncoding = Encoding.UTF8, SubjectEncoding = Encoding.UTF8 };
                foreach (var to in e.To) msg.To.Add(to);
                foreach (var f in files) msg.Attachments.Add(new Attachment(new MemoryStream(f.Data), f.Name, f.ContentType));
                await client.SendMailAsync(msg, ct);
            });
        }
        if (telegram)
        {
            var t = s.Telegram!;
            results["telegram"] = await Try(async () =>
            {
                if (string.IsNullOrWhiteSpace(t.BotToken) || string.IsNullOrWhiteSpace(t.ChatId)) throw new InvalidOperationException("Bot token and chat id are required.");
                var first = true;
                foreach (var f in files)
                {
                    using var form = new MultipartFormDataContent
                    {
                        { new StringContent(t.ChatId), "chat_id" },
                        { new ByteArrayContent(f.Data), "document", f.Name },
                    };
                    if (first) form.Add(new StringContent(text.Length > 1000 ? text[..1000] : text), "caption");
                    first = false;
                    using var res = await Http.PostAsync($"https://api.telegram.org/bot{t.BotToken}/sendDocument", form, ct);
                    if (!res.IsSuccessStatusCode) throw new HttpRequestException($"Telegram returned {(int)res.StatusCode}: {await res.Content.ReadAsStringAsync(ct)}");
                }
            });
        }
        return results;

        static async Task<string> Try(Func<Task> f)
        {
            try { await f(); return "ok"; }
            catch (Exception ex) { return ex.Message; }
        }
    }

    public async Task ForwardAuditAsync(string message)
    {
        var s = Load().Syslog;
        if (s is { Enabled: true, ForwardAudit: true }) await SendSyslogAsync(s, 5, message, "audit");
    }

    private async Task SendAllAsync(NotificationSettings s, string subject, string text)
    {
        var tasks = new List<Task>();
        if (s.Email!.Enabled) tasks.Add(Safe("email", () => SendEmailAsync(s.Email, subject, text)));
        if (s.Telegram!.Enabled) tasks.Add(Safe("telegram", () => SendTelegramAsync(s.Telegram, text)));
        if (s.Webhook!.Enabled) tasks.Add(Safe("webhook", () => SendWebhookAsync(s.Webhook, text)));
        await Task.WhenAll(tasks);
    }

    private async Task Safe(string channel, Func<Task> send)
    {
        try { await send(); }
        catch (Exception ex) { logger.LogWarning(ex, "Notification via {Channel} failed", channel); }
    }

    private static async Task SendEmailAsync(EmailSettings e, string subject, string body)
    {
        if (string.IsNullOrWhiteSpace(e.Host) || string.IsNullOrWhiteSpace(e.From) || e.To is not { Count: > 0 })
            throw new InvalidOperationException("Email host, from and to are required.");
        using var client = new SmtpClient(e.Host, e.Port) { EnableSsl = e.UseSsl, Timeout = 30_000 };
        if (!string.IsNullOrEmpty(e.User)) client.Credentials = new NetworkCredential(e.User, e.Password);
        using var msg = new MailMessage { From = new MailAddress(e.From), Subject = subject, Body = body, BodyEncoding = Encoding.UTF8, SubjectEncoding = Encoding.UTF8 };
        foreach (var to in e.To) msg.To.Add(to);
        await client.SendMailAsync(msg);
    }

    private async Task SendTelegramAsync(TelegramSettings t, string text)
    {
        if (string.IsNullOrWhiteSpace(t.BotToken) || string.IsNullOrWhiteSpace(t.ChatId)) throw new InvalidOperationException("Bot token and chat id are required.");
        using var res = await Http.PostAsJsonAsync($"https://api.telegram.org/bot{t.BotToken}/sendMessage", new { chat_id = t.ChatId, text });
        if (!res.IsSuccessStatusCode) throw new HttpRequestException($"Telegram returned {(int)res.StatusCode}: {await res.Content.ReadAsStringAsync()}");
    }

    private async Task SendWebhookAsync(WebhookSettings w, string text)
    {
        if (string.IsNullOrWhiteSpace(w.Url)) throw new InvalidOperationException("Webhook URL is required.");
        // {"text": ...} is understood by Slack, Teams incoming webhooks, Mattermost, Rocket.Chat and most chat tools.
        using var res = await Http.PostAsJsonAsync(w.Url, new { text });
        if (!res.IsSuccessStatusCode) throw new HttpRequestException($"Webhook returned {(int)res.StatusCode}");
    }

    private async Task SendSyslogAsync(SyslogSettings s, int severity, string message, string msgId)
    {
        try { await SendSyslogCoreAsync(s, severity, message, msgId); }
        catch (Exception ex) { logger.LogWarning(ex, "Syslog forwarding failed"); }
    }

    private static async Task SendSyslogCoreAsync(SyslogSettings s, int severity, string message, string msgId)
    {
        if (string.IsNullOrWhiteSpace(s.Host)) throw new InvalidOperationException("Syslog host is required.");
        var bytes = Encoding.UTF8.GetBytes(Syslog.Format(severity, Environment.MachineName, msgId, message, DateTimeOffset.UtcNow));
        if (s.Protocol == "tcp")
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(s.Host, s.Port).WaitAsync(TimeSpan.FromSeconds(10));
            // RFC 6587 octet counting.
            var framed = Encoding.ASCII.GetBytes($"{bytes.Length} ").Concat(bytes).ToArray();
            await tcp.GetStream().WriteAsync(framed);
        }
        else
        {
            using var udp = new UdpClient();
            await udp.SendAsync(bytes, s.Host, s.Port);
        }
    }
}

/// <summary>RFC 5424 syslog lines (facility local0) for Sophos, SIEM (Wazuh, Splunk, ...) or any collector.</summary>
public static class Syslog
{
    public static int SeverityOf(Severity s) => s switch { Severity.Critical => 2, Severity.Warning => 4, _ => 6 };

    public static string Format(int severity, string host, string msgId, string message, DateTimeOffset when)
    {
        var pri = 16 * 8 + Math.Clamp(severity, 0, 7);
        var clean = message.Replace('\r', ' ').Replace('\n', ' ');
        return $"<{pri}>1 {when.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffZ} {host} ServerGuard - {msgId} - {clean}";
    }
}
