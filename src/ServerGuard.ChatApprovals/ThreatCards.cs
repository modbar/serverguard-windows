using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.ChatApprovals;

/// <summary>One action button on a threat card. <see cref="Code"/> is short (it travels in Telegram's 64-byte callback data).</summary>
public sealed record ThreatButton(string Code, string Text);

/// <param name="Text">What happened, shown on every copy of the card with who did it and when.</param>
/// <param name="FollowUp">Buttons sent to the person who acted, e.g. "Release isolation" after isolating.</param>
public sealed record ThreatResult(bool Ok, string Text, IReadOnlyList<ThreatButton>? FollowUp = null);

/// <summary>What can be done about an alert from chat. Implemented by the API, which owns agents, the firewall and the audit.</summary>
public interface IThreatActions
{
    /// <summary>
    /// What the card acts on (a device id or an IP), fixed when the card is sent so later events cannot move it to another
    /// machine. Null = the alert gets no card.
    /// </summary>
    string? Target(Alert alert);

    /// <summary>The buttons for this alert and target; empty = the alert gets no card.</summary>
    IReadOnlyList<ThreatButton> Buttons(Alert alert, string? target);

    bool CanAct(IReadOnlyList<string> roles, string code);

    /// <summary>True when the action needs the authenticator code (if the chat settings require codes).</summary>
    bool NeedsCode(string code);

    /// <summary>The ServerGuard page for the "Open" button (path only, e.g. /devices?id=...).</summary>
    string? OpenPath(Alert alert);

    Task<ThreatResult> RunAsync(Alert alert, string? target, string code, string user, long telegramId, CancellationToken ct);
}

/// <summary>A threat card that went out: one alert (key + raised time), every message sent for it, and what was done.</summary>
public sealed class ThreatCard
{
    public Guid Id { get; set; }
    public string Key { get; set; } = "";
    public DateTimeOffset RaisedUtc { get; set; }
    public DateTimeOffset SentUtc { get; set; }
    /// <summary>What the buttons act on, from <see cref="IThreatActions.Target"/> when the card was sent.</summary>
    public string? Target { get; set; }
    public string Text { get; set; } = "";
    public List<ChatSent> Messages { get; set; } = [];
    public List<string> Done { get; set; } = [];
    /// <summary>Codes offered after an action (e.g. release isolation): they keep working after the card closes.</summary>
    public List<string> FollowUps { get; set; } = [];
    public string? Closed { get; set; }
    public DateTimeOffset? ClosedUtc { get; set; }
}
