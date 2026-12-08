using System.Text.RegularExpressions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Governance.Approvals;
using ServerGuard.Governance.Requests;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.ServiceDesk;

public sealed record SlaRow(
    string Key, int Tickets, int ResponseDone, int ResponseMet, int ResolveDone, int ResolveMet, double? AvgResponseMinutes, double? AvgResolveMinutes);

public sealed record SlaReport(int Days, SlaRow Overall, IReadOnlyList<SlaRow> ByPriority, IReadOnlyList<SlaRow> ByAssignee, int OpenAtRisk, int OpenBreached);

public sealed record SlaOverview(SlaSettings Settings, IReadOnlyList<TicketSla> Tickets, SlaReport Report);

/// <summary>SLA settings, each ticket's SLA, the compliance report, and the escalation check run every minute.</summary>
public sealed partial class SlaService(HelpdeskService helpdesk, AlertService alerts, TimeProvider clock, ILogger<SlaService> logger)
{
    public const string Actor = "ServerGuard SLA";

    private sealed class State
    {
        /// <summary>Escalation levels already acted on, per open ticket.</summary>
        public Dictionary<Guid, HashSet<string>> Fired { get; set; } = [];
    }

    private readonly string _settingsFile = JsonFile.PathOf("servicedesk", "sla.json");
    private readonly string _stateFile = JsonFile.PathOf("servicedesk", "sla-state.json");
    private readonly Lock _gate = new();

    public SlaSettings Settings() => JsonFile.Load<SlaSettings>(_settingsFile) ?? SlaSettings.Default;

    [GeneratedRegex(@"^[A-Za-z0-9._\-$ ]{1,64}$")]
    private static partial Regex SamRx();

    public static SlaSettings Validate(SlaSettings s)
    {
        var targets = new Dictionary<string, SlaTarget>();
        foreach (var p in TicketPriority.All)
        {
            var t = s.Targets?.GetValueOrDefault(p) ?? SlaSettings.Default.Targets[p];
            if (t.ResponseMinutes is < 5 or > 43200 || t.ResolveMinutes is < 5 or > 129600)
                throw new ArgumentException($"Targets for '{p}' must be between 5 minutes and 30 days (90 days to resolve).");
            if (t.ResolveMinutes < t.ResponseMinutes) throw new ArgumentException($"For '{p}' the time to resolve cannot be shorter than the time to answer.");
            targets[p] = t;
        }
        var h = s.Hours ?? SlaSettings.Default.Hours;
        var start = BusinessCalendar.ParseTime(h.Start);
        var end = BusinessCalendar.ParseTime(h.End);
        if (h.Days.Count > 0 && end <= start) throw new ArgumentException("The working day must end after it starts.");
        if (h.TimeZone is { Length: > 0 } tz && !TimeZoneInfo.TryFindSystemTimeZoneById(tz, out _)) throw new ArgumentException($"Unknown time zone '{tz}'.");
        if ((h.Holidays?.Count ?? 0) > 400) throw new ArgumentException("Too many holidays (400 max).");
        if (s.WarnPercent is < 50 or > 95) throw new ArgumentException("The warning point must be between 50% and 95%.");
        var escalate = s.EscalateTo?.Trim() is { Length: > 0 } e ? ApprovalService.Bare(e) : null;
        if (escalate is not null && !SamRx().IsMatch(escalate)) throw new ArgumentException("Invalid account for escalation.");
        return s with
        {
            Targets = targets, EscalateTo = escalate,
            Hours = h with { Days = [.. h.Days.Distinct().Order()], Holidays = [.. (h.Holidays ?? []).Distinct().Order()], TimeZone = h.TimeZone is { Length: > 0 } ? h.TimeZone : null },
        };
    }

    public SlaSettings Save(SlaSettings s)
    {
        var v = Validate(s);
        JsonFile.Save(_settingsFile, v);
        return v;
    }

    public SlaOverview Overview(int days)
    {
        var s = Settings();
        var now = clock.GetUtcNow();
        var tickets = helpdesk.All().Take(2000).ToList();
        var sla = tickets.Select(t => SlaCalculator.Evaluate(t, s, now)).ToList();
        return new SlaOverview(s, sla, BuildReport(tickets.Zip(sla).Select(p => (p.First, p.Second)), now, Math.Clamp(days, 1, 365)));
    }

    /// <summary>Compliance over the tickets created in the last <paramref name="days"/> days (pure: unit-tested).</summary>
    public static SlaReport BuildReport(IEnumerable<(Ticket Ticket, TicketSla Sla)> items, DateTimeOffset now, int days)
    {
        var list = items.ToList();
        var window = list.Where(x => x.Ticket.CreatedUtc >= now.AddDays(-days)).ToList();
        static SlaRow Row(string key, IReadOnlyCollection<(Ticket Ticket, TicketSla Sla)> xs)
        {
            var resp = xs.Where(x => x.Sla.Response.DoneUtc is not null).ToList();
            var res = xs.Where(x => x.Sla.Resolve.DoneUtc is not null).ToList();
            return new SlaRow(key, xs.Count, resp.Count, resp.Count(x => x.Sla.Response.State == SlaStates.Met), res.Count,
                res.Count(x => x.Sla.Resolve.State == SlaStates.Met),
                resp.Count == 0 ? null : Math.Round(resp.Average(x => x.Sla.Response.UsedMinutes), 1),
                res.Count == 0 ? null : Math.Round(res.Average(x => x.Sla.Resolve.UsedMinutes), 1));
        }
        var open = list.Where(x => TicketStatus.IsOpen(x.Ticket.Status)).ToList();
        return new SlaReport(days, Row("all", window),
            [.. TicketPriority.All.OrderBy(p => p switch { TicketPriority.Urgent => 0, TicketPriority.High => 1, TicketPriority.Normal => 2, _ => 3 })
                .Select(p => Row(p, [.. window.Where(x => x.Ticket.Priority == p)]))],
            [.. window.Where(x => x.Ticket.AssignedTo is not null).GroupBy(x => x.Ticket.AssignedTo!, StringComparer.OrdinalIgnoreCase)
                .Select(g => Row(g.Key, [.. g])).OrderByDescending(r => r.Tickets)],
            open.Count(x => x.Sla.Worst == SlaStates.AtRisk), open.Count(x => x.Sla.Worst == SlaStates.Breached));
    }

    private static string ClockName(string level) => level.StartsWith("response", StringComparison.Ordinal) ? "response" : "resolve";

    /// <summary>Acts on tickets that newly reached an escalation level; returns how many actions were taken.</summary>
    public int Check()
    {
        var s = Settings();
        var now = clock.GetUtcNow();
        var actions = 0;
        lock (_gate)
        {
            var st = JsonFile.Load<State>(_stateFile) ?? new State();
            var active = new HashSet<string>(StringComparer.Ordinal);
            var open = s.Enabled ? helpdesk.All().Where(t => TicketStatus.IsOpen(t.Status)).ToList() : [];
            foreach (var t in open)
            {
                var sla = SlaCalculator.Evaluate(t, s, now);
                var fired = st.Fired.TryGetValue(t.Id, out var f) ? f : st.Fired[t.Id] = [];
                foreach (var level in SlaCalculator.NewLevels(sla, fired))
                {
                    fired.Add(level);
                    if (level.EndsWith("-risk", StringComparison.Ordinal) && !s.AlertAtRisk) continue;
                    Act(t, sla, level, s);
                    actions++;
                }
                // Keep the alert of a clock that is still at risk or late; the rest are resolved below.
                foreach (var (name, c) in new[] { ("response", sla.Response), ("resolve", sla.Resolve) })
                    if (c.DoneUtc is null && (c.State == SlaStates.Breached || (c.State == SlaStates.AtRisk && s.AlertAtRisk))) active.Add($"sla:{t.Id}:{name}");
            }
            foreach (var id in st.Fired.Keys.Except(open.Select(t => t.Id)).ToList()) st.Fired.Remove(id);
            JsonFile.Save(_stateFile, st);
            alerts.ResolveOthers("sla:", active);
        }
        return actions;
    }

    private void Act(Ticket t, TicketSla sla, string level, SlaSettings s)
    {
        var clockName = ClockName(level);
        var c = clockName == "response" ? sla.Response : sla.Resolve;
        var what = clockName == "response" ? "first answer" : "resolution";
        var key = $"sla:{t.Id}:{clockName}";
        var who = t.AssignedTo is null ? "unassigned" : $"assigned to {t.AssignedTo}";
        if (level.EndsWith("-risk", StringComparison.Ordinal))
        {
            alerts.Raise(key, Severity.Warning, "helpdesk", $"Ticket #{t.Number} {what} due {c.DueUtc:yyyy-MM-dd HH:mm} UTC ({t.Priority})",
                $"{t.Subject} — {t.User}, {who}.", Actor);
            return;
        }
        var escalated = "";
        if (s.EscalateTo is { } to)
        {
            try
            {
                var assign = t.AssignedTo is null ? to : null;
                helpdesk.Update(t.Id, new TicketUpdate(null, null, assign,
                    $"SLA: the {what} target ({c.TargetMinutes:0} working minutes) was missed. " + (assign is null ? $"Escalated to {to}." : $"Assigned to {to}."),
                    Internal: true), Actor, isIt: true);
                escalated = assign is null ? $" Escalated to {to}." : $" Assigned to {to}.";
            }
            catch (KeyNotFoundException) { }
        }
        alerts.Raise(key, Severity.Critical, "helpdesk", $"Ticket #{t.Number} missed its {what} target ({t.Priority})",
            $"{t.Subject} — {t.User}, {who}.{escalated}", Actor);
        logger.LogInformation("SLA: ticket #{Number} missed its {What} target{Escalated}", t.Number, what, escalated);
    }
}

/// <summary>Runs the SLA escalation check every minute.</summary>
public sealed class SlaWorker(SlaService sla, ILogger<SlaWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            try { sla.Check(); }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException)
            {
                logger.LogWarning(ex, "SLA check failed");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
