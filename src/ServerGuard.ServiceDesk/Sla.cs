using System.Globalization;
using ServerGuard.Governance.Requests;

namespace ServerGuard.ServiceDesk;

/// <summary>Minutes to the first answer and to the fix. <paramref name="AroundTheClock"/>: counts nights and weekends too.</summary>
public sealed record SlaTarget(int ResponseMinutes, int ResolveMinutes, bool AroundTheClock = false);

/// <summary>Working hours the SLA clock runs in. <paramref name="TimeZone"/>: Windows id; null = the server's zone.</summary>
public sealed record BusinessHours(
    IReadOnlyList<DayOfWeek> Days, string Start = "09:00", string End = "17:00", string? TimeZone = null, IReadOnlyList<DateOnly>? Holidays = null);

/// <param name="WarnPercent">Share of the time after which a ticket is "at risk".</param>
/// <param name="EscalateTo">On a missed target: an unassigned ticket is given to this person; otherwise they are named in the alert.</param>
public sealed record SlaSettings(
    bool Enabled, IReadOnlyDictionary<string, SlaTarget> Targets, BusinessHours Hours, int WarnPercent = 75, string? EscalateTo = null, bool AlertAtRisk = true)
{
    public static SlaSettings Default { get; } = new(true,
        new Dictionary<string, SlaTarget>
        {
            [TicketPriority.Urgent] = new(30, 240, AroundTheClock: true),
            [TicketPriority.High] = new(60, 480),
            [TicketPriority.Normal] = new(240, 1440),
            [TicketPriority.Low] = new(480, 2400),
        },
        new BusinessHours([DayOfWeek.Sunday, DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday]));

    public SlaTarget TargetFor(string priority) =>
        Targets.TryGetValue(priority, out var t) ? t : Targets.TryGetValue(TicketPriority.Normal, out var n) ? n : Default.Targets[TicketPriority.Normal];
}

/// <summary>Counts and adds working minutes (pure: unit-tested).</summary>
public sealed class BusinessCalendar
{
    private readonly bool _always;
    private readonly TimeZoneInfo _zone;
    private readonly HashSet<DayOfWeek> _days;
    private readonly HashSet<DateOnly> _holidays;
    private readonly TimeSpan _start, _end;

    public BusinessCalendar(BusinessHours h, bool aroundTheClock)
    {
        _zone = h.TimeZone is { Length: > 0 } id ? TimeZoneInfo.FindSystemTimeZoneById(id) : TimeZoneInfo.Local;
        _days = [.. h.Days];
        _holidays = [.. h.Holidays ?? []];
        _start = ParseTime(h.Start);
        _end = ParseTime(h.End);
        _always = aroundTheClock || _days.Count == 0 || _end <= _start;
    }

    public static TimeSpan ParseTime(string s) =>
        TimeSpan.TryParseExact(s, ["hh\\:mm", "h\\:mm"], CultureInfo.InvariantCulture, out var t) && t >= TimeSpan.Zero && t <= TimeSpan.FromHours(24)
            ? t : throw new ArgumentException($"Invalid time '{s}' (use HH:mm).");

    private DateTime Local(DateTimeOffset t) => TimeZoneInfo.ConvertTime(t, _zone).DateTime;
    private DateTimeOffset Back(DateTime local) => new(local, _zone.GetUtcOffset(local));
    private bool WorkDay(DateTime day) => _days.Contains(day.DayOfWeek) && !_holidays.Contains(DateOnly.FromDateTime(day));

    /// <summary>Working minutes between two moments (0 when <paramref name="to"/> is not after <paramref name="from"/>).</summary>
    public double Minutes(DateTimeOffset from, DateTimeOffset to)
    {
        if (to <= from) return 0;
        if (_always) return (to - from).TotalMinutes;
        DateTime a = Local(from), b = Local(to);
        double total = 0;
        for (var day = a.Date; day <= b.Date; day = day.AddDays(1))
        {
            if (!WorkDay(day)) continue;
            var s = day + _start;
            var e = day + _end;
            var lo = a > s ? a : s;
            var hi = b < e ? b : e;
            if (hi > lo) total += (hi - lo).TotalMinutes;
        }
        return total;
    }

    /// <summary>The moment when <paramref name="minutes"/> working minutes have passed after <paramref name="from"/>.</summary>
    public DateTimeOffset Add(DateTimeOffset from, double minutes)
    {
        if (minutes <= 0) return from;
        if (_always) return from.AddMinutes(minutes);
        var t = Local(from);
        for (var guard = 0; guard < 3700; guard++)
        {
            var day = t.Date;
            if (WorkDay(day))
            {
                var s = day + _start;
                var e = day + _end;
                if (t < s) t = s;
                if (t < e)
                {
                    var left = (e - t).TotalMinutes;
                    if (minutes <= left) return Back(t.AddMinutes(minutes));
                    minutes -= left;
                }
            }
            t = day.AddDays(1);
        }
        throw new InvalidOperationException("The working-hours calendar has no working time.");
    }
}

public static class SlaStates
{
    public const string Met = "met", Ok = "ok", AtRisk = "at-risk", Breached = "breached", Paused = "paused";

    /// <summary>Worst first, for sorting and the overall state of a ticket.</summary>
    public static int Rank(string s) => s switch { Breached => 0, AtRisk => 1, Paused => 2, Ok => 3, _ => 4 };
}

/// <param name="UsedMinutes">Working minutes counted so far (or until the target was done).</param>
/// <param name="DueUtc">When the target runs out (null once met, missed or while paused).</param>
public sealed record SlaClock(double TargetMinutes, double UsedMinutes, DateTimeOffset? DueUtc, DateTimeOffset? DoneUtc, string State);

public sealed record TicketSla(Guid TicketId, int Number, string Priority, SlaClock Response, SlaClock Resolve, string Worst);

/// <summary>SLA of one ticket (pure: unit-tested).</summary>
public static class SlaCalculator
{
    public static TicketSla Evaluate(Ticket t, SlaSettings s, DateTimeOffset now)
    {
        var target = s.TargetFor(t.Priority);
        var cal = new BusinessCalendar(s.Hours, target.AroundTheClock);
        var warn = Math.Clamp(s.WarnPercent, 1, 100) / 100.0;
        var open = TicketStatus.IsOpen(t.Status);

        // First response: IT's first answer; a ticket settled without one counts as answered when it was settled.
        var responded = t.FirstResponseUtc ?? (open ? null : t.ResolvedUtc);
        var rUsed = cal.Minutes(t.CreatedUtc, responded ?? now);
        var response = responded is not null
            ? new SlaClock(target.ResponseMinutes, rUsed, null, responded, rUsed <= target.ResponseMinutes ? SlaStates.Met : SlaStates.Breached)
            : Running(cal, target.ResponseMinutes, rUsed, now, warn, paused: false);

        // Resolution: only time spent open or in progress counts (not waiting on the employee, not resolved before a reopen).
        var timeline = t.Timeline;
        double used = 0;
        for (var i = 0; i < timeline.Count; i++)
        {
            if (timeline[i].Status is not (TicketStatus.Open or TicketStatus.InProgress)) continue;
            var end = i + 1 < timeline.Count ? timeline[i + 1].At : open ? now : t.ResolvedUtc ?? now;
            used += cal.Minutes(timeline[i].At, end);
        }
        var resolve = !open
            ? new SlaClock(target.ResolveMinutes, used, null, t.ResolvedUtc, used <= target.ResolveMinutes ? SlaStates.Met : SlaStates.Breached)
            : Running(cal, target.ResolveMinutes, used, now, warn, paused: t.Status == TicketStatus.Waiting);

        var worst = SlaStates.Rank(response.State) <= SlaStates.Rank(resolve.State) ? response.State : resolve.State;
        return new TicketSla(t.Id, t.Number, t.Priority, response, resolve, worst);
    }

    private static SlaClock Running(BusinessCalendar cal, double target, double used, DateTimeOffset now, double warn, bool paused)
    {
        if (used >= target) return new SlaClock(target, used, null, null, SlaStates.Breached);
        if (paused) return new SlaClock(target, used, null, null, SlaStates.Paused);
        return new SlaClock(target, used, cal.Add(now, target - used), null, used >= target * warn ? SlaStates.AtRisk : SlaStates.Ok);
    }

    /// <summary>The escalation levels a ticket has reached that were not acted on yet (pure: unit-tested).</summary>
    public static IReadOnlyList<string> NewLevels(TicketSla sla, IReadOnlySet<string> fired)
    {
        var levels = new List<string>();
        void Add(string clock, string state)
        {
            if (state == SlaStates.AtRisk) levels.Add(clock + "-risk");
            if (state == SlaStates.Breached) levels.Add(clock + "-breach");
        }
        if (sla.Response.DoneUtc is null) Add("response", sla.Response.State);
        if (sla.Resolve.DoneUtc is null) Add("resolve", sla.Resolve.State);
        return [.. levels.Where(l => !fired.Contains(l))];
    }
}
