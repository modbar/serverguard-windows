using System.Net;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Crypto;
using ServerGuard.Governance.Requests;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.ServiceDesk;

namespace ServerGuard.Core.Tests;

public sealed class ManualClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}

public class SlaCalculatorTests
{
    // Sunday 6 December 2026, UTC: the working week is Sunday to Thursday, 09:00-17:00.
    private static readonly DateTimeOffset Sun = new(2026, 12, 6, 0, 0, 0, TimeSpan.Zero);
    private static readonly BusinessHours Hours = new([DayOfWeek.Sunday, DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday], TimeZone: "UTC");
    private static readonly SlaSettings S = SlaSettings.Default with { Hours = Hours };

    private static DateTimeOffset At(int day, int hour, int minute = 0) => Sun.AddDays(day).AddHours(hour).AddMinutes(minute);

    private static Ticket T(string priority = "normal", string status = "open", DateTimeOffset? created = null, DateTimeOffset? response = null,
        DateTimeOffset? resolved = null, IReadOnlyList<TicketStatusChange>? history = null) =>
        new(Guid.NewGuid(), 7, "ali", "PC1", "Printer", "It does not print", "printer", priority, status, created ?? At(0, 9), created ?? At(0, 9), [],
            ResolvedUtc: resolved, FirstResponseUtc: response, History: history);

    [Fact]
    public void Working_minutes_skip_nights_weekends_and_holidays()
    {
        var cal = new BusinessCalendar(Hours, false);
        Assert.Equal(120, cal.Minutes(At(4, 16), At(7, 10)));          // Thu 16:00 -> Sun 10:00: 60 + 60
        Assert.Equal(30, cal.Minutes(At(0, 7), At(0, 9, 30)));         // before the day starts
        Assert.Equal(0, cal.Minutes(At(5, 10), At(5, 15)));            // Friday
        Assert.Equal(0, cal.Minutes(At(1, 10), At(1, 9)));
        Assert.Equal(At(7, 9, 30), cal.Add(At(4, 16, 30), 60));        // Thu 16:30 + 1h -> Sun 09:30
        Assert.Equal(At(0, 9, 30), cal.Add(At(0, 6), 30));            // the clock starts at 09:00
        var holiday = new BusinessCalendar(Hours with { Holidays = [DateOnly.FromDateTime(At(7, 0).UtcDateTime)] }, false);
        Assert.Equal(At(8, 9, 30), holiday.Add(At(4, 16, 30), 60));    // Sunday off -> Monday
        Assert.Equal(60, holiday.Minutes(At(4, 16), At(7, 17)));
        var always = new BusinessCalendar(Hours, true);
        Assert.Equal(At(5, 11), always.Add(At(5, 10), 60));
        Assert.Equal(1440, always.Minutes(At(5, 0), At(6, 0)));
        Assert.Throws<ArgumentException>(() => BusinessCalendar.ParseTime("25:00"));
    }

    [Fact]
    public void Response_clock_warns_then_breaches_and_stops_at_the_answer()
    {
        var t = T(); // normal: answer in 240 working minutes
        var ok = SlaCalculator.Evaluate(t, S, At(0, 11));
        Assert.Equal(SlaStates.Ok, ok.Response.State);
        Assert.Equal(At(0, 13), ok.Response.DueUtc);
        Assert.Equal(SlaStates.AtRisk, SlaCalculator.Evaluate(t, S, At(0, 12, 30)).Response.State); // 210 of 240 > 75%
        var late = SlaCalculator.Evaluate(t, S, At(0, 13, 10));
        Assert.Equal(SlaStates.Breached, late.Response.State);
        Assert.Equal(SlaStates.Breached, late.Worst);
        Assert.Null(late.Response.DueUtc);

        var answered = SlaCalculator.Evaluate(T(response: At(0, 10)), S, At(2, 9));
        Assert.Equal(SlaStates.Met, answered.Response.State);
        Assert.Equal(60, answered.Response.UsedMinutes);
        Assert.Equal(SlaStates.Breached, SlaCalculator.Evaluate(T(response: At(1, 9)), S, At(2, 9)).Response.State); // 480 > 240

        // Urgent counts around the clock: created Friday night, 30 minutes to answer.
        var urgent = T("urgent", created: At(5, 22));
        Assert.Equal(SlaStates.Breached, SlaCalculator.Evaluate(urgent, S, At(5, 22, 31)).Response.State);
    }

    [Fact]
    public void Resolution_pauses_while_waiting_on_the_employee()
    {
        var history = new List<TicketStatusChange>
        {
            new(At(0, 9), "open", "ali"), new(At(0, 10), "waiting", "it"), new(At(1, 9), "open", "ali"),
        };
        var t = T(response: At(0, 10), history: history);
        var s = SlaCalculator.Evaluate(t, S, At(1, 10));
        Assert.Equal(120, s.Resolve.UsedMinutes); // 9-10 Sunday + 9-10 Monday; the waiting night is not counted
        Assert.Equal(SlaStates.Ok, s.Resolve.State);

        var waiting = SlaCalculator.Evaluate(T(status: "waiting", response: At(0, 10), history: history.Take(2).ToList()), S, At(3, 12));
        Assert.Equal(SlaStates.Paused, waiting.Resolve.State);
        Assert.Equal(60, waiting.Resolve.UsedMinutes);
        Assert.Null(waiting.Resolve.DueUtc);

        var done = SlaCalculator.Evaluate(T(status: "resolved", response: At(0, 10), resolved: At(0, 15),
            history: [new(At(0, 9), "open", "ali"), new(At(0, 15), "resolved", "it")]), S, At(4, 9));
        Assert.Equal(SlaStates.Met, done.Resolve.State);
        Assert.Equal(360, done.Resolve.UsedMinutes);
        Assert.Equal(At(0, 15), done.Resolve.DoneUtc);

        // Old ticket without a history: open from creation until resolved.
        var legacy = SlaCalculator.Evaluate(T(status: "closed", resolved: At(3, 9)), S, At(4, 9));
        Assert.Equal(3 * 480, legacy.Resolve.UsedMinutes);
        Assert.Equal(SlaStates.Met, legacy.Resolve.State);   // 1440 <= 1440
        Assert.Equal(SlaStates.Breached, legacy.Response.State); // never answered before it was settled 3 days later
    }

    [Fact]
    public void Escalation_levels_fire_once()
    {
        var late = SlaCalculator.Evaluate(T(), S, At(0, 13, 10));
        Assert.Equal(["response-breach"], SlaCalculator.NewLevels(late, new HashSet<string>()));
        Assert.Empty(SlaCalculator.NewLevels(late, new HashSet<string> { "response-breach" }));
        var risky = SlaCalculator.Evaluate(T(), S, At(0, 12, 30));
        Assert.Equal(["response-risk"], SlaCalculator.NewLevels(risky, new HashSet<string>()));
        Assert.Empty(SlaCalculator.NewLevels(SlaCalculator.Evaluate(T(response: At(0, 10)), S, At(0, 12)), new HashSet<string>()));
    }

    [Fact]
    public void Report_and_settings()
    {
        var items = new[]
        {
            T(response: At(0, 10), status: "resolved", resolved: At(0, 12)) with { AssignedTo = "omar" },
            T(response: At(1, 9), status: "resolved", resolved: At(3, 9)) with { AssignedTo = "omar" },
            T("high"),
        }.Select(t => (t, SlaCalculator.Evaluate(t, S, At(1, 12)))).ToList();
        var r = SlaService.BuildReport(items, At(1, 12), 30);
        Assert.Equal(3, r.Overall.Tickets);
        Assert.Equal(2, r.Overall.ResponseDone);
        Assert.Equal(1, r.Overall.ResponseMet);
        Assert.Equal(2, r.Overall.ResolveDone);
        Assert.Equal(1, r.OpenBreached);   // the high ticket: 60 minutes to answer, a day ago
        Assert.Equal("urgent", r.ByPriority[0].Key);
        Assert.Equal(2, r.ByAssignee.Single(x => x.Key == "omar").Tickets);

        var v = SlaService.Validate(S with { EscalateTo = @"CONTOSO\Omar", Hours = Hours with { Days = [DayOfWeek.Monday, DayOfWeek.Sunday, DayOfWeek.Monday] } });
        Assert.Equal("Omar", v.EscalateTo);
        Assert.Equal([DayOfWeek.Sunday, DayOfWeek.Monday], v.Hours.Days);
        Assert.Equal(4, v.Targets.Count);
        var bad = new Dictionary<string, SlaTarget>(S.Targets) { ["high"] = new(120, 60) };
        Assert.Throws<ArgumentException>(() => SlaService.Validate(S with { Targets = bad }));
        Assert.Throws<ArgumentException>(() => SlaService.Validate(S with { WarnPercent = 20 }));
        Assert.Throws<ArgumentException>(() => SlaService.Validate(S with { Hours = Hours with { Start = "18:00" } }));
        Assert.Throws<ArgumentException>(() => SlaService.Validate(S with { Hours = Hours with { TimeZone = "Mars/Base" } }));
        Assert.Throws<ArgumentException>(() => SlaService.Validate(S with { EscalateTo = "a;b'c" }));
    }
}

public class KnowledgeBaseTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 10, 0, 0, TimeSpan.Zero);

    private static Article A(string title, string body, string audience = "everyone", bool published = true, params string[] tags) =>
        new(Guid.NewGuid(), 1, title, body, "other", tags, audience, published, "it", Now, "it", Now);

    [Fact]
    public void Arabic_spelling_variants_match()
    {
        Assert.Equal(TextSearch.Normalize("الطابعة إنها"), TextSearch.Normalize("الطابعه انها"));
        Assert.Equal(["طابعه", "بتطبع"], TextSearch.Tokens("الطابعة مش بتطبع"));
        Assert.Equal(["printer", "offline"], TextSearch.Tokens("My printer is OFFLINE!"));
        Assert.Equal(TextSearch.Tokens("كلمة المرور"), TextSearch.Tokens("كلمه المُرور"));
    }

    [Fact]
    public void Search_ranks_title_over_body_and_hides_drafts_from_employees()
    {
        var printer = A("الطابعة مش بتطبع", "افتح Devices and Printers واعمل Clear queue ثم أعد تشغيل خدمة Print Spooler.", tags: "printer");
        var vpn = A("VPN does not connect", "Check the internet first, then the printer of nothing.");
        var draft = A("طابعة الدور التاني", "خطوات داخلية", published: false);
        var hits = KnowledgeBaseService.Search([vpn, printer, draft], "الطابعه واقفة");
        Assert.Equal(printer.Id, hits[0].Article.Id);
        Assert.Contains(hits, h => h.Article.Id == draft.Id);
        Assert.DoesNotContain(KnowledgeBaseService.Search([printer, vpn], "printer").Take(1), h => h.Article.Id == vpn.Id);
        Assert.Empty(KnowledgeBaseService.Search([printer, vpn], "مش في"));    // common words only
        Assert.True(KnowledgeBaseService.ForEmployees(printer));
        Assert.False(KnowledgeBaseService.ForEmployees(draft));
        Assert.False(KnowledgeBaseService.ForEmployees(A("x y z", "internal steps here", audience: "it")));
    }

    private static Ticket T(int n, string subject, string category = "printer", int daysAgo = 1) =>
        new(Guid.NewGuid(), n, "u" + n, null, subject, subject, category, "normal", "resolved", Now.AddDays(-daysAgo), Now, []);

    [Fact]
    public void Recurring_problems_without_an_article()
    {
        var tickets = new[]
        {
            T(1, "الطابعة مش بتطبع"), T(2, "الطابعه بتطبع ورق فاضي"), T(3, "مشكلة في الطابعة"), T(4, "Outlook password prompt", "email"),
            T(5, "outlook keeps asking for password", "email"), T(6, "الطابعة قديمة", daysAgo: 200),
        };
        var r = KnowledgeBaseService.Recurring(tickets, [], Now.AddDays(-60));
        var printer = Assert.Single(r);
        Assert.Equal(3, printer.Count);
        Assert.Contains("طابعه", printer.Words);
        Assert.Equal([3, 2, 1], printer.Tickets);
        Assert.Equal(2, KnowledgeBaseService.Recurring(tickets, [], Now.AddDays(-60), minCount: 2).Count);
        Assert.Empty(KnowledgeBaseService.Recurring(tickets, [A("حل مشاكل الطابعة", "خطوات")], Now.AddDays(-60)));
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class ServiceDeskServiceTests : IDisposable
{
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _dir = new();

    public ServiceDeskServiceTests() => JsonFile.DataDirectory = _dir.Path;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }

    [Fact]
    public void Tickets_record_the_first_answer_and_late_tickets_are_escalated()
    {
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 6, 9, 0, 0, TimeSpan.Zero)); // Sunday 09:00 UTC
        var agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), clock, NullLogger<AgentRegistry>.Instance);
        var alerts = BitLockerServiceTests.Alerts();
        var helpdesk = new HelpdeskService(agents, alerts, clock);
        var sla = new SlaService(helpdesk, alerts, clock, NullLogger<SlaService>.Instance);
        sla.Save(SlaSettings.Default with { Hours = SlaSettings.Default.Hours with { TimeZone = "UTC" }, EscalateTo = "omar" });

        var t = helpdesk.Create(new NewTicket("Printer stopped", "Nothing prints since morning", "printer", "high", "PC1", null), @"CONTOSO\ali", IPAddress.Loopback);
        Assert.Single(t.Timeline);
        clock.Now = clock.Now.AddMinutes(20);
        t = helpdesk.Update(t.Id, new TicketUpdate(null, null, null, "looking", Internal: true), "it1", isIt: true);
        Assert.Null(t.FirstResponseUtc); // internal notes are not an answer

        clock.Now = clock.Now.AddMinutes(30); // 50 of 60 minutes: at risk
        Assert.Equal(1, sla.Check());
        Assert.Contains(alerts.List(true), a => a.Key == $"sla:{t.Id}:response" && a.Severity == Severity.Warning);
        Assert.Equal(0, sla.Check());

        clock.Now = clock.Now.AddMinutes(15); // late: critical, and the unassigned ticket goes to the escalation contact
        Assert.Equal(1, sla.Check());
        Assert.Contains(alerts.List(true), a => a.Key == $"sla:{t.Id}:response" && a.Severity == Severity.Critical);
        t = helpdesk.Get(t.Id);
        Assert.Equal("omar", t.AssignedTo);
        Assert.Contains(t.Comments, c => c.Internal && c.Text.StartsWith("SLA:", StringComparison.Ordinal));
        Assert.Null(t.FirstResponseUtc);

        clock.Now = clock.Now.AddMinutes(5);
        t = helpdesk.Update(t.Id, new TicketUpdate("waiting", null, null, "Please restart the printer"), "omar", isIt: true);
        Assert.Equal(clock.Now, t.FirstResponseUtc);
        Assert.Equal(["open", "waiting"], t.Timeline.Select(h => h.Status));
        sla.Check();
        Assert.DoesNotContain(alerts.List(true), a => a.Key.StartsWith($"sla:{t.Id}", StringComparison.Ordinal)); // nothing late any more

        var overview = sla.Overview(30);
        var view = Assert.Single(overview.Tickets);
        Assert.Equal(SlaStates.Breached, view.Response.State);
        Assert.Equal(SlaStates.Paused, view.Resolve.State);
        Assert.Equal(1, overview.Report.OpenBreached);

        // Knowledge base round trip.
        var kb = new KnowledgeBaseService(clock);
        var a = kb.Save(null, new ArticleRequest("الطابعة مش بتطبع", "امسح قائمة الطباعة وأعد تشغيل Print Spooler.", "printer", ["طابعة", "spooler"], null, true, t.Number), "omar");
        Assert.Equal(1, a.Number);
        Assert.Equal(t.Number, a.FromTicket);
        Assert.Equal(a.Id, kb.SuggestFor(helpdesk.Create(new NewTicket("الطابعه واقفة", "مش بتطبع خالص", "printer", null, null, null), "sara", null))[0].Article.Id);
        kb.Feedback(a.Id, helpful: true, solved: true);
        Assert.Equal((1, 1, 0), (kb.Get(a.Id).Helpful, kb.Get(a.Id).Solved, kb.Get(a.Id).NotHelpful));
        Assert.Throws<ArgumentException>(() => kb.Save(null, new ArticleRequest("x", "short", null, null, null, true), "omar"));
        Assert.True(kb.Delete(a.Id));
    }
}
