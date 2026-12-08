using System.Runtime.Versioning;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Backup;
using ServerGuard.Governance.Requests;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Network.Certificates;
using ServerGuard.Network.Snmp;
using ServerGuard.Operations.Assessment;
using ServerGuard.Operations.Updates;
using ServerGuard.Software;

namespace ServerGuard.Platform.Reports;

public static class ReportSections
{
    public const string Alerts = "alerts", Assessment = "assessment", Devices = "devices", Updates = "updates", Licences = "licences",
        Backups = "backups", Helpdesk = "helpdesk", Network = "network", Certificates = "certificates";

    public static readonly IReadOnlyList<string> All = [Alerts, Assessment, Devices, Updates, Licences, Backups, Helpdesk, Network, Certificates];
}

public static class ReportFrequencies
{
    public const string Daily = "daily", Weekly = "weekly", Monthly = "monthly";
}

/// <param name="DayOfWeek">Weekly: 0 = Sunday … 6 = Saturday.</param>
/// <param name="DayOfMonth">Monthly: 1–28.</param>
/// <param name="Hour">Local hour 0–23.</param>
public sealed record ReportSchedule(
    Guid Id, string Name, bool Enabled, string Frequency, int DayOfWeek, int DayOfMonth, int Hour, IReadOnlyList<string> Sections,
    bool Excel, bool Html, bool Email, IReadOnlyList<string>? EmailTo, bool Telegram, string Language = "ar",
    DateTimeOffset? LastRunUtc = null, string? LastResult = null);

public sealed record ReportScheduleRequest(
    string Name, bool Enabled, string Frequency, int DayOfWeek, int DayOfMonth, int Hour, IReadOnlyList<string>? Sections,
    bool Excel, bool Html, bool Email, IReadOnlyList<string>? EmailTo, bool Telegram, string? Language);

public sealed record ReportFile(string Name, string ContentType, byte[] Data);

/// <summary>
/// Builds the management report from the other modules (alerts, AD assessment, devices, Windows updates, licences, backups,
/// helpdesk, SNMP devices, certificates) and sends it on a schedule as Excel and printable HTML by email and/or Telegram.
/// Modules that are not installed are skipped, so the report never fails because one source is missing.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ReportService(IServiceProvider services, Notifier notifier, TimeProvider clock, ILogger<ReportService> logger)
{
    private readonly string _file = JsonFile.PathOf("platform", "reports.json");
    private readonly Lock _gate = new();

    public IReadOnlyList<ReportSchedule> Schedules() => JsonFile.Load<List<ReportSchedule>>(_file) ?? [];

    public static ReportSchedule Validate(Guid id, ReportScheduleRequest r, ReportSchedule? old)
    {
        var name = (r.Name ?? "").Trim();
        if (name.Length is 0 or > 80) throw new ArgumentException("Report name is required (max 80 characters).");
        if (r.Frequency is not (ReportFrequencies.Daily or ReportFrequencies.Weekly or ReportFrequencies.Monthly))
            throw new ArgumentException("Frequency must be daily, weekly or monthly.");
        if (r.Hour is < 0 or > 23) throw new ArgumentException("Hour must be 0–23.");
        if (r.DayOfWeek is < 0 or > 6) throw new ArgumentException("Day of week must be 0–6.");
        if (r.DayOfMonth is < 1 or > 28) throw new ArgumentException("Day of month must be 1–28.");
        var sections = (r.Sections ?? []).Where(ReportSections.All.Contains).Distinct().ToList();
        if (sections.Count == 0) throw new ArgumentException("Choose at least one section.");
        if (!r.Excel && !r.Html) throw new ArgumentException("Choose Excel and/or HTML.");
        var to = (r.EmailTo ?? []).Select(x => x.Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var t in to)
            if (!System.Net.Mail.MailAddress.TryCreate(t, out _)) throw new ArgumentException($"'{t}' is not an email address.");
        return new ReportSchedule(id, name, r.Enabled, r.Frequency, r.DayOfWeek, r.DayOfMonth, r.Hour, sections, r.Excel, r.Html, r.Email, to, r.Telegram,
            r.Language == "en" ? "en" : "ar", old?.LastRunUtc, old?.LastResult);
    }

    public ReportSchedule Save(Guid? id, ReportScheduleRequest req)
    {
        lock (_gate)
        {
            var list = Schedules().ToList();
            var old = id is { } x ? list.FirstOrDefault(s => s.Id == x) ?? throw new KeyNotFoundException("Report not found.") : null;
            var s = Validate(old?.Id ?? Guid.NewGuid(), req, old);
            if (old is not null) list[list.IndexOf(old)] = s; else list.Add(s);
            JsonFile.Save(_file, list);
            return s;
        }
    }

    public bool Delete(Guid id)
    {
        lock (_gate)
        {
            var list = Schedules().ToList();
            if (list.RemoveAll(s => s.Id == id) == 0) return false;
            JsonFile.Save(_file, list);
            return true;
        }
    }

    /// <summary>True when the schedule's slot for the current period has passed and it has not run in that slot yet.</summary>
    public static bool IsDue(ReportSchedule s, DateTime nowLocal, DateTime? lastRunLocal)
    {
        if (!s.Enabled) return false;
        var slot = LastSlot(s, nowLocal);
        return slot <= nowLocal && (lastRunLocal is null || lastRunLocal < slot);
    }

    /// <summary>The most recent scheduled time at or before <paramref name="now"/>.</summary>
    public static DateTime LastSlot(ReportSchedule s, DateTime now)
    {
        var today = now.Date.AddHours(s.Hour);
        switch (s.Frequency)
        {
            case ReportFrequencies.Daily:
                return today <= now ? today : today.AddDays(-1);
            case ReportFrequencies.Weekly:
                var back = ((int)now.DayOfWeek - s.DayOfWeek + 7) % 7;
                var slot = today.AddDays(-back);
                return slot <= now ? slot : slot.AddDays(-7);
            default:
                var m = new DateTime(now.Year, now.Month, s.DayOfMonth, s.Hour, 0, 0, now.Kind);
                return m <= now ? m : m.AddMonths(-1);
        }
    }

    // ---------------- building ----------------

    private static string L(bool ar, string en, string arabic) => ar ? arabic : en;

    public async Task<ReportDocument> BuildAsync(IReadOnlyList<string> sections, bool arabic, CancellationToken ct)
    {
        var ar = arabic;
        var now = clock.GetUtcNow();
        var summary = new List<KeyValuePair<string, string>>();
        var tables = new List<ReportTable>();
        void Kpi(string en, string a, object v) => summary.Add(new(L(ar, en, a), XlsxWriter.Text(v)));

        if (sections.Contains(ReportSections.Alerts) && services.GetService<AlertService>() is { } alerts)
        {
            var open = alerts.List(true);
            Kpi("Open alerts", "تنبيهات مفتوحة", open.Count);
            Kpi("Critical alerts", "تنبيهات حرجة", open.Count(a => a.Severity == Severity.Critical));
            tables.Add(new ReportTable(L(ar, "Open alerts", "التنبيهات المفتوحة"),
                [L(ar, "Severity", "الخطورة"), L(ar, "Category", "الفئة"), L(ar, "Title", "العنوان"), L(ar, "Detail", "التفاصيل"), L(ar, "Since", "منذ"), L(ar, "Count", "مرات")],
                open.OrderByDescending(a => a.Severity).ThenByDescending(a => a.LastSeenUtc)
                    .Select(a => (IReadOnlyList<object?>)[a.Severity.ToString(), a.Category, a.Title, a.Detail, a.RaisedUtc, a.Count]).ToList()));
        }

        if (sections.Contains(ReportSections.Assessment) && services.GetService<AssessmentService>() is { } assessment)
        {
            var rep = assessment.Latest();
            if (rep is not null)
            {
                Kpi("AD security score", "درجة أمان AD", $"{rep.Score} ({rep.Grade})");
                tables.Add(new ReportTable(L(ar, "AD security findings", "ملاحظات أمان AD"),
                    [L(ar, "Finding", "الملاحظة"), L(ar, "Severity", "الخطورة"), L(ar, "Count", "العدد"), L(ar, "Examples", "أمثلة")],
                    rep.Findings.OrderByDescending(f => f.Penalty)
                        .Select(f => (IReadOnlyList<object?>)[f.Id, f.Severity, f.Count, string.Join(", ", f.Items.Take(5).Select(i => i.Name))]).ToList(),
                    L(ar, $"Checked {rep.At.LocalDateTime:yyyy-MM-dd HH:mm}", $"آخر فحص {rep.At.LocalDateTime:yyyy-MM-dd HH:mm}")));
            }
        }

        var agents = services.GetService<AgentRegistry>();
        if (sections.Contains(ReportSections.Devices) && agents is not null)
        {
            var list = agents.List();
            Kpi("Devices online", "أجهزة متصلة", $"{list.Count(a => a.Online)}/{list.Count}");
            tables.Add(new ReportTable(L(ar, "Devices", "الأجهزة"),
                [L(ar, "Device", "الجهاز"), L(ar, "Online", "متصل"), L(ar, "Last seen", "آخر ظهور"), "IP", "OS", L(ar, "Worst disk %", "أعلى امتلاء قرص %"),
                 L(ar, "Antivirus", "مضاد الفيروسات"), L(ar, "Users", "المستخدمون")],
                list.OrderBy(a => a.MachineName).Select(a => (IReadOnlyList<object?>)[a.MachineName, a.Online, a.LastSeenUtc, a.LastIp, a.Os,
                    a.WorstDiskPercent is { } d ? Math.Round(d, 1) : null,
                    a.Defender is null ? null : a.Defender.RealTimeProtection ? "on" : "OFF",
                    string.Join(", ", a.LoggedOnUsers)]).ToList()));
        }

        if (sections.Contains(ReportSections.Updates) && services.GetService<UpdatesService>() is { } updates)
        {
            var u = updates.Overview();
            Kpi("Up to date", "محدّثة", $"{u.UpToDate}/{u.Devices}");
            Kpi("Restart pending", "تحتاج إعادة تشغيل", u.RebootPending);
            tables.Add(new ReportTable(L(ar, "Windows updates", "تحديثات ويندوز"),
                [L(ar, "Device", "الجهاز"), L(ar, "Status", "الحالة"), L(ar, "Pending", "معلّقة"), L(ar, "Last installed", "آخر تثبيت"), L(ar, "Days", "أيام"), L(ar, "Restart", "إعادة تشغيل")],
                u.Rows.OrderByDescending(r => r.DaysSinceUpdate ?? 0)
                    .Select(r => (IReadOnlyList<object?>)[r.Machine, r.Status, r.Pending, r.LastUpdateInstalled, r.DaysSinceUpdate, r.RebootPending]).ToList()));
        }

        if (sections.Contains(ReportSections.Licences) && services.GetService<SoftwareInventory>() is { } inv)
        {
            var rows = inv.LicenceReport();
            Kpi("Licences over limit", "تراخيص متجاوزة", rows.Count(r => r.OverLimit));
            tables.Add(new ReportTable(L(ar, "Software licences", "تراخيص البرامج"),
                [L(ar, "Product", "البرنامج"), L(ar, "Owned", "المملوك"), L(ar, "Installed", "المثبت"), L(ar, "Over limit", "متجاوز"), L(ar, "Devices", "الأجهزة")],
                rows.Select(r => (IReadOnlyList<object?>)[r.Licence.Product, r.Licence.Owned, r.Installed, r.OverLimit, string.Join(", ", r.Machines.Take(30))]).ToList()));
        }

        if (sections.Contains(ReportSections.Backups) && services.GetService<BackupStore>() is { } backups)
        {
            var since = now.AddDays(-31);
            var runs = backups.History().Where(r => r.StartedUtc >= since).OrderByDescending(r => r.StartedUtc).ToList();
            Kpi("Backups (31 days) ok/failed", "النسخ الاحتياطي (31 يوم) ناجح/فاشل",
                $"{runs.Count(r => r.Status is RunStatus.Succeeded or RunStatus.Warning)}/{runs.Count(r => r.Status == RunStatus.Failed)}");
            foreach (var job in backups.Jobs().Where(j => j.Enabled))
            {
                var last = runs.FirstOrDefault(r => r.JobId == job.Id && r.Status is RunStatus.Succeeded or RunStatus.Warning);
                if (last is null || last.StartedUtc < now.AddDays(-2))
                    summary.Add(new(L(ar, $"No recent backup: {job.Name}", $"لا توجد نسخة حديثة: {job.Name}"), last is null ? "-" : XlsxWriter.Text(last.StartedUtc)));
            }
            tables.Add(new ReportTable(L(ar, "Backups (last 31 days)", "النسخ الاحتياطي (آخر 31 يوم)"),
                [L(ar, "Job", "المهمة"), L(ar, "Started", "البداية"), L(ar, "Status", "الحالة"), L(ar, "Size MB", "الحجم MB"), L(ar, "Verified", "تم التحقق"), L(ar, "Error", "الخطأ")],
                runs.Select(r => (IReadOnlyList<object?>)[r.JobName, r.StartedUtc, r.Status.ToString(), Math.Round(r.ArchiveBytes / 1048576.0, 1), r.Verified, r.Error]).ToList()));
        }

        if (sections.Contains(ReportSections.Helpdesk) && services.GetService<HelpdeskService>() is { } helpdesk)
        {
            var all = helpdesk.All();
            var open = all.Where(t => t.Status is not (TicketStatus.Resolved or TicketStatus.Closed)).ToList();
            var resolved = all.Where(t => t.ResolvedUtc is { } r && r >= now.AddDays(-31)).ToList();
            Kpi("Open tickets", "تذاكر مفتوحة", open.Count);
            if (resolved.Count > 0)
                Kpi("Avg. time to resolve (h)", "متوسط وقت الحل (ساعة)", Math.Round(resolved.Average(t => (t.ResolvedUtc!.Value - t.CreatedUtc).TotalHours), 1));
            tables.Add(new ReportTable(L(ar, "Open tickets", "التذاكر المفتوحة"),
                ["#", L(ar, "User", "المستخدم"), L(ar, "Device", "الجهاز"), L(ar, "Subject", "الموضوع"), L(ar, "Priority", "الأولوية"), L(ar, "Status", "الحالة"), L(ar, "Assigned", "المسؤول"), L(ar, "Created", "التاريخ")],
                open.Select(t => (IReadOnlyList<object?>)[t.Number, t.User, t.Computer, t.Subject, t.Priority, t.Status, t.AssignedTo, t.CreatedUtc]).ToList()));
        }

        if (sections.Contains(ReportSections.Network) && services.GetService<NetworkMonitor>() is { } net)
        {
            var devs = net.Overview();
            Kpi("Network devices with problems", "أجهزة شبكة بها مشاكل", $"{devs.Count(d => d.Problems.Count > 0)}/{devs.Count}");
            tables.Add(new ReportTable(L(ar, "Network devices (SNMP)", "أجهزة الشبكة (SNMP)"),
                [L(ar, "Device", "الجهاز"), L(ar, "Type", "النوع"), L(ar, "Address", "العنوان"), L(ar, "Reachable", "متاح"), L(ar, "Problems", "المشاكل"), L(ar, "Supplies", "الأحبار")],
                devs.Select(d => (IReadOnlyList<object?>)[d.Device.Name, d.Device.Kind, d.Device.Host, d.State?.Reachable, string.Join("; ", d.Problems),
                    d.State?.Supplies is { Count: > 0 } s ? string.Join(", ", s.Select(x => $"{x.Name} {x.Percent}%")) : null]).ToList()));
        }

        if (sections.Contains(ReportSections.Certificates) && services.GetService<CertificateService>() is { } certs)
        {
            try
            {
                var list = await certs.CheckAsync(ct);
                Kpi("Certificates expiring ≤30 days", "شهادات تنتهي خلال 30 يوم", list.Count(c => c.Error is null && c.DaysLeft <= 30));
                tables.Add(new ReportTable(L(ar, "Certificates", "الشهادات"),
                    [L(ar, "Source", "المصدر"), L(ar, "Subject", "الاسم"), L(ar, "Expires", "تنتهي"), L(ar, "Days left", "الأيام المتبقية"), L(ar, "Error", "الخطأ")],
                    list.OrderBy(c => c.DaysLeft).Select(c => (IReadOnlyList<object?>)[c.Source, c.Subject, c.Error is null ? c.NotAfter : null, c.Error is null ? c.DaysLeft : null, c.Error]).ToList()));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Certificate section of the report failed");
            }
        }

        return new ReportDocument(L(ar, "ServerGuard management report", "تقرير ServerGuard الإداري"), now, Environment.MachineName, summary, tables);
    }

    public async Task<IReadOnlyList<ReportFile>> FilesAsync(ReportSchedule s, CancellationToken ct)
    {
        var doc = await BuildAsync(s.Sections, s.Language != "en", ct);
        var stamp = doc.At.LocalDateTime.ToString("yyyy-MM-dd");
        var files = new List<ReportFile>();
        var safe = new string(s.Name.Select(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' ? ch : '-').ToArray());
        if (s.Excel) files.Add(new ReportFile($"{safe}-{stamp}.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", XlsxWriter.Build(doc)));
        if (s.Html) files.Add(new ReportFile($"{safe}-{stamp}.html", "text/html", Encoding.UTF8.GetBytes(HtmlReportWriter.Build(doc, s.Language != "en"))));
        return files;
    }

    /// <summary>Builds and sends one report now; records the result on the schedule.</summary>
    public async Task<IReadOnlyDictionary<string, string>> RunAsync(Guid id, CancellationToken ct)
    {
        var s = Schedules().FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Report not found.");
        if (!s.Email && !s.Telegram) throw new ArgumentException("Choose email and/or Telegram to send the report.");
        var files = await FilesAsync(s, ct);
        var text = s.Language == "en"
            ? $"ServerGuard report \"{s.Name}\" from {Environment.MachineName}. Open the .html file and print it to PDF, or open the .xlsx in Excel."
            : $"تقرير ServerGuard \"{s.Name}\" من {Environment.MachineName}. افتح ملف ‎.html‎ واطبعه PDF، أو افتح ‎.xlsx‎ في Excel.";
        var result = await notifier.SendDocumentsAsync($"ServerGuard: {s.Name}", text, files.Select(f => (f.Name, f.ContentType, f.Data)).ToList(),
            s.Email, s.Telegram, s.EmailTo, ct);
        lock (_gate)
        {
            var list = Schedules().ToList();
            var i = list.FindIndex(x => x.Id == id);
            if (i >= 0)
            {
                list[i] = list[i] with { LastRunUtc = clock.GetUtcNow(), LastResult = string.Join("; ", result.Select(kv => $"{kv.Key}: {kv.Value}")) };
                JsonFile.Save(_file, list);
            }
        }
        if (result.Values.Any(v => v != "ok"))
            services.GetService<AlertService>()?.Raise($"report:{id}", Severity.Warning, "reports", $"Report '{s.Name}' was not delivered",
                string.Join("; ", result.Where(kv => kv.Value != "ok").Select(kv => $"{kv.Key}: {kv.Value}")), "reports");
        else services.GetService<AlertService>()?.Resolve($"report:{id}");
        return result;
    }

    public async Task RunDueAsync(CancellationToken ct)
    {
        var now = clock.GetLocalNow().DateTime;
        foreach (var s in Schedules())
        {
            if (!IsDue(s, now, s.LastRunUtc?.ToLocalTime().DateTime)) continue;
            try { await RunAsync(s.Id, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Scheduled report {Name} failed", s.Name); }
        }
    }
}

[SupportedOSPlatform("windows")]
public sealed class ReportScheduler(ReportService reports, ILogger<ReportScheduler> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromMinutes(2), stoppingToken);
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(5));
        do
        {
            try { await reports.RunDueAsync(stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Report scheduler failed"); }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
