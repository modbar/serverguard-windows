using System.Net;
using ServerGuard.Core.Activity;
using ServerGuard.Infrastructure.Activity;

namespace ServerGuard.Insights;

public sealed record DomainStat(string Domain, int Visits, int Users, int Days, DateTimeOffset FirstSeen, DateTimeOffset LastSeen, bool New, bool Suggested);

public sealed record UserDomainStat(string Domain, int Visits, int Days, DateTimeOffset LastVisit, double Share);

public sealed record UserStat(string User, IReadOnlyList<string> Machines, int Visits, int Domains, int ActiveDays, IReadOnlyList<UserDomainStat> Top);

public sealed record DayStat(DateOnly Date, int Visits, int Users);

public sealed record WebInsightsReport(
    DateTimeOffset From, DateTimeOffset To, int Visits, int Users, int Domains,
    IReadOnlyList<DomainStat> TopDomains, IReadOnlyList<UserStat> PerUser, IReadOnlyList<DayStat> ByDay, IReadOnlyList<DomainStat> NewDomains,
    IReadOnlyList<string> SuggestedAllowlist);

public sealed record WebInsightsOptions(int TopDomains = 25, int TopPerUser = 10, int SuggestMinUsers = 2, int SuggestMinDays = 3, string? User = null);

/// <summary>
/// Which websites people actually use, per user and for the whole company: the basis for the allow-list ("default deny")
/// policy. Visits come from browser history collected by the agent (kind "web").
/// </summary>
public sealed class WebInsights(ActivityStore store)
{
    public WebInsightsReport Analyze(DateTimeOffset from, DateTimeOffset to, WebInsightsOptions? options = null)
    {
        var o = options ?? new WebInsightsOptions();
        var current = store.Scan(from, to, ActivityKinds.Web);
        // Same-length window just before: a domain with no visits there is "new" in this period.
        var previousDomains = new HashSet<string>(
            store.Scan(from - (to - from), from.AddTicks(-1), ActivityKinds.Web).Select(e => DomainName.Of(e.Target)).OfType<string>(),
            StringComparer.OrdinalIgnoreCase);
        return Build(current, from, to, o, previousDomains);
    }

    /// <summary>Pure aggregation (unit-tested).</summary>
    public static WebInsightsReport Build(IEnumerable<ActivityEvent> events, DateTimeOffset from, DateTimeOffset to, WebInsightsOptions o, ISet<string> previousDomains)
    {
        var rows = events
            .Where(e => e.Kind == ActivityKinds.Web)
            .Select(e => (e, Domain: DomainName.Of(e.Target), User: string.IsNullOrWhiteSpace(e.User) ? "(unknown)" : e.User.Trim()))
            .Where(x => x.Domain is not null && (o.User is null || x.User.Contains(o.User, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        var byDomain = rows.GroupBy(r => r.Domain!, StringComparer.OrdinalIgnoreCase).Select(g =>
        {
            var users = g.Select(r => r.User).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            var days = g.Select(r => DateOnly.FromDateTime(r.e.At.UtcDateTime)).Distinct().Count();
            var isNew = !previousDomains.Contains(g.Key);
            return new DomainStat(g.Key, g.Count(), users, days, g.Min(r => r.e.At), g.Max(r => r.e.At), isNew,
                Suggested: users >= o.SuggestMinUsers || days >= o.SuggestMinDays);
        }).OrderByDescending(d => d.Users).ThenByDescending(d => d.Visits).ToList();

        var perUser = rows.GroupBy(r => r.User, StringComparer.OrdinalIgnoreCase).Select(g =>
        {
            var total = g.Count();
            var top = g.GroupBy(r => r.Domain!, StringComparer.OrdinalIgnoreCase)
                .Select(d => new UserDomainStat(d.Key, d.Count(), d.Select(r => DateOnly.FromDateTime(r.e.At.UtcDateTime)).Distinct().Count(),
                    d.Max(r => r.e.At), Math.Round(100.0 * d.Count() / total, 1)))
                .OrderByDescending(d => d.Days).ThenByDescending(d => d.Visits).Take(o.TopPerUser).ToList();
            return new UserStat(g.Key,
                g.Select(r => r.e.Machine).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Order().ToList(),
                total, g.Select(r => r.Domain).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
                g.Select(r => DateOnly.FromDateTime(r.e.At.UtcDateTime)).Distinct().Count(), top);
        }).OrderByDescending(u => u.Visits).ToList();

        var byDay = rows.GroupBy(r => DateOnly.FromDateTime(r.e.At.UtcDateTime))
            .Select(g => new DayStat(g.Key, g.Count(), g.Select(r => r.User).Distinct(StringComparer.OrdinalIgnoreCase).Count()))
            .OrderBy(d => d.Date).ToList();

        return new WebInsightsReport(from, to, rows.Count, perUser.Count, byDomain.Count,
            byDomain.Take(o.TopDomains).ToList(), perUser, byDay,
            byDomain.Where(d => d.New).OrderByDescending(d => d.Users).ThenByDescending(d => d.Visits).Take(o.TopDomains).ToList(),
            byDomain.Where(d => d.Suggested).Select(d => d.Domain).Order(StringComparer.OrdinalIgnoreCase).ToList());
    }
}

/// <summary>Site name for grouping: "mail.google.com/x" and "www.google.com" both count as google.com.</summary>
public static class DomainName
{
    // Common two-part public suffixes (enough for grouping; not a full public-suffix list).
    private static readonly HashSet<string> TwoPartSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.eg", "gov.eg", "edu.eg", "org.eg", "net.eg", "sci.eg", "eun.eg",
        "com.sa", "gov.sa", "edu.sa", "org.sa", "net.sa", "med.sa",
        "co.ae", "gov.ae", "ac.ae", "net.ae", "org.ae", "com.kw", "gov.kw", "com.qa", "gov.qa", "com.jo", "gov.jo",
        "com.bh", "gov.bh", "com.om", "gov.om", "com.lb", "gov.lb", "com.ly", "com.ma", "gov.ma", "com.tn", "com.dz",
        "co.uk", "ac.uk", "gov.uk", "org.uk", "com.au", "net.au", "org.au", "co.jp", "com.br", "co.za", "com.tr",
        "co.in", "com.cn", "com.hk", "com.sg", "com.my", "co.nz", "com.mx", "com.ar",
    };

    public static string? Of(string? urlOrHost)
    {
        if (string.IsNullOrWhiteSpace(urlOrHost)) return null;
        var host = Uri.TryCreate(urlOrHost, UriKind.Absolute, out var u) && u.Host.Length > 0 ? u.Host : urlOrHost.Split('/', ':')[0];
        host = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (host.Length == 0) return null;
        if (IPAddress.TryParse(host.Trim('[', ']'), out _)) return host;
        var labels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (labels.Length <= 2) return host;
        var lastTwo = $"{labels[^2]}.{labels[^1]}";
        return TwoPartSuffixes.Contains(lastTwo) ? $"{labels[^3]}.{lastTwo}" : lastTwo;
    }
}
