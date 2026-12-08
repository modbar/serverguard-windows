using ServerGuard.Governance.Requests;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.ServiceDesk;

public static class ArticleAudience
{
    /// <summary>Shown in the employee portal too.</summary>
    public const string Everyone = "everyone";
    /// <summary>IT only (internal steps, admin tools).</summary>
    public const string It = "it";
}

public sealed record Article(
    Guid Id, int Number, string Title, string Body, string Category, IReadOnlyList<string> Tags, string Audience, bool Published,
    string CreatedBy, DateTimeOffset CreatedUtc, string UpdatedBy, DateTimeOffset UpdatedUtc,
    int Views = 0, int Helpful = 0, int NotHelpful = 0, int Solved = 0, int SentToUsers = 0, int? FromTicket = null);

public sealed record ArticleRequest(string Title, string Body, string? Category, IReadOnlyList<string>? Tags, string? Audience, bool Published, int? FromTicket = null);

public sealed record ArticleHit(Article Article, double Score);

/// <summary>Problems that keep coming back without an article: the words they share and the tickets.</summary>
public sealed record RecurringProblem(IReadOnlyList<string> Words, string Category, int Count, IReadOnlyList<int> Tickets, DateTimeOffset Last);

/// <summary>Solution articles for IT and employees, with search, suggestions for a ticket, and the recurring problems that still need one.</summary>
public sealed class KnowledgeBaseService(TimeProvider clock)
{
    public const double MinScore = 1.0;

    private sealed class State
    {
        public List<Article> Articles { get; set; } = [];
        public int Next { get; set; } = 1;
    }

    private readonly string _file = JsonFile.PathOf("servicedesk", "knowledge.json");
    private readonly Lock _gate = new();
    private State Load() => JsonFile.Load<State>(_file) ?? new State();

    public IReadOnlyList<Article> All() => [.. Load().Articles.OrderByDescending(a => a.UpdatedUtc)];

    public Article Get(Guid id) => Load().Articles.FirstOrDefault(a => a.Id == id) ?? throw new KeyNotFoundException("Article not found.");

    /// <summary>Articles an employee may see.</summary>
    public static bool ForEmployees(Article a) => a.Published && a.Audience == ArticleAudience.Everyone;

    private static ArticleRequest Validate(ArticleRequest r)
    {
        var title = r.Title?.Trim() ?? "";
        if (title.Length is < 3 or > 200) throw new ArgumentException("Write a title (3 to 200 characters).");
        var body = r.Body?.Trim() ?? "";
        if (body.Length is < 10 or > 20000) throw new ArgumentException("Write the solution (10 to 20000 characters).");
        var category = HelpdeskService.Categories.Contains(r.Category) ? r.Category! : "other";
        var audience = r.Audience == ArticleAudience.It ? ArticleAudience.It : ArticleAudience.Everyone;
        var tags = (r.Tags ?? []).Select(t => t.Trim()).Where(t => t.Length is > 0 and <= 40).Distinct(StringComparer.OrdinalIgnoreCase).Take(15).ToList();
        return r with { Title = title, Body = body, Category = category, Audience = audience, Tags = tags };
    }

    public Article Save(Guid? id, ArticleRequest request, string by)
    {
        var r = Validate(request);
        var now = clock.GetUtcNow();
        lock (_gate)
        {
            var st = Load();
            Article a;
            if (id is { } existing)
            {
                var i = st.Articles.FindIndex(x => x.Id == existing);
                if (i < 0) throw new KeyNotFoundException("Article not found.");
                a = st.Articles[i] = st.Articles[i] with
                {
                    Title = r.Title, Body = r.Body, Category = r.Category!, Tags = r.Tags!, Audience = r.Audience!, Published = r.Published, UpdatedBy = by, UpdatedUtc = now,
                };
            }
            else
            {
                a = new Article(Guid.NewGuid(), st.Next++, r.Title, r.Body, r.Category!, r.Tags!, r.Audience!, r.Published, by, now, by, now, FromTicket: r.FromTicket);
                st.Articles.Add(a);
            }
            JsonFile.Save(_file, st);
            return a;
        }
    }

    public bool Delete(Guid id)
    {
        lock (_gate)
        {
            var st = Load();
            if (st.Articles.RemoveAll(a => a.Id == id) == 0) return false;
            JsonFile.Save(_file, st);
            return true;
        }
    }

    private Article Change(Guid id, Func<Article, Article> f)
    {
        lock (_gate)
        {
            var st = Load();
            var i = st.Articles.FindIndex(a => a.Id == id);
            if (i < 0) throw new KeyNotFoundException("Article not found.");
            var a = st.Articles[i] = f(st.Articles[i]);
            JsonFile.Save(_file, st);
            return a;
        }
    }

    public Article Viewed(Guid id) => Change(id, a => a with { Views = a.Views + 1 });
    public Article Sent(Guid id) => Change(id, a => a with { SentToUsers = a.SentToUsers + 1 });

    /// <summary>Employee feedback: helpful or not; "solved" = the employee did not need to open a ticket.</summary>
    public Article Feedback(Guid id, bool helpful, bool solved) =>
        Change(id, a => a with { Helpful = a.Helpful + (helpful ? 1 : 0), NotHelpful = a.NotHelpful + (helpful ? 0 : 1), Solved = a.Solved + (solved ? 1 : 0) });

    /// <summary>Best matches first (pure over the given articles: unit-tested).</summary>
    public static IReadOnlyList<ArticleHit> Search(IEnumerable<Article> articles, string? query, int max = 20)
    {
        // No query: the most used articles. A query of only common words ("مش في"): nothing, rather than unrelated suggestions.
        if (string.IsNullOrWhiteSpace(query)) return [.. articles.OrderByDescending(a => a.Views + 3 * a.Solved).Take(max).Select(a => new ArticleHit(a, 0))];
        var q = TextSearch.Tokens(query);
        if (q.Count == 0) return [];
        return [.. articles.Select(a => new ArticleHit(a, TextSearch.Score(q, a.Title, a.Tags, a.Body))).Where(h => h.Score >= MinScore)
            .OrderByDescending(h => h.Score).ThenByDescending(h => h.Article.Solved).Take(max)];
    }

    public IReadOnlyList<ArticleHit> Search(string? query, bool employee, int max = 20) =>
        Search(Load().Articles.Where(a => !employee || ForEmployees(a)), query, max);

    /// <summary>Articles that may solve this ticket (IT side: drafts and IT-only articles included).</summary>
    public IReadOnlyList<ArticleHit> SuggestFor(Ticket t, int max = 5) => Search(Load().Articles, $"{t.Subject} {t.Subject} {t.Description}", max);

    /// <summary>
    /// Groups recent tickets that share at least two meaningful words (or one word and the category) and returns the groups of
    /// <paramref name="minCount"/>+ that no published article covers yet (pure over the given data: unit-tested).
    /// </summary>
    public static IReadOnlyList<RecurringProblem> Recurring(IEnumerable<Ticket> tickets, IEnumerable<Article> articles, DateTimeOffset since, int minCount = 3)
    {
        var recent = tickets.Where(t => t.CreatedUtc >= since)
            .Select(t => (Ticket: t, Words: TextSearch.Tokens(t.Subject).Concat(TextSearch.Tokens(t.Description).Take(12)).ToHashSet()))
            .Where(x => x.Words.Count > 0).OrderBy(x => x.Ticket.CreatedUtc).ToList();
        var groups = new List<(HashSet<string> Words, string Category, List<Ticket> Tickets)>();
        foreach (var (t, words) in recent)
        {
            (HashSet<string> Words, string Category, List<Ticket> Tickets)? best = null;
            var bestShared = 0;
            foreach (var g in groups)
            {
                var shared = g.Words.Count(words.Contains);
                var enough = shared >= 2 || (shared == 1 && g.Category == t.Category);
                if (enough && shared > bestShared) { best = g; bestShared = shared; }
            }
            if (best is { } b)
            {
                b.Tickets.Add(t);
                b.Words.IntersectWith(words); // the group keeps the words all its tickets share (never empty: they share 1+)
            }
            else groups.Add((new HashSet<string>(words), t.Category, [t]));
        }
        var published = articles.Where(a => a.Published).ToList();
        return [.. groups.Where(g => g.Tickets.Count >= minCount && g.Words.Count > 0)
            .Where(g => Search(published, string.Join(' ', g.Words), 1).Count == 0)
            .Select(g => new RecurringProblem([.. g.Words.OrderBy(w => w)], g.Category, g.Tickets.Count,
                [.. g.Tickets.Select(t => t.Number).OrderByDescending(n => n)], g.Tickets.Max(t => t.CreatedUtc)))
            .OrderByDescending(r => r.Count).ThenByDescending(r => r.Last)];
    }

    public IReadOnlyList<RecurringProblem> Recurring(IEnumerable<Ticket> tickets, int days = 60) =>
        Recurring(tickets, Load().Articles, clock.GetUtcNow().AddDays(-days));
}
