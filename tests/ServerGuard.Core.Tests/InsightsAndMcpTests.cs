using ServerGuard.Core.Activity;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Insights;
using ServerGuard.Mcp;

namespace ServerGuard.Core.Tests;

public class InsightsTests
{
    [Theory]
    [InlineData("https://www.google.com/search?q=x", "google.com")]
    [InlineData("https://mail.google.com/mail/u/0", "google.com")]
    [InlineData("https://portal.eta.gov.eg/login", "eta.gov.eg")]
    [InlineData("https://www.bbc.co.uk/news", "bbc.co.uk")]
    [InlineData("http://192.168.1.25:8443/x", "192.168.1.25")]
    [InlineData("localhost", "localhost")]
    [InlineData("example.com", "example.com")]
    public void Sites_are_grouped_by_registrable_domain(string url, string expected) => Assert.Equal(expected, DomainName.Of(url));

    [Fact]
    public void Top_sites_per_user_new_sites_and_suggested_allowlist()
    {
        var d0 = new DateTimeOffset(2026, 11, 16, 9, 0, 0, TimeSpan.Zero);
        ActivityEvent Web(string user, string url, int day, string pc = "PC1") => new(d0.AddDays(day), ActivityKinds.Web, user, url, null, "edge", Machine: pc);
        var events = new List<ActivityEvent>
        {
            // Sara: ERP every day, YouTube once
            Web(@"CONTOSO\sara", "https://erp.company.com/a", 0), Web(@"CONTOSO\sara", "https://erp.company.com/b", 1), Web(@"CONTOSO\sara", "https://erp.company.com/c", 2),
            Web(@"CONTOSO\sara", "https://www.youtube.com/watch?v=1", 2),
            // Omar: ERP and the tax portal
            Web(@"CONTOSO\omar", "https://erp.company.com/x", 0, "PC2"), Web(@"CONTOSO\omar", "https://portal.eta.gov.eg/", 1, "PC2"),
            new(d0, ActivityKinds.Download, @"CONTOSO\omar", @"C:\x.exe"), // not a web visit: ignored
        };
        var r = WebInsights.Build(events, d0, d0.AddDays(7), new WebInsightsOptions(), new HashSet<string>(["company.com"], StringComparer.OrdinalIgnoreCase));

        Assert.Equal(6, r.Visits);
        Assert.Equal(2, r.Users);
        Assert.Equal("company.com", r.TopDomains[0].Domain);           // used by both users
        Assert.Equal(2, r.TopDomains[0].Users);
        Assert.False(r.TopDomains[0].New);                             // seen in the previous period
        Assert.Contains(r.NewDomains, d => d.Domain == "youtube.com");
        Assert.Contains("company.com", r.SuggestedAllowlist);          // 2 users
        Assert.DoesNotContain("youtube.com", r.SuggestedAllowlist);    // 1 user, 1 day
        var sara = r.PerUser.Single(u => u.User == @"CONTOSO\sara");
        Assert.Equal("company.com", sara.Top[0].Domain);               // daily use beats a single visit
        Assert.Equal(3, sara.Top[0].Days);
        Assert.Equal(75.0, sara.Top[0].Share);
        Assert.Equal(["PC2"], r.PerUser.Single(u => u.User == @"CONTOSO\omar").Machines);
        Assert.Equal(3, r.ByDay.Count);

        var onlyOmar = WebInsights.Build(events, d0, d0.AddDays(7), new WebInsightsOptions(User: "omar"), new HashSet<string>());
        Assert.Single(onlyOmar.PerUser);
    }
}

[Collection("JsonFile")]
public class ApiTokenTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-mcp-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public ApiTokenTests() => JsonFile.DataDirectory = _dir;

    [Fact]
    public void Tokens_are_shown_once_stored_hashed_scoped_and_revocable()
    {
        var store = new ApiTokenStore(TimeProvider.System);
        var created = store.Create(new NewApiToken("claude-agent", ["read", "activity"], 30), @"CONTOSO\admin");
        Assert.StartsWith("sgm_", created.Secret);
        Assert.DoesNotContain(created.Secret, File.ReadAllText(JsonFile.PathOf("mcp", "tokens.json"))); // only the hash is stored
        Assert.Equal(["read", "activity"], created.Token.Scopes);

        var ok = store.Validate(created.Secret, "10.0.0.5");
        Assert.NotNull(ok);
        Assert.Equal("10.0.0.5", store.List().Single().LastUsedFrom);
        Assert.Null(store.Validate(created.Secret + "x", null));
        Assert.Null(store.Validate("Bearer-less-garbage", null));

        Assert.Throws<ArgumentException>(() => store.Create(new NewApiToken("claude-agent", ["read"], 1), "x"));   // duplicate name
        Assert.Throws<ArgumentException>(() => store.Create(new NewApiToken("other", ["root"], 1), "x"));          // unknown scope
        Assert.Throws<ArgumentException>(() => store.Create(new NewApiToken("other", [], 1), "x"));

        Assert.True(store.Revoke(created.Token.Id));
        Assert.Null(store.Validate(created.Secret, null));
    }

    [Fact]
    public void Tool_catalogue_marks_actions()
    {
        var tools = McpModule.Tools().Select(t => System.Text.Json.JsonSerializer.SerializeToElement(t)).ToList();
        Assert.Contains(tools, t => t.GetProperty("name").GetString() == "get_overview" && t.GetProperty("readOnly").GetBoolean());
        Assert.Contains(tools, t => t.GetProperty("name").GetString() == "set_user_enabled" && t.GetProperty("destructive").GetBoolean());
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}
