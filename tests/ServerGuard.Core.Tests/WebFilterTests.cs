using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;
using ServerGuard.Agent.WebPolicy;
using ServerGuard.Core.Activity;
using ServerGuard.Core.Directory;
using ServerGuard.Core.WebFilter;
using ServerGuard.Infrastructure.Activity;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.WebFilter;

namespace ServerGuard.Core.Tests;

public class WebDomainsTests
{
    [Theory]
    [InlineData("https://www.Example.com/path?q=1", "example.com")]
    [InlineData("*.company.com", "company.com")]
    [InlineData("mail.google.com", "mail.google.com")]
    [InlineData("portal.eta.gov.eg.", "portal.eta.gov.eg")]
    [InlineData("www.com", "www.com")]
    [InlineData("not a site", null)]
    [InlineData("http://", null)]
    [InlineData("", null)]
    public void Normalize(string input, string? expected) => Assert.Equal(expected, WebDomains.Normalize(input));

    [Fact]
    public void Allowed_domains_cover_their_subdomains_only()
    {
        string[] allow = ["company.com", "eta.gov.eg"];
        Assert.True(WebDomains.IsAllowed("https://erp.company.com/x", allow));
        Assert.True(WebDomains.IsAllowed("https://company.com", allow));
        Assert.False(WebDomains.IsAllowed("https://evilcompany.com", allow));   // not a subdomain
        Assert.False(WebDomains.IsAllowed("https://company.com.evil.io", allow));
        Assert.True(WebDomains.IsAllowed("https://portal.eta.gov.eg/login", allow));
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class WebFilterServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-wf-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public WebFilterServiceTests() => JsonFile.DataDirectory = _dir;

    private const string Accounting = "CN=Accounting,OU=Groups,DC=contoso,DC=com";
    private const string It = "CN=IT,OU=Groups,DC=contoso,DC=com";

    private static (WebFilterService Svc, ActivityStore Activity) Create()
    {
        var ps = new FakeExecutor
        {
            Responder = c => c.Name == "Get-ADUser" && c.Parameters.GetValueOrDefault("Identity") is string id
                ? FakeExecutor.Ok(new Dictionary<string, object?>
                {
                    ["SamAccountName"] = id, ["Name"] = id, ["Enabled"] = true, ["DistinguishedName"] = $"CN={id},DC=contoso,DC=com",
                    ["MemberOf"] = id switch { "sara" => new[] { Accounting }, "admin.it" => new[] { It }, _ => Array.Empty<string>() },
                })
                : FakeExecutor.Ok(),
        };
        var activity = new ActivityStore(TimeProvider.System, NullLogger<ActivityStore>.Instance);
        var alerts = new AlertService(new Notifier(new SecretBox(new FakeMachineProtector()), NullLogger<Notifier>.Instance), TimeProvider.System, NullLogger<AlertService>.Instance);
        return (new WebFilterService(new DirectoryService(ps), activity, alerts, TimeProvider.System, NullLogger<WebFilterService>.Instance), activity);
    }

    [Fact]
    public async Task Effective_policy_merges_everyone_group_and_user_lists()
    {
        var (svc, _) = Create();
        svc.SetAllowAll(["https://www.company.com/", "outlook.office.com"]);
        svc.SetGroups([new GroupRule { GroupDn = Accounting, GroupName = "Accounting", Domains = ["eta.gov.eg"] },
                       new GroupRule { GroupDn = It, GroupName = "IT", Unrestricted = true }]);
        svc.AllowForUser(@"CONTOSO\omar", ["linkedin.com"], hours: 2, "admin");
        Assert.Throws<ArgumentException>(() => svc.SetAllowAll(["not a site"]));

        var sara = await svc.EffectiveAsync(@"CONTOSO\sara", default);
        Assert.False(sara.Unrestricted);
        Assert.Equal(["company.com", "eta.gov.eg", "outlook.office.com"], sara.Allow);
        var omar = await svc.EffectiveAsync("omar@contoso.com", default);
        Assert.Equal(["company.com", "linkedin.com", "outlook.office.com"], omar.Allow);
        Assert.True((await svc.EffectiveAsync(@"CONTOSO\admin.it", default)).Unrestricted); // IT group is never filtered

        svc.SetUnrestricted("omar", 2, "conference registration", "admin");
        Assert.True((await svc.EffectiveAsync(@"CONTOSO\omar", default)).Unrestricted);
        Assert.True(svc.RemoveUnrestricted("omar"));
        Assert.False((await svc.EffectiveAsync(@"CONTOSO\omar", default)).Unrestricted);
    }

    [Fact]
    public async Task Agents_get_a_policy_only_in_enforce_mode()
    {
        var (svc, _) = Create();
        svc.SetAllowAll(["company.com"]);
        Assert.Equal(WebFilterModes.Off, (await svc.AgentPolicyAsync([@"CONTOSO\sara"], default)).Mode);
        svc.SetMode(WebFilterModes.Audit);
        var audit = await svc.AgentPolicyAsync([@"CONTOSO\sara"], default);
        Assert.Equal(WebFilterModes.Audit, audit.Mode);
        Assert.Empty(audit.Users); // audit never blocks
        svc.SetMode(WebFilterModes.Enforce);
        var p = await svc.AgentPolicyAsync([@"CONTOSO\sara", @"CONTOSO\sara"], default);
        Assert.Single(p.Users);
        Assert.Contains(Environment.MachineName.ToLowerInvariant(), p.AlwaysAllow); // ServerGuard / request page always reachable
        var again = await svc.AgentPolicyAsync([@"CONTOSO\sara"], default);
        Assert.Equal(p.Version, again.Version);
        svc.SetAllowAll(["company.com", "bank.com"]);
        Assert.NotEqual(p.Version, (await svc.AgentPolicyAsync([@"CONTOSO\sara"], default)).Version);
        Assert.Throws<ArgumentException>(() => svc.SetMode("block-everything"));
    }

    [Fact]
    public async Task Request_approve_for_user_or_everyone_and_deny()
    {
        var (svc, _) = Create();
        var r1 = svc.Request(@"CONTOSO\sara", "10.0.0.5", "https://www.bank.com/login", "salary transfer");
        Assert.Equal("bank.com", r1.Domain);
        Assert.Equal(r1.Id, svc.Request(@"CONTOSO\sara", null, "bank.com", "again").Id); // same pending request is not duplicated
        Assert.Throws<ArgumentException>(() => svc.Request(@"CONTOSO\sara", null, "???", "x reason"));
        Assert.Throws<ArgumentException>(() => svc.Request(@"CONTOSO\sara", null, "bank.com", ""));

        var ok = await svc.DecideAsync(r1.Id, new Decision(true, "user", null, 24, "ok for today"), "admin", default);
        Assert.Equal("approved", ok.Status);
        Assert.NotNull(ok.ExpiresUtc);
        Assert.Contains("bank.com", (await svc.EffectiveAsync("sara", default)).Allow);
        await Assert.ThrowsAsync<ArgumentException>(() => svc.DecideAsync(r1.Id, new Decision(true, "user", null, null, null), "admin", default));

        var r2 = svc.Request(@"CONTOSO\omar", null, "zoom.us", "client meeting");
        await svc.DecideAsync(r2.Id, new Decision(true, "all", null, null, null), "admin", default);
        Assert.Contains("zoom.us", svc.Settings().AllowAll);

        var r3 = svc.Request(@"CONTOSO\omar", null, "games.example", "fun");
        var denied = await svc.DecideAsync(r3.Id, new Decision(false, null, null, null, "not for work"), "admin", default);
        Assert.Equal("denied", denied.Status);
        Assert.DoesNotContain("games.example", (await svc.EffectiveAsync("omar", default)).Allow);
    }

    [Fact]
    public async Task Would_block_report_uses_real_visits()
    {
        var (svc, activity) = Create();
        svc.SetAllowAll(["company.com"]);
        var now = DateTimeOffset.UtcNow;
        activity.Append([
            new ActivityEvent(now.AddHours(-3), ActivityKinds.Web, @"CONTOSO\sara", "https://erp.company.com/a", Machine: "PC1"),
            new ActivityEvent(now.AddHours(-2), ActivityKinds.Web, @"CONTOSO\sara", "https://www.youtube.com/watch", Machine: "PC1"),
            new ActivityEvent(now.AddHours(-1), ActivityKinds.Web, @"CONTOSO\omar", "https://m.youtube.com/x", Machine: "PC2"),
        ]);
        var r = await svc.WouldBlockAsync(7, default);
        Assert.Equal(3, r.TotalVisits);
        Assert.Equal(2, r.BlockedVisits);
        var yt = Assert.Single(r.Sites);
        Assert.Equal("youtube.com", yt.Domain);
        Assert.Equal(2, yt.Users);
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}

[SupportedOSPlatform("windows")]
public class BrowserPolicyWriterTests : IDisposable
{
    // A throw-away key under HKCU stands in for a user's hive (HKEY_USERS\SID) — no admin rights needed, removed afterwards.
    private readonly string _root = @"Software\ServerGuardTests\" + Guid.NewGuid().ToString("N");
    private readonly string _state = Path.Combine(Path.GetTempPath(), "sg-wp-" + Guid.NewGuid().ToString("N") + ".json");

    private RegistryKey? Hive(string sid) => Registry.CurrentUser.CreateSubKey($@"{_root}\{sid}", writable: true);

    [Fact]
    public void Writes_and_removes_browser_policies_per_user()
    {
        var w = new BrowserPolicyWriter(_state);
        var policy = new AgentWebPolicy(WebFilterModes.Enforce, ["dc1.corp.contoso.com", "192.168.1.25"],
            [new UserWebPolicy(@"CONTOSO\sara", false, ["company.com", "eta.gov.eg"]), new UserWebPolicy(@"CONTOSO\it", true, [])], "v1");
        var summary = w.Apply(policy, u => u == @"CONTOSO\sara" ? "S-1-5-21-1" : "S-1-5-21-2", Hive);
        Assert.Contains("2 allowed sites", summary);

        using (var edge = Registry.CurrentUser.OpenSubKey($@"{_root}\S-1-5-21-1\Software\Policies\Microsoft\Edge")!)
        {
            Assert.Equal("*", edge.OpenSubKey("URLBlocklist")!.GetValue("1"));
            var allow = edge.OpenSubKey("URLAllowlist")!;
            var values = allow.GetValueNames().Select(n => (string)allow.GetValue(n)!).ToList();
            Assert.Contains("company.com", values);
            Assert.Contains("192.168.1.25", values);       // ServerGuard itself
            Assert.Contains("edge://*", values);           // browser's own pages stay usable
        }
        using (var ff = Registry.CurrentUser.OpenSubKey($@"{_root}\S-1-5-21-1\Software\Policies\Mozilla\Firefox\WebsiteFilter")!)
        {
            Assert.Equal("<all_urls>", ff.OpenSubKey("Block")!.GetValue("1"));
            var exc = ff.OpenSubKey("Exceptions")!;
            Assert.Contains("*://*.company.com/*", exc.GetValueNames().Select(n => (string)exc.GetValue(n)!));
        }
        Assert.Null(Registry.CurrentUser.OpenSubKey($@"{_root}\S-1-5-21-2\Software\Policies\Google\Chrome\URLBlocklist")); // unrestricted user

        Assert.Null(w.Apply(policy, u => u == @"CONTOSO\sara" ? "S-1-5-21-1" : "S-1-5-21-2", Hive)); // same version: nothing rewritten

        // Turning the policy off removes what was written.
        Assert.NotNull(w.Apply(AgentWebPolicy.Off, _ => null, Hive));
        Assert.Null(Registry.CurrentUser.OpenSubKey($@"{_root}\S-1-5-21-1\Software\Policies\Microsoft\Edge\URLBlocklist"));
        Assert.Null(Registry.CurrentUser.OpenSubKey($@"{_root}\S-1-5-21-1\Software\Policies\Mozilla\Firefox\WebsiteFilter"));
    }

    public void Dispose()
    {
        Registry.CurrentUser.DeleteSubKeyTree(_root, throwOnMissingSubKey: false);
        using (var parent = Registry.CurrentUser.OpenSubKey(@"Software\ServerGuardTests"))
            if (parent is { SubKeyCount: 0, ValueCount: 0 }) Registry.CurrentUser.DeleteSubKey(@"Software\ServerGuardTests", throwOnMissingSubKey: false);
        try { File.Delete(_state); } catch (IOException) { }
    }
}
