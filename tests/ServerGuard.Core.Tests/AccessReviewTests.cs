using System.Runtime.Versioning;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Governance.Reviews;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

internal sealed class ListAuditLog : IAuditLog
{
    public List<AuditEvent> Events { get; } = [];
    public Task<AuditEntry> AppendAsync(AuditEvent evt, CancellationToken ct = default)
    {
        Events.Add(evt);
        return Task.FromResult(AuditChain.Next(null, evt, DateTimeOffset.UtcNow));
    }
    public Task<IReadOnlyList<AuditEntry>> ReadAsync(long fromSequence = 1, int take = 500, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<AuditEntry>>([]);
    public Task<ChainVerification> VerifyAsync(CancellationToken ct = default) => Task.FromResult(new ChainVerification(true, null, null));
}

[SupportedOSPlatform("windows")]
public class AccessReviewRulesTests
{
    private static ReviewTemplateRequest Req(string reviewer = ReviewerModes.Manager, string? fallback = null) =>
        new("Finance", ["CN=Finance,OU=Groups,DC=c,DC=l"], reviewer, fallback, 14, ReviewFrequencies.Quarterly, ReviewDecisions.Keep, false);

    [Fact]
    public void Templates_are_validated()
    {
        AccessReviewService.Validate(Req());
        Assert.Throws<ArgumentException>(() => AccessReviewService.Validate(Req() with { Groups = [] }));
        Assert.Throws<ArgumentException>(() => AccessReviewService.Validate(Req() with { Groups = ["Finance"] })); // not a DN
        Assert.Throws<ArgumentException>(() => AccessReviewService.Validate(Req(ReviewerModes.Fixed)));          // fixed needs an account
        Assert.Throws<ArgumentException>(() => AccessReviewService.Validate(Req() with { DurationDays = 0 }));
        Assert.Throws<ArgumentException>(() => AccessReviewService.Validate(Req() with { Frequency = "weekly" }));
        Assert.Throws<ArgumentException>(() => AccessReviewService.Validate(Req() with { DefaultDecision = "maybe" }));
    }

    [Fact]
    public void Nobody_reviews_their_own_access()
    {
        Assert.Equal("boss", AccessReviewService.PickReviewer(@"CONTOSO\boss", "it.lead", "sara"));
        Assert.Equal("it.lead", AccessReviewService.PickReviewer("sara", "it.lead", "sara"));  // own manager entry → fallback
        Assert.Equal("it.lead", AccessReviewService.PickReviewer(null, @"CONTOSO\it.lead", "sara"));
        Assert.Null(AccessReviewService.PickReviewer(null, "sara", @"CONTOSO\sara"));          // → IT decides
    }

    [Fact]
    public void Admin_groups_are_privileged_and_schedules_follow_the_frequency()
    {
        Assert.True(AccessReviewService.IsPrivileged(new AdGroup("Domain Admins", "Domain Admins", null, null, null, 1, false, "CN=Domain Admins,DC=c")));
        Assert.True(AccessReviewService.IsPrivileged(new AdGroup("X", "X", null, null, null, 1, true, "CN=X,DC=c")));
        Assert.False(AccessReviewService.IsPrivileged(new AdGroup("Finance", "Finance", null, null, null, 1, false, "CN=Finance,DC=c")));

        var created = new DateTimeOffset(2026, 1, 10, 0, 0, 0, TimeSpan.Zero);
        var t = new ReviewTemplate(Guid.NewGuid(), "x", ["CN=a,DC=c"], ReviewerModes.Manager, null, 14, ReviewFrequencies.Quarterly, ReviewDecisions.Keep, false, true, created, null);
        Assert.Equal(created.AddMonths(3), AccessReviewService.NextStart(t));
        Assert.Equal(created.AddMonths(15), AccessReviewService.NextStart(t with { LastStartedUtc = created.AddYears(1) }));
        Assert.Null(AccessReviewService.NextStart(t with { Frequency = ReviewFrequencies.Manual }));
        Assert.Null(AccessReviewService.NextStart(t with { Enabled = false }));
    }

    [Fact]
    public void Evidence_csv_has_bom_and_escapes_quotes()
    {
        var c = new ReviewCampaign(Guid.NewGuid(), null, "r", "admin", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, ReviewDecisions.Keep, false,
            [new ReviewItem(Guid.NewGuid(), "CN=F,DC=c", "الحسابات", false, "sara", "Sara \"S\"", "CN=sara,DC=c", "boss", ReviewDecisions.Remove, "boss", DateTimeOffset.UtcNow, "left, team")]);
        var bytes = AccessReviewService.Csv(c);
        Assert.Equal(Encoding.UTF8.GetPreamble(), bytes[..3]);
        var text = Encoding.UTF8.GetString(bytes[3..]);
        Assert.Contains("\"Sara \"\"S\"\"\"", text);
        Assert.Contains("\"left, team\"", text);
        Assert.Contains("الحسابات", text);
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class AccessReviewFlowTests : IDisposable
{
    private const string Finance = "CN=Finance,OU=Groups,DC=c,DC=l";
    private const string Admins = "CN=Domain Admins,CN=Users,DC=c,DC=l";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-reviews-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly Dictionary<string, List<string>> _members = new()
    {
        [Finance] = ["sara", "omar", "Administrator", "boss"],
        [Admins] = ["admin.it"],
    };
    private readonly ListAuditLog _audit = new();

    public AccessReviewFlowTests() => JsonFile.DataDirectory = _dir;

    private static Dictionary<string, object?> O(params (string K, object? V)[] kv) => kv.ToDictionary(x => x.K, x => x.V);
    private static string Dn(string sam) => $"CN={sam},OU=Staff,DC=c,DC=l";

    private AccessReviewService Create()
    {
        var ps = new FakeExecutor
        {
            Responder = c =>
            {
                var id = c.Parameters.GetValueOrDefault("Identity") as string;
                switch (c.Name)
                {
                    case "Get-ADGroup" when c.Parameters.ContainsKey("Filter"):
                        return FakeExecutor.Ok(
                            O(("Name", "Finance"), ("SamAccountName", "Finance"), ("DistinguishedName", Finance), ("isCriticalSystemObject", false)),
                            O(("Name", "Domain Admins"), ("SamAccountName", "Domain Admins"), ("DistinguishedName", Admins), ("isCriticalSystemObject", true)));
                    case "Get-ADGroupMember":
                        var list = _members[id!].Select(s => O(("Name", s), ("SamAccountName", s), ("objectClass", "user"), ("distinguishedName", Dn(s)))).ToList();
                        list.Add(O(("Name", "PC01"), ("SamAccountName", "PC01$"), ("objectClass", "computer"), ("distinguishedName", "CN=PC01,DC=c,DC=l")));
                        return FakeExecutor.Ok([.. list]);
                    case "Remove-ADGroupMember":
                        foreach (var m in (string[])c.Parameters["Members"]!) _members[id!].RemoveAll(s => Dn(s) == m);
                        return FakeExecutor.Ok();
                    case "Get-ADUser" when id is "sara" or "admin.it":
                        return FakeExecutor.Ok(O(("manager", Dn("boss"))));
                    case "Get-ADUser" when id == "boss":
                        return FakeExecutor.Ok(O(("manager", Dn("boss")))); // their own manager: must fall back
                    case "Get-ADUser":
                        return FakeExecutor.Ok(O(("manager", null)));
                    case "Get-ADObject":
                        return FakeExecutor.Ok(O(("sAMAccountName", id == Dn("boss") ? "boss" : "x"), ("objectClass", "user")));
                    default:
                        return FakeExecutor.Ok();
                }
            },
        };
        var notifier = new Notifier(new SecretBox(new FakeMachineProtector()), NullLogger<Notifier>.Instance);
        var alerts = new AlertService(notifier, TimeProvider.System, NullLogger<AlertService>.Instance);
        return new AccessReviewService(ps, new DirectoryService(ps), alerts, notifier, _audit, TimeProvider.System, NullLogger<AccessReviewService>.Instance);
    }

    [Fact]
    public async Task Round_assigns_reviewers_applies_decisions_and_closes_with_the_default()
    {
        var s = Create();
        var t = s.SaveTemplate(null, new ReviewTemplateRequest("Finance + admins", [Finance, Admins], ReviewerModes.Manager, @"CONTOSO\it.lead", 14,
            ReviewFrequencies.Quarterly, ReviewDecisions.Remove, AutoRemove: true));
        var c = await s.StartAsync(t.Id, "admin");

        // Administrator and the computer are never reviewed.
        Assert.Equal(["admin.it", "boss", "omar", "sara"], c.Items.Select(i => i.MemberSam).Order());
        Assert.Equal("boss", c.Items.Single(i => i.MemberSam == "sara").Reviewer);
        Assert.Equal("it.lead", c.Items.Single(i => i.MemberSam == "omar").Reviewer);   // no manager → fallback
        Assert.Equal("it.lead", c.Items.Single(i => i.MemberSam == "boss").Reviewer);   // never their own reviewer
        Assert.True(c.Items.Single(i => i.MemberSam == "admin.it").Privileged);
        await Assert.ThrowsAsync<InvalidOperationException>(() => s.StartAsync(t.Id, "admin")); // one open round per review

        // The boss reviews: removal needs a reason, only their own items, applied automatically.
        Assert.Single(s.AssignedTo(@"CONTOSO\boss"), x => x.Item.MemberSam == "sara");
        var sara = c.Items.Single(i => i.MemberSam == "sara");
        await Assert.ThrowsAsync<ArgumentException>(() => s.DecideAsync(c.Id, sara.Id, new ReviewDecision("remove", null), "boss", false));
        var omar = c.Items.Single(i => i.MemberSam == "omar");
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => s.DecideAsync(c.Id, omar.Id, new ReviewDecision("keep", null), "boss", false));
        var removed = await s.DecideAsync(c.Id, sara.Id, new ReviewDecision("remove", "moved to sales"), @"CONTOSO\boss", false);
        Assert.Equal(ReviewApplied.Removed, removed.Applied);
        Assert.DoesNotContain("sara", _members[Finance]);

        // Admin-group removals always wait for IT, even with automatic removal on.
        var adminIt = c.Items.Single(i => i.MemberSam == "admin.it");
        var waiting = await s.DecideAsync(c.Id, adminIt.Id, new ReviewDecision("remove", "left IT"), "boss", false);
        Assert.Equal(ReviewApplied.NeedsIt, waiting.Applied);
        Assert.Contains("admin.it", _members[Admins]);
        Assert.Equal(ReviewApplied.Removed, (await s.ApplyAsync(c.Id, adminIt.Id, "itguy")).Applied);
        Assert.Empty(_members[Admins]);

        // IT keeps one; closing gives the rest (omar) the default "remove".
        var boss = c.Items.Single(i => i.MemberSam == "boss");
        await s.DecideAsync(c.Id, boss.Id, new ReviewDecision("keep", null), "itguy", isIt: true);
        var closed = await s.CloseAsync(c.Id, "itguy");
        Assert.True(closed.Closed);
        var omarAfter = closed.Items.Single(i => i.MemberSam == "omar");
        Assert.Equal(ReviewDecisions.Remove, omarAfter.Decision);
        Assert.Equal(ReviewApplied.Removed, omarAfter.Applied);
        Assert.Equal(["boss", "Administrator"], _members[Finance].Order().Reverse()); // boss kept, Administrator untouched
        await Assert.ThrowsAsync<InvalidOperationException>(() => s.DecideAsync(c.Id, boss.Id, new ReviewDecision("remove", "x"), "itguy", true));

        // Persisted, and every step is in the audit log.
        Assert.True(Create().Campaign(c.Id).Closed);
        Assert.Contains(_audit.Events, e => e.Action == "review.start");
        Assert.Equal(3, _audit.Events.Count(e => e.Action == "review.removed" && e.Success));
        Assert.Contains(_audit.Events, e => e.Action == "review.close");
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}
