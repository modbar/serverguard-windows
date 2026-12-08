using System.Runtime.Versioning;
using System.Text;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Governance.Approvals;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Governance.Reviews;

public static class ReviewerModes
{
    /// <summary>Each member's manager (AD "manager" attribute).</summary>
    public const string Manager = "manager";
    /// <summary>The group's owner (AD "managedBy").</summary>
    public const string Owner = "owner";
    /// <summary>The fallback reviewer for everything.</summary>
    public const string Fixed = "fixed";
    public static readonly IReadOnlySet<string> All = new HashSet<string> { Manager, Owner, Fixed };
}

public static class ReviewFrequencies
{
    public const string Manual = "manual", Quarterly = "quarterly", SemiAnnual = "semiannual", Annual = "annual";
    public static readonly IReadOnlySet<string> All = new HashSet<string> { Manual, Quarterly, SemiAnnual, Annual };

    public static int? Months(string f) => f switch { Quarterly => 3, SemiAnnual => 6, Annual => 12, _ => null };
}

public static class ReviewDecisions
{
    public const string Pending = "pending", Keep = "keep", Remove = "remove";
}

public static class ReviewApplied
{
    /// <summary>Removed from the group.</summary>
    public const string Removed = "removed";
    /// <summary>A privileged group, or automatic removal is off: IT removes it from the dashboard.</summary>
    public const string NeedsIt = "needs-it";
    /// <summary>The member had already left the group.</summary>
    public const string Gone = "gone";
}

public sealed record ReviewTemplate(
    Guid Id, string Name, IReadOnlyList<string> Groups, string Reviewer, string? FallbackReviewer, int DurationDays, string Frequency,
    string DefaultDecision, bool AutoRemove, bool Enabled, DateTimeOffset CreatedUtc, DateTimeOffset? LastStartedUtc);

public sealed record ReviewTemplateRequest(
    string Name, IReadOnlyList<string> Groups, string Reviewer, string? FallbackReviewer, int DurationDays, string Frequency,
    string DefaultDecision, bool AutoRemove, bool Enabled = true);

public sealed record ReviewItem(
    Guid Id, string GroupDn, string GroupName, bool Privileged, string MemberSam, string MemberName, string MemberDn, string? Reviewer,
    string Decision = ReviewDecisions.Pending, string? DecidedBy = null, DateTimeOffset? DecidedUtc = null, string? Note = null,
    string? Applied = null, string? ApplyError = null);

public sealed record ReviewCampaign(
    Guid Id, Guid? TemplateId, string Name, string StartedBy, DateTimeOffset StartedUtc, DateTimeOffset DueUtc, string DefaultDecision,
    bool AutoRemove, IReadOnlyList<ReviewItem> Items, bool Closed = false, DateTimeOffset? ClosedUtc = null,
    DateTimeOffset? ReminderUtc = null, IReadOnlyList<string>? Warnings = null);

public sealed record ReviewDecision(string Decision, string? Note);

public sealed record ReviewCampaignSummary(
    Guid Id, Guid? TemplateId, string Name, DateTimeOffset StartedUtc, DateTimeOffset DueUtc, bool Closed, int Total, int Pending, int Keep,
    int Remove, int NeedsIt, int Reviewers);

/// <summary>
/// Periodic access reviews (recertification): every member of the chosen groups is confirmed or removed by their manager,
/// the group owner or a named reviewer. Reviewers decide in the employee portal; whatever is still open at the due date
/// gets the campaign's default decision. Removals from privileged groups are never automatic.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AccessReviewService(
    IPowerShellExecutor ps, DirectoryService directory, AlertService alerts, Notifier notifier, IAuditLog audit, TimeProvider clock,
    ILogger<AccessReviewService> logger)
{
    private sealed class State
    {
        public List<ReviewTemplate> Templates { get; set; } = [];
        public List<ReviewCampaign> Campaigns { get; set; } = [];
        public string? PortalUrl { get; set; }
    }

    /// <summary>Accounts never put up for review (removing them breaks the domain or locks everyone out).</summary>
    private static readonly HashSet<string> NeverReviewed = new(StringComparer.OrdinalIgnoreCase) { "Administrator", "krbtgt" };
    public const int MaxItems = 5000;

    private readonly string _file = JsonFile.PathOf("governance", "access-reviews.json");
    private readonly Lock _gate = new();
    private State? _state;

    private State Data() => _state ??= JsonFile.Load<State>(_file) ?? new State();
    private void Persist() => JsonFile.Save(_file, Data());

    // ---------------- templates ----------------

    public IReadOnlyList<ReviewTemplate> Templates() { lock (_gate) return [.. Data().Templates]; }

    public static void Validate(ReviewTemplateRequest r)
    {
        if (string.IsNullOrWhiteSpace(r.Name) || r.Name.Length > 120) throw new ArgumentException("Name is required (up to 120 characters).");
        if (r.Groups is not { Count: > 0 } || r.Groups.Count > 100) throw new ArgumentException("Choose 1 to 100 groups.");
        if (r.Groups.Any(g => string.IsNullOrWhiteSpace(g) || !g.Contains("DC=", StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("Groups must be distinguished names (CN=...,DC=...).");
        if (!ReviewerModes.All.Contains(r.Reviewer)) throw new ArgumentException("Reviewer must be manager, owner or fixed.");
        if (r.Reviewer == ReviewerModes.Fixed && string.IsNullOrWhiteSpace(r.FallbackReviewer)) throw new ArgumentException("Choose the reviewer account.");
        if (r.DurationDays is < 1 or > 90) throw new ArgumentException("The review must last 1 to 90 days.");
        if (!ReviewFrequencies.All.Contains(r.Frequency)) throw new ArgumentException("Frequency must be manual, quarterly, semiannual or annual.");
        if (r.DefaultDecision is not (ReviewDecisions.Keep or ReviewDecisions.Remove)) throw new ArgumentException("Default decision must be keep or remove.");
    }

    public ReviewTemplate SaveTemplate(Guid? id, ReviewTemplateRequest r)
    {
        Validate(r);
        var groups = r.Groups.Select(g => g.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var fallback = string.IsNullOrWhiteSpace(r.FallbackReviewer) ? null : ApprovalService.Bare(r.FallbackReviewer.Trim());
        lock (_gate)
        {
            var list = Data().Templates;
            ReviewTemplate t;
            if (id is { } existingId)
            {
                var i = list.FindIndex(x => x.Id == existingId);
                if (i < 0) throw new KeyNotFoundException("Review not found.");
                t = list[i] with
                {
                    Name = r.Name.Trim(), Groups = groups, Reviewer = r.Reviewer, FallbackReviewer = fallback, DurationDays = r.DurationDays,
                    Frequency = r.Frequency, DefaultDecision = r.DefaultDecision, AutoRemove = r.AutoRemove, Enabled = r.Enabled,
                };
                list[i] = t;
            }
            else
            {
                t = new ReviewTemplate(Guid.NewGuid(), r.Name.Trim(), groups, r.Reviewer, fallback, r.DurationDays, r.Frequency, r.DefaultDecision,
                    r.AutoRemove, r.Enabled, clock.GetUtcNow(), null);
                list.Add(t);
            }
            Persist();
            return t;
        }
    }

    public void DeleteTemplate(Guid id)
    {
        lock (_gate)
        {
            if (Data().Templates.RemoveAll(t => t.Id == id) == 0) throw new KeyNotFoundException("Review not found.");
            Persist();
        }
    }

    /// <summary>When a scheduled template starts next (null = manual or disabled).</summary>
    public static DateTimeOffset? NextStart(ReviewTemplate t) =>
        t.Enabled && ReviewFrequencies.Months(t.Frequency) is { } m ? (t.LastStartedUtc ?? t.CreatedUtc).AddMonths(m) : null;

    // ---------------- campaigns ----------------

    public IReadOnlyList<ReviewCampaignSummary> Campaigns()
    {
        lock (_gate) return [.. Data().Campaigns.OrderByDescending(c => c.StartedUtc).Select(Summarize)];
    }

    public ReviewCampaign Campaign(Guid id)
    {
        lock (_gate) return Data().Campaigns.FirstOrDefault(c => c.Id == id) ?? throw new KeyNotFoundException("Review not found.");
    }

    public static ReviewCampaignSummary Summarize(ReviewCampaign c) => new(c.Id, c.TemplateId, c.Name, c.StartedUtc, c.DueUtc, c.Closed,
        c.Items.Count, c.Items.Count(i => i.Decision == ReviewDecisions.Pending), c.Items.Count(i => i.Decision == ReviewDecisions.Keep),
        c.Items.Count(i => i.Decision == ReviewDecisions.Remove), c.Items.Count(i => i.Applied == ReviewApplied.NeedsIt),
        c.Items.Select(i => i.Reviewer).Where(r => r is not null).Distinct(StringComparer.OrdinalIgnoreCase).Count());

    public void RememberPortalUrl(string url)
    {
        lock (_gate)
        {
            if (Data().PortalUrl == url) return;
            Data().PortalUrl = url;
            Persist();
        }
    }

    /// <summary>Snapshots the groups' members and assigns a reviewer to each. One open campaign per template.</summary>
    public async Task<ReviewCampaign> StartAsync(Guid templateId, string actor, CancellationToken ct = default)
    {
        ReviewTemplate t;
        lock (_gate)
        {
            t = Data().Templates.FirstOrDefault(x => x.Id == templateId) ?? throw new KeyNotFoundException("Review not found.");
            if (Data().Campaigns.Any(c => c.TemplateId == templateId && !c.Closed))
                throw new InvalidOperationException("This review already has an open round. Close it first.");
        }

        var groups = (await directory.GetGroupsAsync(ct)).ToDictionary(g => g.DistinguishedName, StringComparer.OrdinalIgnoreCase);
        var managers = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var items = new List<ReviewItem>();
        var warnings = new List<string>();
        foreach (var dn in t.Groups)
        {
            if (!groups.TryGetValue(dn, out var group)) { warnings.Add($"Group not found: {dn}"); continue; }
            var owner = t.Reviewer == ReviewerModes.Owner ? await OwnerAsync(dn, ct) : null;
            foreach (var m in await directory.GetGroupMembersAsync(dn, ct))
            {
                if (!string.Equals(m.ObjectClass, "user", StringComparison.OrdinalIgnoreCase) || m.SamAccountName is not { Length: > 0 } sam) continue;
                if (NeverReviewed.Contains(sam)) continue;
                string? reviewer = t.Reviewer switch
                {
                    ReviewerModes.Manager => managers.TryGetValue(sam, out var cached) ? cached : managers[sam] = await ManagerAsync(sam, ct),
                    ReviewerModes.Owner => owner,
                    _ => t.FallbackReviewer,
                };
                reviewer = PickReviewer(reviewer, t.FallbackReviewer, sam);
                items.Add(new ReviewItem(Guid.NewGuid(), dn, group.Name, IsPrivileged(group), sam, m.Name, m.DistinguishedName, reviewer));
                if (items.Count > MaxItems) throw new InvalidOperationException($"More than {MaxItems} memberships; split the review into smaller groups.");
            }
        }

        var now = clock.GetUtcNow();
        var campaign = new ReviewCampaign(Guid.NewGuid(), t.Id, $"{t.Name} — {now.ToLocalTime():yyyy-MM-dd}", actor, now, now.AddDays(t.DurationDays),
            t.DefaultDecision, t.AutoRemove, items, Warnings: warnings);
        lock (_gate)
        {
            Data().Campaigns.Insert(0, campaign);
            var i = Data().Templates.FindIndex(x => x.Id == t.Id);
            if (i >= 0) Data().Templates[i] = Data().Templates[i] with { LastStartedUtc = now };
            Data().Campaigns.RemoveAll(c => c.Closed && c.ClosedUtc < now.AddYears(-3)); // keep three years of evidence
            Persist();
        }
        await audit.AppendAsync(new AuditEvent(actor, "review.start", campaign.Name, $"{items.Count} memberships, due {campaign.DueUtc:yyyy-MM-dd}", true));
        await NotifyReviewersAsync(campaign, reminder: false, ct);
        return campaign;
    }

    /// <summary>The reviewer for one membership: nobody reviews their own access; with no reviewer, IT decides (null).</summary>
    public static string? PickReviewer(string? reviewer, string? fallback, string member)
    {
        if (reviewer is { Length: > 0 } && !ApprovalService.SameUser(reviewer, member)) return ApprovalService.Bare(reviewer);
        if (fallback is { Length: > 0 } && !ApprovalService.SameUser(fallback, member)) return ApprovalService.Bare(fallback);
        return null;
    }

    public static bool IsPrivileged(AdGroup g) => g.IsCritical
        || PrivilegedNames.Contains(g.SamAccountName) || PrivilegedNames.Contains(g.Name);

    private static readonly HashSet<string> PrivilegedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators", "Server Operators",
        "Print Operators", "Group Policy Creator Owners", "DnsAdmins", "Protected Users", "Key Admins", "Enterprise Key Admins",
    };

    /// <summary>Records a decision. Reviewers decide their own items; IT (isIt) may decide any.</summary>
    public async Task<ReviewItem> DecideAsync(Guid campaignId, Guid itemId, ReviewDecision d, string actor, bool isIt, CancellationToken ct = default)
    {
        if (d.Decision is not (ReviewDecisions.Keep or ReviewDecisions.Remove)) throw new ArgumentException("Decision must be keep or remove.");
        var note = d.Note?.Trim() is { Length: > 0 } n ? n[..Math.Min(500, n.Length)] : null;
        if (d.Decision == ReviewDecisions.Remove && note is null && !isIt) throw new ArgumentException("Say why the access should be removed.");
        ReviewCampaign c;
        ReviewItem item;
        lock (_gate)
        {
            (c, item) = Find(campaignId, itemId);
            if (c.Closed) throw new InvalidOperationException("This review is closed.");
            if (!isIt && (item.Reviewer is null || !ApprovalService.SameUser(item.Reviewer, actor)))
                throw new UnauthorizedAccessException("This item is not assigned to you.");
            if (ApprovalService.SameUser(item.MemberSam, actor)) throw new UnauthorizedAccessException("You cannot review your own access.");
            item = item with { Decision = d.Decision, DecidedBy = actor, DecidedUtc = clock.GetUtcNow(), Note = note, Applied = null, ApplyError = null };
            Replace(c, item);
        }
        await audit.AppendAsync(new AuditEvent(actor, $"review.{d.Decision}", $"{item.MemberSam} in {item.GroupName}", note, true));
        if (d.Decision == ReviewDecisions.Remove) item = await ApplyRemovalAsync(campaignId, item, actor, byIt: false, ct);
        return item;
    }

    /// <summary>IT carries out a removal that was not automatic (privileged group, or automatic removal off).</summary>
    public Task<ReviewItem> ApplyAsync(Guid campaignId, Guid itemId, string actor, CancellationToken ct = default)
    {
        ReviewItem item;
        lock (_gate)
        {
            (_, item) = Find(campaignId, itemId);
            if (item.Decision != ReviewDecisions.Remove) throw new InvalidOperationException("Only items decided as remove can be applied.");
            if (item.Applied is ReviewApplied.Removed or ReviewApplied.Gone) throw new InvalidOperationException("Already removed.");
        }
        return ApplyRemovalAsync(campaignId, item, actor, byIt: true, ct);
    }

    private async Task<ReviewItem> ApplyRemovalAsync(Guid campaignId, ReviewItem item, string actor, bool byIt, CancellationToken ct)
    {
        bool auto;
        lock (_gate) auto = Find(campaignId, item.Id).Campaign.AutoRemove;
        if (!byIt && (!auto || item.Privileged))
            return Update(campaignId, item with { Applied = ReviewApplied.NeedsIt });

        try
        {
            var members = await directory.GetGroupMembersAsync(item.GroupDn, ct);
            if (!members.Any(m => string.Equals(m.DistinguishedName, item.MemberDn, StringComparison.OrdinalIgnoreCase)))
                return Update(campaignId, item with { Applied = ReviewApplied.Gone, ApplyError = null });
            await directory.RemoveGroupMembersAsync(item.GroupDn, [item.MemberDn], ct);
            await audit.AppendAsync(new AuditEvent(actor, "review.removed", $"{item.MemberSam} from {item.GroupName}", "access review", true));
            return Update(campaignId, item with { Applied = ReviewApplied.Removed, ApplyError = null });
        }
        catch (Exception ex) when (ex is PowerShellExecutionException or DirectoryValidationException or InvalidOperationException)
        {
            logger.LogWarning(ex, "Access review: could not remove {Member} from {Group}", item.MemberSam, item.GroupName);
            await audit.AppendAsync(new AuditEvent(actor, "review.removed", $"{item.MemberSam} from {item.GroupName}", ex.Message, false));
            return Update(campaignId, item with { Applied = ReviewApplied.NeedsIt, ApplyError = ex.Message });
        }
    }

    /// <summary>Gives open items the default decision, carries out removals and closes the round.</summary>
    public async Task<ReviewCampaign> CloseAsync(Guid campaignId, string actor, CancellationToken ct = default)
    {
        ReviewCampaign c;
        lock (_gate)
        {
            c = Find(campaignId, null).Campaign;
            if (c.Closed) throw new InvalidOperationException("This review is already closed.");
        }
        var now = clock.GetUtcNow();
        foreach (var item in c.Items.Where(i => i.Decision == ReviewDecisions.Pending))
        {
            var decided = item with { Decision = c.DefaultDecision, DecidedBy = "(no answer: default)", DecidedUtc = now };
            Update(campaignId, decided);
            if (decided.Decision == ReviewDecisions.Remove) await ApplyRemovalAsync(campaignId, decided, actor, byIt: false, ct);
        }
        lock (_gate)
        {
            c = Find(campaignId, null).Campaign with { Closed = true, ClosedUtc = now };
            ReplaceCampaign(c);
        }
        var s = Summarize(c);
        await audit.AppendAsync(new AuditEvent(actor, "review.close", c.Name, $"keep {s.Keep}, remove {s.Remove}, IT to remove {s.NeedsIt}", true));
        alerts.Raise($"review:{c.Id}", s.NeedsIt > 0 ? Severity.Warning : Severity.Info, "governance", $"Access review closed: {c.Name}",
            $"{s.Keep} kept, {s.Remove} removed or to remove ({s.NeedsIt} need IT), {c.Items.Count(i => i.DecidedBy == "(no answer: default)")} got the default decision.");
        try
        {
            await notifier.SendDocumentsAsync($"ServerGuard: access review closed — {c.Name}", Text(c), [($"access-review-{c.StartedUtc:yyyyMMdd}.csv", "text/csv", Csv(c))],
                email: true, telegram: false, ct: ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogDebug(ex, "Access review report email failed"); }
        return c;
    }

    // ---------------- portal ----------------

    public IReadOnlyList<(ReviewCampaign Campaign, ReviewItem Item)> AssignedTo(string user)
    {
        lock (_gate)
            return [.. Data().Campaigns.Where(c => !c.Closed)
                .SelectMany(c => c.Items.Where(i => i.Reviewer is not null && ApprovalService.SameUser(i.Reviewer, user)).Select(i => (c, i)))];
    }

    // ---------------- schedule ----------------

    /// <summary>Starts scheduled rounds, sends reminders three days before the due date, closes overdue rounds.</summary>
    public async Task RunDueAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        List<ReviewTemplate> due;
        List<ReviewCampaign> open;
        lock (_gate)
        {
            due = [.. Data().Templates.Where(t => NextStart(t) is { } next && next <= now && !Data().Campaigns.Any(c => c.TemplateId == t.Id && !c.Closed))];
            open = [.. Data().Campaigns.Where(c => !c.Closed)];
        }
        foreach (var t in due)
        {
            try { await StartAsync(t.Id, "ServerGuard (schedule)", ct); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                alerts.Raise($"review-start:{t.Id}", Severity.Warning, "governance", $"Access review {t.Name} could not start", ex.Message);
            }
        }
        foreach (var c in open)
        {
            try
            {
                if (c.DueUtc <= now) await CloseAsync(c.Id, "ServerGuard (schedule)", ct);
                else if (c.ReminderUtc is null && c.DueUtc - now <= TimeSpan.FromDays(3) && c.Items.Any(i => i.Decision == ReviewDecisions.Pending))
                {
                    await NotifyReviewersAsync(c, reminder: true, ct);
                    lock (_gate) ReplaceCampaign(Find(c.Id, null).Campaign with { ReminderUtc = now });
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Access review {Name} cycle failed", c.Name); }
        }
    }

    // ---------------- notifications and export ----------------

    private async Task NotifyReviewersAsync(ReviewCampaign c, bool reminder, CancellationToken ct)
    {
        string? portal;
        lock (_gate) portal = Data().PortalUrl;
        foreach (var group in c.Items.Where(i => i.Reviewer is not null && i.Decision == ReviewDecisions.Pending).GroupBy(i => i.Reviewer!, StringComparer.OrdinalIgnoreCase))
        {
            var mail = await MailAsync(group.Key, ct);
            if (mail is null) continue;
            var body = new StringBuilder()
                .AppendLine(reminder ? "تذكير: مراجعة الصلاحيات قربت تخلص. / Reminder: the access review is almost due." : "مطلوب منك مراجعة صلاحيات. / You have an access review to complete.")
                .AppendLine()
                .AppendLine($"{c.Name}: {group.Count()} عضوية / memberships — آخر ميعاد / due {c.DueUtc.ToLocalTime():yyyy-MM-dd}")
                .AppendLine(string.Join(Environment.NewLine, group.Take(20).Select(i => $"  • {i.MemberName} ({i.MemberSam}) — {i.GroupName}")))
                .AppendLine(group.Count() > 20 ? $"  … +{group.Count() - 20}" : "")
                .AppendLine()
                .AppendLine(portal is null ? "افتح بوابة الموظفين ← مراجعة الصلاحيات. / Open the employee portal > Access review." : $"{portal}#review")
                .ToString();
            try
            {
                await notifier.SendDocumentsAsync($"ServerGuard: {(reminder ? "تذكير / reminder — " : "")}مراجعة الصلاحيات / access review", body, [],
                    email: true, telegram: false, emailTo: [mail], ct: ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogDebug(ex, "Access review email to {Reviewer} failed", group.Key); }
        }
    }

    private static string Text(ReviewCampaign c)
    {
        var s = Summarize(c);
        return $"{c.Name}\n{c.StartedUtc.ToLocalTime():yyyy-MM-dd} → {c.ClosedUtc?.ToLocalTime():yyyy-MM-dd}\n" +
               $"Memberships: {s.Total}\nKept: {s.Keep}\nRemoved / to remove: {s.Remove} (IT to remove: {s.NeedsIt})\n";
    }

    /// <summary>The full evidence of one round (UTF-8 with BOM so Excel shows Arabic correctly).</summary>
    public static byte[] Csv(ReviewCampaign c)
    {
        static string F(string? v) => v is null ? "" : "\"" + v.Replace("\"", "\"\"") + "\"";
        var sb = new StringBuilder("Group,Privileged,Member,Account,Reviewer,Decision,Decided by,Decided (UTC),Note,Applied,Error\r\n");
        foreach (var i in c.Items.OrderBy(i => i.GroupName).ThenBy(i => i.MemberName))
            sb.Append(string.Join(',', F(i.GroupName), i.Privileged ? "yes" : "no", F(i.MemberName), F(i.MemberSam), F(i.Reviewer ?? "IT"), i.Decision,
                F(i.DecidedBy), i.DecidedUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm") ?? "", F(i.Note), F(i.Applied), F(i.ApplyError))).Append("\r\n");
        return [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(sb.ToString())];
    }

    // ---------------- AD lookups ----------------

    private async Task<string?> ManagerAsync(string sam, CancellationToken ct)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADUser").FromModule("ActiveDirectory").With("Identity", sam).With("Properties", new[] { "manager" }), ct);
        if (!r.Success || r.Objects.FirstOrDefault()?.Str("manager") is not { Length: > 0 } dn) return null;
        return await SamOfAsync(dn, ct);
    }

    private async Task<string?> OwnerAsync(string groupDn, CancellationToken ct)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADGroup").FromModule("ActiveDirectory").With("Identity", groupDn).With("Properties", new[] { "managedBy" }), ct);
        if (!r.Success || r.Objects.FirstOrDefault()?.Str("managedBy") is not { Length: > 0 } dn) return null;
        return await SamOfAsync(dn, ct);
    }

    /// <summary>sAMAccountName of a user (an owner that is a group cannot review, so it is ignored).</summary>
    private async Task<string?> SamOfAsync(string dn, CancellationToken ct)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule("ActiveDirectory").With("Identity", dn).With("Properties", new[] { "sAMAccountName", "objectClass" }), ct);
        var o = r.Success ? r.Objects.FirstOrDefault() : null;
        return o is not null && string.Equals(o.Str("objectClass"), "user", StringComparison.OrdinalIgnoreCase) ? o.Str("sAMAccountName") : null;
    }

    private async Task<string?> MailAsync(string sam, CancellationToken ct)
    {
        try
        {
            var r = await ps.InvokeAsync(PsCommand.Of("Get-ADUser").FromModule("ActiveDirectory").With("Identity", sam).With("Properties", new[] { "mail" }), ct);
            return r.Success ? r.Objects.FirstOrDefault()?.Str("mail") is { Length: > 3 } m && m.Contains('@') ? m : null : null;
        }
        catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException) { return null; }
    }

    // ---------------- state helpers (caller holds the lock unless noted) ----------------

    private (ReviewCampaign Campaign, ReviewItem Item) Find(Guid campaignId, Guid? itemId)
    {
        var c = Data().Campaigns.FirstOrDefault(x => x.Id == campaignId) ?? throw new KeyNotFoundException("Review not found.");
        if (itemId is null) return (c, null!);
        var i = c.Items.FirstOrDefault(x => x.Id == itemId) ?? throw new KeyNotFoundException("Item not found.");
        return (c, i);
    }

    private void Replace(ReviewCampaign c, ReviewItem item) =>
        ReplaceCampaign(c with { Items = [.. c.Items.Select(x => x.Id == item.Id ? item : x)] });

    private void ReplaceCampaign(ReviewCampaign c)
    {
        var list = Data().Campaigns;
        var i = list.FindIndex(x => x.Id == c.Id);
        if (i >= 0) list[i] = c;
        Persist();
    }

    /// <summary>Takes the lock.</summary>
    private ReviewItem Update(Guid campaignId, ReviewItem item)
    {
        lock (_gate)
        {
            var (c, _) = Find(campaignId, item.Id);
            Replace(c, item);
            return item;
        }
    }
}

[SupportedOSPlatform("windows")]
public sealed class AccessReviewWorker(AccessReviewService reviews, ILogger<AccessReviewWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromMinutes(2), stoppingToken);
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
        do
        {
            try { await reviews.RunDueAsync(stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Access review cycle failed"); }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
