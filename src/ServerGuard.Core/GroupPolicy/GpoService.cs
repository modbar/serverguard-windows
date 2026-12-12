using System.Text.RegularExpressions;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using V = ServerGuard.Core.Directory.DirectoryValidation;

namespace ServerGuard.Core.GroupPolicy;

public sealed record GpoLink(string TargetDn, bool Enabled, bool Enforced, int Order);

public sealed record GpoInfo(
    Guid Id, string Name, string? Status, string? Description, DateTimeOffset? Created, DateTimeOffset? Modified,
    bool IsDefault, IReadOnlyList<GpoLink> Links);

public sealed record NewGpoRequest(string Name, string? Comment, string? LinkTargetDn);

public sealed record LinkRequest(string TargetDn, bool? Enabled, bool? Enforced);

public sealed record ApplyTemplateRequest(
    string TemplateId, string? GpoName, Guid? ExistingGpoId, string? LinkTargetDn, IReadOnlyDictionary<string, string>? Parameters);

/// <summary>Code: notLinked | noComputers | noUsers | defaultComputersContainer | defaultUsersContainer.</summary>
public sealed record TemplateWarning(string Code, int Count);

public sealed record TemplateApplyResult(IReadOnlyList<TemplateWarning> Warnings);

public sealed record PasswordPolicy(
    int MinPasswordLength, bool ComplexityEnabled, int PasswordHistoryCount, int MaxPasswordAgeDays, int MinPasswordAgeDays,
    int LockoutThreshold, int LockoutDurationMinutes, int LockoutObservationWindowMinutes);

/// <summary>Group Policy through the GroupPolicy module (Windows PowerShell) and gPLink attributes (ActiveDirectory).</summary>
public sealed partial class GpoService(IPowerShellExecutor ps)
{
    private const string Gp = "GroupPolicy";
    private const string Ad = DomainService.AdModule;
    public static readonly Guid DefaultDomainPolicy = Guid.Parse("31B2F340-016D-11D2-945F-00C04FB984F9");
    public static readonly Guid DefaultDcPolicy = Guid.Parse("6AC1786C-016F-11D2-945F-00C04FB984F9");

    private static PsCommand Cmd(string name) => PsCommand.Of(name).FromModule(Gp).InWindowsPowerShell();

    private async Task<PsResult> Run(PsCommand cmd, CancellationToken ct)
    {
        var r = await ps.InvokeAsync(cmd, ct);
        r.EnsureSuccess();
        return r;
    }

    public async Task<IReadOnlyList<GpoInfo>> ListAsync(CancellationToken ct = default)
    {
        var gpos = await Run(Cmd("Get-GPO").Switch("All"), ct);
        var links = await GetLinksAsync(ct);
        return gpos.Objects.Select(o =>
        {
            var id = Guid.TryParse(o.Str("Id"), out var g) ? g : Guid.Empty;
            return new GpoInfo(id, o.Req("DisplayName"), o.Str("GpoStatus"), o.Str("Description"),
                o.Date("CreationTime"), o.Date("ModificationTime"), id == DefaultDomainPolicy || id == DefaultDcPolicy,
                links.TryGetValue(id, out var l) ? l : []);
        }).OrderBy(g => !g.IsDefault).ThenBy(g => g.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>All links in the domain, read from the gPLink attribute of the domain root and every OU.</summary>
    public async Task<Dictionary<Guid, List<GpoLink>>> GetLinksAsync(CancellationToken ct = default)
    {
        var domain = await ps.InvokeAsync(PsCommand.Of("Get-ADDomain").FromModule(Ad), ct);
        domain.EnsureSuccess();
        var domainDn = domain.Objects[0].Req("DistinguishedName");
        var root = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("Identity", domainDn).With("Properties", new[] { "gPLink" }), ct);
        var ous = await ps.InvokeAsync(PsCommand.Of("Get-ADOrganizationalUnit").FromModule(Ad).With("Filter", "*").With("Properties", new[] { "gPLink" }), ct);

        var result = new Dictionary<Guid, List<GpoLink>>();
        foreach (var o in root.Objects.Concat(ous.Objects))
            foreach (var (id, link) in ParseGpLink(o.Req("DistinguishedName"), o.Str("gPLink")))
                (result.TryGetValue(id, out var list) ? list : result[id] = []).Add(link);
        return result;
    }

    /// <summary>
    /// gPLink = "[LDAP://cn={GUID},cn=policies,cn=system,DC=..;FLAGS]..." where flag bit 0 = disabled, bit 1 = enforced.
    /// The last entry has link order 1 (highest precedence).
    /// </summary>
    public static IReadOnlyList<(Guid Id, GpoLink Link)> ParseGpLink(string targetDn, string? gpLink)
    {
        if (string.IsNullOrWhiteSpace(gpLink)) return [];
        var matches = GpLinkRegex().Matches(gpLink);
        return matches.Select((m, i) =>
        {
            var flags = int.Parse(m.Groups[2].Value);
            return (Guid.Parse(m.Groups[1].Value), new GpoLink(targetDn, (flags & 1) == 0, (flags & 2) != 0, matches.Count - i));
        }).ToList();
    }

    public async Task<Guid> CreateAsync(NewGpoRequest req, CancellationToken ct = default)
    {
        var name = V.ObjectName(req.Name, "Policy name");
        var batch = new List<PsCommand> { Cmd("New-GPO").With("Name", name).WithIf(V.Optional(req.Comment) is not null, "Comment", V.Optional(req.Comment)) };
        if (req.LinkTargetDn is { Length: > 0 } t)
            batch.Add(Cmd("New-GPLink").With("Name", name).With("Target", V.DistinguishedName(t)).With("LinkEnabled", "Yes"));
        batch.Add(Cmd("Get-GPO").With("Name", name));
        var r = await ps.InvokeSequenceAsync(batch, ct);
        r.EnsureSuccess();
        return Guid.Parse(r.Objects.Last().Req("Id"));
    }

    public Task LinkAsync(Guid id, LinkRequest req, CancellationToken ct = default) =>
        Run(Cmd("New-GPLink").With("Guid", id).With("Target", V.DistinguishedName(req.TargetDn))
            .With("LinkEnabled", req.Enabled == false ? "No" : "Yes").With("Enforced", req.Enforced == true ? "Yes" : "No"), ct);

    public Task SetLinkAsync(Guid id, LinkRequest req, CancellationToken ct = default)
    {
        var cmd = Cmd("Set-GPLink").With("Guid", id).With("Target", V.DistinguishedName(req.TargetDn));
        if (req.Enabled is { } e) cmd.With("LinkEnabled", e ? "Yes" : "No");
        if (req.Enforced is { } f) cmd.With("Enforced", f ? "Yes" : "No");
        return Run(cmd, ct);
    }

    public Task UnlinkAsync(Guid id, string targetDn, CancellationToken ct = default) =>
        Run(Cmd("Remove-GPLink").With("Guid", id).With("Target", V.DistinguishedName(targetDn)), ct);

    public Task DeleteAsync(Guid id, CancellationToken ct = default)
    {
        if (id == DefaultDomainPolicy || id == DefaultDcPolicy)
            throw new DirectoryValidationException("The default domain policies cannot be deleted.");
        return Run(Cmd("Remove-GPO").With("Guid", id), ct);
    }

    public async Task<string> ReportHtmlAsync(Guid id, CancellationToken ct = default)
    {
        var r = await Run(Cmd("Get-GPOReport").With("Guid", id).With("ReportType", "Html"), ct);
        return r.Objects.FirstOrDefault()?.Str("Value") ?? "";
    }

    /// <summary>Builds the command batch for a template (pure: unit-testable without a domain).</summary>
    public static IReadOnlyList<PsCommand> TemplateCommands(ApplyTemplateRequest req, string? existingGpoName)
    {
        var template = GpoTemplates.Get(req.TemplateId);
        var settings = template.Build(req.Parameters ?? new Dictionary<string, string>());
        var batch = new List<PsCommand>();
        string name;
        if (existingGpoName is not null) name = existingGpoName;
        else
        {
            name = V.ObjectName(req.GpoName, "Policy name");
            batch.Add(Cmd("New-GPO").With("Name", name).With("Comment", $"Created by ServerGuard from template '{template.Id}'."));
        }
        foreach (var s in settings)
            batch.Add(Cmd("Set-GPRegistryValue").With("Name", name).With("Key", s.Key).With("ValueName", s.ValueName)
                .With("Type", s.Type.ToString()).With("Value", s.Value));
        if (req.LinkTargetDn is { Length: > 0 } target)
            batch.Add(Cmd("New-GPLink").With("Name", name).With("Target", V.DistinguishedName(target)).With("LinkEnabled", "Yes"));
        return batch;
    }

    public async Task<TemplateApplyResult> ApplyTemplateAsync(ApplyTemplateRequest req, CancellationToken ct = default)
    {
        string? existing = null;
        IReadOnlyList<GpoLink> links = [];
        if (req.ExistingGpoId is { } id)
        {
            existing = (await Run(Cmd("Get-GPO").With("Guid", id), ct)).Objects[0].Req("DisplayName");
            links = (await GetLinksAsync(ct)).GetValueOrDefault(id) ?? [];
        }
        var r = await ps.InvokeSequenceAsync(TemplateCommands(req, existing), ct);
        r.EnsureSuccess();

        var targets = links.Where(l => l.Enabled).Select(l => l.TargetDn).ToList();
        if (req.LinkTargetDn is { Length: > 0 } t && !targets.Contains(t, StringComparer.OrdinalIgnoreCase)) targets.Add(t);
        return new TemplateApplyResult(await ReachAsync(GpoTemplates.Get(req.TemplateId).Scope, targets, ct));
    }

    /// <summary>
    /// Why a policy may do nothing: not linked anywhere, linked to departments with no computers (for computer settings) or
    /// no users (for user settings), or the objects sit in the default Computers / Users containers, which cannot be linked.
    /// </summary>
    private async Task<IReadOnlyList<TemplateWarning>> ReachAsync(string scope, IReadOnlyList<string> targets, CancellationToken ct)
    {
        try
        {
            var domain = await ps.InvokeAsync(PsCommand.Of("Get-ADDomain").FromModule(Ad), ct);
            if (!domain.Success || domain.Objects.Count == 0) return TemplateReach(scope, targets.Count > 0, false, 1, 0);
            var d = domain.Objects[0];
            var root = d.Req("DistinguishedName");
            var container = scope == "computer" ? d.Str("ComputersContainer") : d.Str("UsersContainer");
            var coversRoot = targets.Any(x => x.Equals(root, StringComparison.OrdinalIgnoreCase));
            var inTargets = 0;
            foreach (var target in targets)
                inTargets += await CountAsync(scope, target, "Subtree", ct);
            var inDefault = container is null || coversRoot ? 0 : await CountAsync(scope, container, "OneLevel", ct);
            return TemplateReach(scope, targets.Count > 0, coversRoot, inTargets, inDefault);
        }
        catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException or KeyNotFoundException)
        {
            return TemplateReach(scope, targets.Count > 0, false, 1, 0);
        }
    }

    private async Task<int> CountAsync(string scope, string searchBase, string searchScope, CancellationToken ct)
    {
        var cmd = PsCommand.Of(scope == "computer" ? "Get-ADComputer" : "Get-ADUser").FromModule(Ad)
            .With("Filter", "*").With("SearchBase", searchBase).With("SearchScope", searchScope).With("ResultSetSize", 500);
        var r = await ps.InvokeAsync(cmd, ct);
        return r.Success ? r.Objects.Count : 1; // unknown: assume reachable rather than warn wrongly
    }

    /// <summary>Pure decision behind <see cref="ReachAsync"/> (unit-tested).</summary>
    public static IReadOnlyList<TemplateWarning> TemplateReach(string scope, bool linked, bool coversDomainRoot, int inTargets, int inDefaultContainer)
    {
        var list = new List<TemplateWarning>();
        var kind = scope == "computer" ? "Computers" : "Users";
        if (!linked) { list.Add(new("notLinked", 0)); return list; }
        if (!coversDomainRoot && inTargets == 0) list.Add(new($"no{kind}", 0));
        if (!coversDomainRoot && inDefaultContainer > 0) list.Add(new($"default{kind}Container", inDefaultContainer));
        return list;
    }

    // ---- Domain password & lockout policy (Default Domain Policy security settings)

    public async Task<PasswordPolicy> GetPasswordPolicyAsync(CancellationToken ct = default)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADDefaultDomainPasswordPolicy").FromModule(Ad), ct);
        r.EnsureSuccess();
        var o = r.Objects[0];
        return new PasswordPolicy(o.Int("MinPasswordLength") ?? 0, o.Bool("ComplexityEnabled"), o.Int("PasswordHistoryCount") ?? 0,
            Days(o.Str("MaxPasswordAge")), Days(o.Str("MinPasswordAge")), o.Int("LockoutThreshold") ?? 0,
            Minutes(o.Str("LockoutDuration")), Minutes(o.Str("LockoutObservationWindow")));
    }

    public async Task SetPasswordPolicyAsync(PasswordPolicy p, CancellationToken ct = default)
    {
        if (p.MinPasswordLength is < 0 or > 128 || p.PasswordHistoryCount is < 0 or > 24 || p.MaxPasswordAgeDays is < 0 or > 999
            || p.MinPasswordAgeDays is < 0 or > 998 || p.LockoutThreshold is < 0 or > 999
            || p.LockoutDurationMinutes is < 0 or > 99999 || p.LockoutObservationWindowMinutes is < 1 or > 99999)
            throw new DirectoryValidationException("A password policy value is out of range.");
        if (p.LockoutThreshold > 0 && p.LockoutDurationMinutes != 0 && p.LockoutObservationWindowMinutes > p.LockoutDurationMinutes)
            throw new DirectoryValidationException("The lockout counter reset time cannot be longer than the lockout duration.");
        if (p.MaxPasswordAgeDays > 0 && p.MinPasswordAgeDays >= p.MaxPasswordAgeDays)
            throw new DirectoryValidationException("Minimum password age must be shorter than the maximum age.");

        var domain = await ps.InvokeAsync(PsCommand.Of("Get-ADDomain").FromModule(Ad), ct);
        domain.EnsureSuccess();
        var r = await ps.InvokeAsync(PsCommand.Of("Set-ADDefaultDomainPasswordPolicy").FromModule(Ad)
            .With("Identity", domain.Objects[0].Req("DNSRoot"))
            .With("MinPasswordLength", p.MinPasswordLength)
            .With("ComplexityEnabled", p.ComplexityEnabled)
            .With("PasswordHistoryCount", p.PasswordHistoryCount)
            .With("MaxPasswordAge", TimeSpan.FromDays(p.MaxPasswordAgeDays))
            .With("MinPasswordAge", TimeSpan.FromDays(p.MinPasswordAgeDays))
            .With("LockoutThreshold", p.LockoutThreshold)
            .With("LockoutDuration", TimeSpan.FromMinutes(p.LockoutDurationMinutes))
            .With("LockoutObservationWindow", TimeSpan.FromMinutes(p.LockoutObservationWindowMinutes)), ct);
        r.EnsureSuccess();
    }

    private static int Days(string? ts) => TimeSpan.TryParse(ts, out var t) ? (int)t.TotalDays : 0;
    private static int Minutes(string? ts) => TimeSpan.TryParse(ts, out var t) ? (int)t.TotalMinutes : 0;

    [GeneratedRegex(@"\[LDAP://cn=\{([0-9a-fA-F-]{36})\},cn=policies,cn=system,[^;\]]+;(\d+)\]", RegexOptions.IgnoreCase)]
    private static partial Regex GpLinkRegex();
}
