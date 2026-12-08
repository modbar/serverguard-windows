using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Governance.Approvals;

/// <summary>A sensitive action that can be put under four-eyes control (a second admin must approve it first).</summary>
public sealed record ApprovalRule(string Kind, string Methods, string PathPattern, string? BodyPattern = null)
{
    private readonly Regex _path = new(PathPattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));
    private readonly Regex? _body = BodyPattern is null ? null : new(BodyPattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));

    /// <summary>Method and path only (the body is read only when this is true).</summary>
    public bool MatchesPath(string method, string path) =>
        Methods.Split(',').Contains(method, StringComparer.OrdinalIgnoreCase) && _path.IsMatch(path);

    public bool Matches(string method, string path, string? body) =>
        Methods.Split(',').Contains(method, StringComparer.OrdinalIgnoreCase) && _path.IsMatch(path) && (_body is null || _body.IsMatch(body ?? ""));
}

public static class ApprovalKinds
{
    public const string Elevation = "elevation";

    /// <summary>Every action that can require a second admin. Off by default; turned on per kind in the Approvals page.</summary>
    public static readonly IReadOnlyList<ApprovalRule> Rules =
    [
        new("offboard", "POST", @"^/api/lifecycle/offboard$"),
        new("laps-view", "POST", @"^/api/laps/password/[^/]+$"),
        new("bitlocker-key", "POST", @"^/api/bitlocker/(keys/[^/]+|find)$"),
        new("gpo-change", "POST,PUT,DELETE", @"^/api/gpo(/.*)?$"),
        new("ad-delete", "DELETE", @"^/api/directory/(user|group|computer|ous)$"),
        new("bulk-restart", "POST", @"^/api/updates/restart$"),
        new("agent-power", "POST", @"^/api/agents/[^/]+/commands$", @"""type""\s*:\s*""(restart|shutdown)"""),
        new("server-restart", "POST", @"^/api/domain/restart$"),
        new("assessment-fix", "POST", @"^/api/assessment/fix$"),
        new("backup-delete", "DELETE", @"^/api/(backup/jobs|cloud/targets)/[^/]+$"),
        new("admin-groups", "POST,DELETE", @"^/api/privileged/(standing|protected-users)(/.*)?$"),
        new("standby-activate", "POST", @"^/api/standby/activate$"),
        new("standby-settings", "PUT", @"^/api/standby/settings$"),
        new("m365-offboard", "POST", @"^/api/m365/offboard$"),
        new("branch-admins", "POST,PUT,DELETE", @"^/api/branch-admins(/.*)?$"),
        new("appcontrol-change", "PUT", @"^/api/appcontrol/settings$"),
        new("credprotect-change", "PUT", @"^/api/credprotect/settings$"),
        new("tier0-silo", "PUT,DELETE", @"^/api/credprotect/silo$"),
        new("honey-change", "PUT,DELETE", @"^/api/honey/(settings|accounts/[^/]+)$"),
        new("sysmon-change", "PUT", @"^/api/sysmon/settings$"),
        new("signing-cert", "POST", @"^/api/code-signing/authority(/issue)?$"),
    ];

    public static readonly IReadOnlyList<string> All = [.. Rules.Select(r => r.Kind), Elevation];
}

public static class ApprovalStatus
{
    public const string Pending = "pending", Approved = "approved", Rejected = "rejected", Used = "used", Expired = "expired", Cancelled = "cancelled";
}

/// <param name="AdminsSkip">Administrators (SuperAdmin) are not held: their protected actions run at once (still audited) and
/// their own admin-rights requests are granted without a second admin. Only a SuperAdmin can switch it.</param>
public sealed record ApprovalSettings(
    IReadOnlyList<string>? Enabled = null, IReadOnlyList<string>? ApproverRoles = null, int ExecuteWindowMinutes = 60, int PendingHours = 24,
    bool AdminsSkip = false)
{
    /// <summary>True when this caller is an administrator and administrators skip approvals.</summary>
    public bool Skips(IEnumerable<string> roles) => AdminsSkip && roles.Contains(Roles.SuperAdmin, StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<string> EnabledKinds => Enabled ?? [];
    public IReadOnlyList<string> Approvers => ApproverRoles is { Count: > 0 } r ? r : [Roles.SuperAdmin];
}

public sealed record Approval(
    Guid Id, string Kind, string Method, string Path, string? Query, string? Body, string BodyHash, string RequestedBy,
    DateTimeOffset RequestedUtc, string Status, string? Summary = null, string? Reason = null,
    string? DecidedBy = null, DateTimeOffset? DecidedUtc = null, string? Note = null, DateTimeOffset? UsedUtc = null);

public sealed record ApprovalDecision(bool Approve, string? Note);

/// <summary>
/// Four-eyes control. When a protected action is called without an approval, the request is stored and answered with
/// 202 + the approval id. A second admin (an approver role, never the requester) approves it; the requester then runs it
/// again with the header X-Approval-Id, which is accepted once, only for the same user, method, path and body, within the
/// execute window.
/// </summary>
public sealed class ApprovalService(AlertService alerts, TimeProvider clock)
{
    public const string Header = "X-Approval-Id";
    private const int MaxBody = 64 * 1024;

    private readonly string _file = JsonFile.PathOf("governance", "approvals.json");
    private readonly string _settingsFile = JsonFile.PathOf("governance", "approval-settings.json");
    private readonly Lock _gate = new();
    private List<Approval>? _list;

    private List<Approval> All => _list ??= JsonFile.Load<List<Approval>>(_file) ?? [];
    private void Save() => JsonFile.Save(_file, All.OrderByDescending(a => a.RequestedUtc).Take(2000).ToList());

    public ApprovalSettings Settings() => JsonFile.Load<ApprovalSettings>(_settingsFile) ?? new ApprovalSettings();

    public ApprovalSettings SaveSettings(ApprovalSettings s)
    {
        var unknown = s.EnabledKinds.Where(k => !ApprovalKinds.All.Contains(k)).ToList();
        if (unknown.Count > 0) throw new ArgumentException($"Unknown action(s): {string.Join(", ", unknown)}");
        var roles = s.Approvers.Where(r => !Roles.All.Contains(r)).ToList();
        if (roles.Count > 0) throw new ArgumentException($"Unknown role(s): {string.Join(", ", roles)}");
        if (s.ExecuteWindowMinutes is < 5 or > 1440) throw new ArgumentException("The execute window must be 5 to 1440 minutes.");
        if (s.PendingHours is < 1 or > 168) throw new ArgumentException("Pending requests must expire within 1 to 168 hours.");
        var clean = s with { Enabled = [.. s.EnabledKinds.Distinct()], ApproverRoles = [.. s.Approvers.Distinct()] };
        JsonFile.Save(_settingsFile, clean);
        return clean;
    }

    public bool IsEnabled(string kind) => Settings().EnabledKinds.Contains(kind);

    /// <summary>The rule that applies to this call, if its kind is switched on.</summary>
    public bool MayNeedApproval(string method, string path)
    {
        var on = Settings().EnabledKinds;
        return ApprovalKinds.Rules.Any(r => on.Contains(r.Kind) && r.MatchesPath(method, path));
    }

    public ApprovalRule? RuleFor(string method, string path, string? body)
    {
        var on = Settings().EnabledKinds;
        return ApprovalKinds.Rules.FirstOrDefault(r => on.Contains(r.Kind) && r.Matches(method, path, body));
    }

    public static string Hash(string? body) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Normalize(body))));
    private static string Normalize(string? body) => string.IsNullOrWhiteSpace(body) || body.Trim() == "{}" ? "" : body.Trim();

    public static bool CanApprove(IEnumerable<string> roles, ApprovalSettings s) => roles.Any(r => s.Approvers.Contains(r, StringComparer.OrdinalIgnoreCase));

    public IReadOnlyList<Approval> List()
    {
        lock (_gate)
        {
            ExpireLocked();
            return [.. All.OrderByDescending(a => a.RequestedUtc)];
        }
    }

    public Approval Get(Guid id)
    {
        lock (_gate) return All.FirstOrDefault(a => a.Id == id) ?? throw new KeyNotFoundException("Approval not found.");
    }

    public Approval Create(string kind, string method, string path, string? query, string? body, string user, string? summary, string? reason = null)
    {
        if (body is { Length: > MaxBody }) throw new ArgumentException("Request too large to hold for approval.");
        var a = new Approval(Guid.NewGuid(), kind, method.ToUpperInvariant(), path, string.IsNullOrEmpty(query) ? null : query, Normalize(body) is { Length: > 0 } b ? b : null,
            Hash(body), user, clock.GetUtcNow(), ApprovalStatus.Pending, summary ?? Summarize(kind, path, body), reason);
        lock (_gate)
        {
            All.Add(a);
            Save();
        }
        alerts.Raise($"approval:{a.Id}", Severity.Warning, "approvals", $"Approval needed: {a.Kind} requested by {user}", a.Summary, user);
        return a;
    }

    /// <summary>Short human text for the approver (what exactly will happen).</summary>
    public static string Summarize(string kind, string path, string? body)
    {
        var b = Normalize(body);
        if (b.Length > 300) b = b[..300] + "…";
        return b.Length == 0 ? $"{kind}: {path}" : $"{kind}: {path} {b}";
    }

    public Approval Decide(Guid id, ApprovalDecision d, string approver, IEnumerable<string> approverRoles)
    {
        var s = Settings();
        if (!CanApprove(approverRoles, s)) throw new UnauthorizedAccessException($"Only these roles can approve: {string.Join(", ", s.Approvers)}.");
        lock (_gate)
        {
            ExpireLocked();
            var i = All.FindIndex(a => a.Id == id);
            if (i < 0) throw new KeyNotFoundException("Approval not found.");
            var a = All[i];
            if (a.Status != ApprovalStatus.Pending) throw new InvalidOperationException($"This request is already {a.Status}.");
            if (SameUser(a.RequestedBy, approver)) throw new InvalidOperationException("You cannot approve your own request: a second admin must do it.");
            All[i] = a with
            {
                Status = d.Approve ? ApprovalStatus.Approved : ApprovalStatus.Rejected, DecidedBy = approver, DecidedUtc = clock.GetUtcNow(),
                Note = d.Note?.Trim() is { Length: > 0 } n ? n[..Math.Min(n.Length, 500)] : null,
            };
            Save();
            alerts.Resolve($"approval:{id}");
            return All[i];
        }
    }

    public Approval Cancel(Guid id, string user)
    {
        lock (_gate)
        {
            var i = All.FindIndex(a => a.Id == id);
            if (i < 0) throw new KeyNotFoundException("Approval not found.");
            if (!SameUser(All[i].RequestedBy, user)) throw new UnauthorizedAccessException("Only the requester can cancel.");
            if (All[i].Status is not (ApprovalStatus.Pending or ApprovalStatus.Approved)) throw new InvalidOperationException($"This request is already {All[i].Status}.");
            All[i] = All[i] with { Status = ApprovalStatus.Cancelled };
            Save();
            alerts.Resolve($"approval:{id}");
            return All[i];
        }
    }

    /// <summary>Consumes an approval for this exact call. Returns an error message, or null when the call may run.</summary>
    public string? Consume(Guid id, string kind, string method, string path, string? query, string? body, string user)
    {
        lock (_gate)
        {
            ExpireLocked();
            var i = All.FindIndex(a => a.Id == id);
            if (i < 0) return "Approval not found.";
            var a = All[i];
            if (a.Status != ApprovalStatus.Approved) return $"This request is {a.Status}, not approved.";
            if (!SameUser(a.RequestedBy, user)) return "This approval belongs to another user.";
            if (a.Kind != kind || !a.Method.Equals(method, StringComparison.OrdinalIgnoreCase) || !a.Path.Equals(path, StringComparison.OrdinalIgnoreCase)
                || (a.Query ?? "") != (string.IsNullOrEmpty(query) ? "" : query) || a.BodyHash != Hash(body))
                return "The request differs from what was approved.";
            All[i] = a with { Status = ApprovalStatus.Used, UsedUtc = clock.GetUtcNow() };
            Save();
            return null;
        }
    }

    /// <summary>Marks approvals approved outside the HTTP replay (just-in-time elevation is carried out by the server itself).</summary>
    public void MarkUsed(Guid id)
    {
        lock (_gate)
        {
            var i = All.FindIndex(a => a.Id == id);
            if (i < 0) return;
            All[i] = All[i] with { Status = ApprovalStatus.Used, UsedUtc = clock.GetUtcNow() };
            Save();
        }
    }

    private void ExpireLocked()
    {
        var s = Settings();
        var now = clock.GetUtcNow();
        var changed = false;
        for (var i = 0; i < All.Count; i++)
        {
            var a = All[i];
            var expired = a.Status == ApprovalStatus.Pending && now - a.RequestedUtc > TimeSpan.FromHours(s.PendingHours)
                          || a.Status == ApprovalStatus.Approved && a.DecidedUtc is { } d && now - d > TimeSpan.FromMinutes(s.ExecuteWindowMinutes);
            if (!expired) continue;
            if (a.Status == ApprovalStatus.Pending) alerts.Resolve($"approval:{a.Id}");
            All[i] = a with { Status = ApprovalStatus.Expired };
            changed = true;
        }
        if (changed) Save();
    }

    public static bool SameUser(string a, string b) => Bare(a).Equals(Bare(b), StringComparison.OrdinalIgnoreCase);

    /// <summary>"CONTOSO\ahmed" / "ahmed@contoso.local" → "ahmed".</summary>
    public static string Bare(string user)
    {
        var u = user.Trim();
        var slash = u.LastIndexOf('\\');
        if (slash >= 0) u = u[(slash + 1)..];
        var at = u.IndexOf('@');
        return at > 0 ? u[..at] : u;
    }
}
