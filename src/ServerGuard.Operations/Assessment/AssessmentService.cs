using System.Runtime.Versioning;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Operations.BitLocker;
using ServerGuard.Operations.Laps;
using ServerGuard.Operations.Resilience;
using ServerGuard.Operations.Updates;

namespace ServerGuard.Operations.Assessment;

public sealed record UserFact(
    string Sam, string Dn, bool Enabled, DateTimeOffset? LastLogon, DateTimeOffset? PasswordLastSet, DateTimeOffset? Created, bool PasswordNeverExpires,
    bool PasswordNotRequired, bool NoPreAuth, bool ReversibleEncryption, bool HasSpn, bool AdminCount, bool TrustedForDelegation, string? Sid);

public sealed record ComputerFact(string Name, string Dn, bool Enabled, DateTimeOffset? LastLogon, DateTimeOffset? Created, bool TrustedForDelegation, bool IsDc);

public sealed record PasswordPolicyFact(int MinLength, int LockoutThreshold, bool Complexity);

/// <param name="Privileged">DNs of users in Domain Admins, Enterprise Admins, Schema Admins or Administrators (recursive).</param>
public sealed record AssessmentInput(
    IReadOnlyList<UserFact> Users, IReadOnlyList<ComputerFact> Computers, IReadOnlyList<string> DomainAdmins, IReadOnlySet<string> Privileged,
    int SchemaAdmins, int ProtectedUsers, PasswordPolicyFact? Policy, IReadOnlyList<string> DcWarnings, bool LapsEnabled, int LapsManaged, int LapsTotal,
    int BitLockerReporting, int BitLockerProtected, int UpdatesStale);

public sealed record FindingItem(string Name, string Dn, string? Detail = null);

/// <param name="Severity">critical, high, medium, low.</param>
/// <param name="Fix">One-click fix ID, when there is a safe one.</param>
public sealed record Finding(string Id, string Severity, int Penalty, int Count, IReadOnlyList<FindingItem> Items, string? Fix);

public sealed record ScorePoint(DateTimeOffset At, int Score);

public sealed record AssessmentReport(
    DateTimeOffset At, int Score, string Grade, IReadOnlyList<Finding> Findings, IReadOnlyList<string> Passed, int Users, int Computers, string? Error,
    IReadOnlyList<ScorePoint>? History = null);

public sealed record FixRequest(string Fix, IReadOnlyList<string>? Dns);

public sealed record FixFailure(string Item, string Error);

public sealed record FixResult(IReadOnlyList<string> Done, IReadOnlyList<FixFailure> Failed);

/// <summary>
/// Periodic Active Directory security check (PingCastle-style, plain language): stale and risky accounts, dangerous
/// settings that attackers use (AS-REP roasting, Kerberoasting, unconstrained delegation), too many admins, weak password
/// policy, one domain controller, LAPS/BitLocker coverage and computers behind on updates. Gives a 0-100 score and a
/// one-click fix where the fix is safe.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AssessmentService(
    IPowerShellExecutor ps, LapsService laps, DcHealthService dcs, BitLockerService bitlocker, UpdatesService updates, AlertService alerts, TimeProvider clock)
{
    public const int StaleDays = 90;
    private const string Ad = "ActiveDirectory";
    private const int MaxItems = 100;

    private sealed class State
    {
        public AssessmentReport? Latest { get; set; }
        public List<ScorePoint> History { get; set; } = [];
    }

    private readonly string _file = JsonFile.PathOf("operations", "assessment.json");
    private readonly SemaphoreSlim _run = new(1, 1);

    private State Load() => JsonFile.Load<State>(_file) ?? new State();

    public AssessmentReport? Latest()
    {
        var s = Load();
        return s.Latest is null ? null : s.Latest with { History = s.History };
    }

    // ---------------- the checks (pure, unit-tested) ----------------

    public static readonly string[] AllChecks =
    [
        "unconstrained-delegation", "asrep", "kerberoast-admin", "kerberoast", "reversible-encryption", "pwd-not-required", "guest-enabled",
        "too-many-admins", "schema-admins", "admin-pwd-never-expires", "admin-pwd-old", "builtin-admin-used", "protected-users-empty",
        "policy-complexity", "policy-lockout", "policy-min-length", "single-dc", "single-gc", "replication", "laps-off", "laps-coverage",
        "bitlocker-coverage", "updates-stale", "stale-users", "stale-computers", "pwd-never-expires", "krbtgt-old",
    ];

    public static AssessmentReport Evaluate(AssessmentInput i, DateTimeOffset now)
    {
        var findings = new List<Finding>();
        bool Old(DateTimeOffset? d, int days) => d is null || now - d.Value > TimeSpan.FromDays(days);
        bool OlderThan(DateTimeOffset? d, int days) => d is not null && now - d.Value > TimeSpan.FromDays(days);
        void Add(string id, string severity, int penalty, IEnumerable<FindingItem> items, string? fix = null)
        {
            var list = items.ToList();
            if (list.Count > 0) findings.Add(new Finding(id, severity, penalty, list.Count, list.Take(MaxItems).ToList(), fix));
        }
        void Flag(string id, string severity, int penalty, bool when, string? detail = null)
        {
            if (when) findings.Add(new Finding(id, severity, penalty, 1, detail is null ? [] : [new FindingItem(detail, "", null)], null));
        }
        static FindingItem U(UserFact u, string? detail = null) => new(u.Sam, u.Dn, detail);

        var enabled = i.Users.Where(u => u.Enabled && !u.Sam.Equals("krbtgt", StringComparison.OrdinalIgnoreCase)).ToList();
        bool IsPrivileged(UserFact u) => i.Privileged.Contains(u.Dn);
        static bool Rid(UserFact u, string rid) => u.Sid?.EndsWith("-" + rid, StringComparison.Ordinal) == true;

        // Critical: ways in that attackers look for first.
        Add("unconstrained-delegation", "critical", 15,
            i.Computers.Where(c => c.Enabled && c.TrustedForDelegation && !c.IsDc).Select(c => new FindingItem(c.Name, c.Dn))
                .Concat(enabled.Where(u => u.TrustedForDelegation).Select(u => U(u))));
        Add("asrep", "critical", 10, enabled.Where(u => u.NoPreAuth).Select(u => U(u)), "require-preauth");
        Add("kerberoast-admin", "critical", 15, enabled.Where(u => u.HasSpn && (u.AdminCount || IsPrivileged(u))).Select(u => U(u)));
        Add("kerberoast", "medium", 5, enabled.Where(u => u.HasSpn && !u.AdminCount && !IsPrivileged(u)).Select(u => U(u)));
        Add("reversible-encryption", "high", 10, enabled.Where(u => u.ReversibleEncryption).Select(u => U(u)));
        Add("pwd-not-required", "high", 8, enabled.Where(u => u.PasswordNotRequired).Select(u => U(u)), "require-password");
        Add("guest-enabled", "high", 8, enabled.Where(u => Rid(u, "501")).Select(u => U(u)), "disable-guest");

        // Administrators.
        if (i.DomainAdmins.Count > 5) Add("too-many-admins", "high", 8, i.DomainAdmins.Select(dn => new FindingItem(NameOf(dn), dn)));
        Flag("schema-admins", "medium", 4, i.SchemaAdmins > 0, i.SchemaAdmins.ToString());
        var admins = enabled.Where(IsPrivileged).ToList();
        Add("admin-pwd-never-expires", "high", 8, admins.Where(u => u.PasswordNeverExpires && !u.HasSpn).Select(u => U(u)));
        Add("admin-pwd-old", "medium", 6, admins.Where(u => OlderThan(u.PasswordLastSet, 365)).Select(u => U(u, u.PasswordLastSet?.ToString("yyyy-MM-dd"))));
        Add("builtin-admin-used", "low", 3, enabled.Where(u => Rid(u, "500") && !Old(u.LastLogon, 30)).Select(u => U(u, u.LastLogon?.ToString("yyyy-MM-dd"))));
        Flag("protected-users-empty", "low", 3, i.ProtectedUsers == 0 && admins.Count > 0);

        // Password policy.
        if (i.Policy is { } p)
        {
            Flag("policy-complexity", "high", 8, !p.Complexity);
            Flag("policy-lockout", "high", 8, p.LockoutThreshold == 0);
            Flag("policy-min-length", "medium", 6, p.MinLength < 12, p.MinLength.ToString());
        }

        // Domain controllers.
        Flag("single-dc", "high", 8, i.DcWarnings.Contains("single-dc"));
        Flag("single-gc", "medium", 4, i.DcWarnings.Contains("single-gc") && !i.DcWarnings.Contains("single-dc"));
        Flag("replication", "critical", 10, i.DcWarnings.Contains("replication"));

        // Computers.
        Flag("laps-off", "high", 8, !i.LapsEnabled && i.LapsTotal > 0);
        Flag("laps-coverage", "medium", 5, i.LapsEnabled && i.LapsTotal > 0 && i.LapsManaged * 10 < i.LapsTotal * 9, $"{i.LapsManaged}/{i.LapsTotal}");
        Flag("bitlocker-coverage", "medium", 6, i.BitLockerReporting > 0 && i.BitLockerProtected * 10 < i.BitLockerReporting * 9, $"{i.BitLockerProtected}/{i.BitLockerReporting}");
        Flag("updates-stale", "medium", 5, i.UpdatesStale > 0, i.UpdatesStale.ToString());

        // Hygiene.
        Add("stale-users", "medium", 5, enabled.Where(u => !Rid(u, "500") && !Rid(u, "501") && Old(u.LastLogon, StaleDays) && OlderThan(u.Created, StaleDays))
            .Select(u => U(u, u.LastLogon?.ToString("yyyy-MM-dd") ?? "never")), "disable-stale-users");
        Add("stale-computers", "low", 3, i.Computers.Where(c => c.Enabled && !c.IsDc && Old(c.LastLogon, StaleDays) && OlderThan(c.Created, StaleDays))
            .Select(c => new FindingItem(c.Name, c.Dn, c.LastLogon?.ToString("yyyy-MM-dd") ?? "never")), "disable-stale-computers");
        Add("pwd-never-expires", "medium", 5, enabled.Where(u => u.PasswordNeverExpires && !u.HasSpn && !IsPrivileged(u)).Select(u => U(u)));
        var krbtgt = i.Users.FirstOrDefault(u => u.Sam.Equals("krbtgt", StringComparison.OrdinalIgnoreCase));
        Flag("krbtgt-old", "medium", 6, krbtgt is not null && OlderThan(krbtgt.PasswordLastSet, 180), krbtgt?.PasswordLastSet?.ToString("yyyy-MM-dd"));

        var score = Math.Max(0, 100 - findings.Sum(f => f.Penalty));
        var order = new[] { "critical", "high", "medium", "low" };
        findings = findings.OrderBy(f => Array.IndexOf(order, f.Severity)).ThenByDescending(f => f.Penalty).ToList();
        var passed = AllChecks.Where(c => findings.All(f => f.Id != c)).ToList();
        return new AssessmentReport(now, score, Grade(score), findings, passed, enabled.Count, i.Computers.Count(c => c.Enabled), null);
    }

    public static string Grade(int score) => score switch { >= 90 => "A", >= 80 => "B", >= 70 => "C", >= 60 => "D", _ => "F" };

    private static string NameOf(string dn) => dn.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? dn[3..].Split(',')[0] : dn;

    // ---------------- reading AD ----------------

    private static readonly string[] UserProps =
    [
        "LastLogonDate", "PasswordLastSet", "whenCreated", "PasswordNeverExpires", "PasswordNotRequired", "DoesNotRequirePreAuth",
        "AllowReversiblePasswordEncryption", "ServicePrincipalName", "adminCount", "TrustedForDelegation",
    ];

    private async Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> QueryAsync(PsCommand cmd, CancellationToken ct)
    {
        var r = await ps.InvokeAsync(cmd.WithTimeout(TimeSpan.FromMinutes(5)), ct);
        r.EnsureSuccess();
        return r.Objects;
    }

    private async Task<IReadOnlyList<string>> MembersAsync(string identity, bool recursive, CancellationToken ct)
    {
        var cmd = PsCommand.Of("Get-ADGroupMember").FromModule(Ad).With("Identity", identity);
        if (recursive) cmd = cmd.Switch("Recursive");
        var r = await ps.InvokeAsync(cmd, ct);
        return r.Success ? r.Objects.Where(o => o.Str("objectClass") is null or "user").Select(o => o.Req("DistinguishedName")).Where(d => d.Length > 0).ToList() : [];
    }

    private async Task<AssessmentInput> GatherAsync(CancellationToken ct)
    {
        var domain = (await QueryAsync(PsCommand.Of("Get-ADDomain").FromModule(Ad), ct)).FirstOrDefault() ?? throw new InvalidOperationException("Cannot read the domain.");
        var sid = domain.Str("DomainSID") ?? throw new InvalidOperationException("Cannot read the domain SID.");
        var users = (await QueryAsync(PsCommand.Of("Get-ADUser").FromModule(Ad).With("Filter", "*").With("Properties", UserProps), ct))
            .Select(o => new UserFact(o.Req("SamAccountName"), o.Req("DistinguishedName"), o.Bool("Enabled"), o.Date("LastLogonDate"), o.Date("PasswordLastSet"),
                o.Date("whenCreated"), o.Bool("PasswordNeverExpires"), o.Bool("PasswordNotRequired"), o.Bool("DoesNotRequirePreAuth"),
                o.Bool("AllowReversiblePasswordEncryption"), o.List("ServicePrincipalName").Count > 0, o.Int("adminCount") == 1, o.Bool("TrustedForDelegation"),
                o.Str("SID"))).ToList();
        var computers = (await QueryAsync(PsCommand.Of("Get-ADComputer").FromModule(Ad).With("Filter", "*")
                .With("Properties", new[] { "LastLogonDate", "whenCreated", "TrustedForDelegation", "PrimaryGroupID" }), ct))
            .Select(o => new ComputerFact(o.Req("Name"), o.Req("DistinguishedName"), o.Bool("Enabled"), o.Date("LastLogonDate"), o.Date("whenCreated"),
                o.Bool("TrustedForDelegation"), o.Int("PrimaryGroupID") is 516 or 521)).ToList();
        var domainAdmins = await MembersAsync($"{sid}-512", true, ct);
        var privileged = new HashSet<string>(domainAdmins, StringComparer.OrdinalIgnoreCase);
        foreach (var g in new[] { $"{sid}-519", $"{sid}-518", "S-1-5-32-544" }) privileged.UnionWith(await MembersAsync(g, true, ct));
        var schema = (await MembersAsync($"{sid}-518", false, ct)).Count;
        var protectedUsers = (await MembersAsync($"{sid}-525", false, ct)).Count;
        PasswordPolicyFact? policy = null;
        var pol = await ps.InvokeAsync(PsCommand.Of("Get-ADDefaultDomainPasswordPolicy").FromModule(Ad), ct);
        if (pol.Success && pol.Objects.FirstOrDefault() is { } po)
            policy = new PasswordPolicyFact(po.Int("MinPasswordLength") ?? 0, po.Int("LockoutThreshold") ?? 0, po.Bool("ComplexityEnabled"));
        var dc = await dcs.HealthAsync(ct);
        var lapsStatus = await laps.StatusAsync(ct);
        var (blReporting, blProtected) = bitlocker.Coverage();
        return new AssessmentInput(users, computers, domainAdmins, privileged, schema, protectedUsers, policy, dc.Error is null ? dc.Warnings : [],
            lapsStatus.Enabled, lapsStatus.Managed, lapsStatus.Computers, blReporting, blProtected, updates.Overview().Stale);
    }

    public async Task<AssessmentReport> RunAsync(CancellationToken ct)
    {
        await _run.WaitAsync(ct);
        try
        {
            var now = clock.GetUtcNow();
            AssessmentReport report;
            try { report = Evaluate(await GatherAsync(ct), now); }
            catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException)
            {
                report = new AssessmentReport(now, 0, "?", [], [], 0, 0, ex.Message);
            }
            var s = Load();
            var previous = s.Latest;
            s.Latest = report;
            if (report.Error is null)
            {
                s.History.Add(new ScorePoint(now, report.Score));
                if (s.History.Count > 180) s.History.RemoveRange(0, s.History.Count - 180);
                RaiseAlerts(report, previous);
            }
            JsonFile.Save(_file, s);
            return report with { History = s.History };
        }
        finally { _run.Release(); }
    }

    private void RaiseAlerts(AssessmentReport report, AssessmentReport? previous)
    {
        var critical = report.Findings.Where(f => f.Severity == "critical").ToList();
        if (critical.Count > 0)
            alerts.Raise("assessment-critical", Severity.Critical, "security", $"AD security check: {critical.Count} critical finding(s), score {report.Score}",
                string.Join("; ", critical.Select(f => $"{f.Id} ({f.Count})")), "assessment");
        else alerts.Resolve("assessment-critical");
        if (previous is { Error: null } && previous.Score - report.Score >= 10)
            alerts.Raise("assessment-drop", Severity.Warning, "security", $"AD security score dropped from {previous.Score} to {report.Score}",
                string.Join("; ", report.Findings.Where(f => previous.Findings.All(p => p.Id != f.Id)).Select(f => f.Id)), "assessment");
        else alerts.Resolve("assessment-drop");
    }

    // ---------------- one-click fixes ----------------

    /// <summary>Fix ID → finding it applies to and the change made to each listed object.</summary>
    public static readonly IReadOnlyDictionary<string, (string Finding, Func<string, PsCommand> Command)> Fixes = new Dictionary<string, (string, Func<string, PsCommand>)>
    {
        ["disable-stale-users"] = ("stale-users", dn => PsCommand.Of("Disable-ADAccount").FromModule(Ad).With("Identity", dn)),
        ["disable-stale-computers"] = ("stale-computers", dn => PsCommand.Of("Disable-ADAccount").FromModule(Ad).With("Identity", dn)),
        ["disable-guest"] = ("guest-enabled", dn => PsCommand.Of("Disable-ADAccount").FromModule(Ad).With("Identity", dn)),
        ["require-preauth"] = ("asrep", dn => PsCommand.Of("Set-ADAccountControl").FromModule(Ad).With("Identity", dn).With("DoesNotRequirePreAuth", false)),
        ["require-password"] = ("pwd-not-required", dn => PsCommand.Of("Set-ADAccountControl").FromModule(Ad).With("Identity", dn).With("PasswordNotRequired", false)),
    };

    /// <summary>Applies a fix to objects of the latest report only (never to anything else the caller sends).</summary>
    public async Task<FixResult> FixAsync(FixRequest req, CancellationToken ct)
    {
        if (!Fixes.TryGetValue(req.Fix ?? "", out var fix)) throw new ArgumentException("Unknown fix.");
        var finding = Load().Latest?.Findings.FirstOrDefault(f => f.Id == fix.Finding) ?? throw new InvalidOperationException("Nothing to fix: run the check again.");
        var wanted = req.Dns is { Count: > 0 } d ? new HashSet<string>(d, StringComparer.OrdinalIgnoreCase) : null;
        var targets = finding.Items.Where(x => x.Dn.Length > 0 && (wanted is null || wanted.Contains(x.Dn))).ToList();
        if (targets.Count == 0) throw new ArgumentException("None of the chosen objects is in the latest report.");
        var done = new List<string>();
        var failed = new List<FixFailure>();
        foreach (var t in targets)
        {
            var r = await ps.InvokeAsync(fix.Command(t.Dn), ct);
            if (r.Success) done.Add(t.Name);
            else failed.Add(new FixFailure(t.Name, string.Join(" ", r.Errors)));
        }
        return new FixResult(done, failed);
    }
}

/// <summary>Runs the AD security check once a day (first run 10 minutes after start).</summary>
[SupportedOSPlatform("windows")]
public sealed class AssessmentScheduler(AssessmentService assessment, TimeProvider clock, ILogger<AssessmentScheduler> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromMinutes(10), stoppingToken); } catch (OperationCanceledException) { return; }
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (assessment.Latest() is not { } last || clock.GetUtcNow() - last.At > TimeSpan.FromHours(23))
                {
                    var r = await assessment.RunAsync(stoppingToken);
                    if (r.Error is null) logger.LogInformation("AD security check: score {Score} ({Grade}), {Count} finding(s)", r.Score, r.Grade, r.Findings.Count);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "AD security check failed"); }
            try { await Task.Delay(TimeSpan.FromHours(1), stoppingToken); } catch (OperationCanceledException) { break; }
        }
    }
}
