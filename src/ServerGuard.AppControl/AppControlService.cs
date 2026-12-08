using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using ServerGuard.Core.AppControl;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.AppControl;

/// <param name="Mode">off / audit / enforce for the computers in scope.</param>
/// <param name="EnforceOnly">Pilot: with Mode = enforce and this list not empty, only these computers block; the rest stay in audit.</param>
/// <param name="Excluded">Computers that never get the policy.</param>
/// <param name="IncludeServers">Servers and domain controllers are left out unless this is on.</param>
/// <param name="AllowProgramFiles">Allow everything installed under Program Files (admin-only folders).</param>
/// <param name="UseIsg">Also allow programs Microsoft's cloud reputation (Intelligent Security Graph) says are good.</param>
public sealed record AppControlSettings(
    string Mode = AppControlModes.Off, IReadOnlyList<string>? EnforceOnly = null, IReadOnlyList<string>? Excluded = null,
    bool IncludeServers = false, bool AllowProgramFiles = true, bool UseIsg = false)
{
    public IReadOnlyList<string> Pilot => EnforceOnly ?? [];
    public IReadOnlyList<string> Skip => Excluded ?? [];
}

public sealed record AppControlRuleRequest(string Kind, string Name, string? Publisher, string? Issuer, string? IssuerTbs, string? Sha256, string? Sha1, string? Path, string? Note);

/// <summary>Allow what an event shows: by publisher when the file is signed, otherwise by hash.</summary>
public sealed record AppControlFromEvent(string Key, string? Kind, string? Name);

/// <summary>Blocked / would-be-blocked program, grouped across computers.</summary>
public sealed record AppControlEventGroup(
    string Key, string FilePath, string? Publisher, string? Issuer, string? IssuerTbs, string? Sha256, string? Sha1, int Count, int Blocked,
    IReadOnlyList<string> Machines, IReadOnlyList<string> Users, DateTimeOffset FirstSeen, DateTimeOffset LastSeen, bool Allowed);

public sealed record AppControlDeviceRow(
    Guid AgentId, string Machine, bool Online, string? Os, bool IsServer, string Wanted, string? Applied, bool UpToDate, bool RebootNeeded,
    bool? Supported, string? Error, int Events, DateTimeOffset? ReportedUtc);

public sealed record AppControlPolicyInfo(Guid PolicyId, int Version, DateTimeOffset BuiltUtc, string BuiltBy, int Rules, string AuditSha256, string EnforceSha256);

public sealed record AppControlOverview(
    AppControlSettings Settings, AppControlPolicyInfo? Policy, string? BuildError, IReadOnlyList<AppControlRule> Rules,
    IReadOnlyList<AppControlDeviceRow> Devices, int InScope, int Audit, int Enforce, int Errors, int Pending, int EventGroups, bool TemplateFound);

/// <summary>
/// App Control for Business (WDAC) allow-listing for the agents: one ServerGuard base policy built from Microsoft's
/// Default Windows template + Program Files + the rules IT adds, sent to every computer in scope in audit or enforce mode,
/// and the would-be-blocked / blocked programs the agents report, grouped so IT can allow them with one click.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AppControlService(IPowerShellExecutor ps, AgentRegistry agents, AlertService alerts, TimeProvider clock)
{
    public const int MaxGroups = 3000;
    public const int MaxRules = 2000;

    public static string TemplatePath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        "schemas", "CodeIntegrity", "ExamplePolicies", "DefaultWindows_Enforced.xml");

    private sealed class State
    {
        public Guid PolicyId { get; set; } = Guid.NewGuid();
        public AppControlSettings Settings { get; set; } = new();
        public List<AppControlRule> Rules { get; set; } = [];
        public AppControlPolicyInfo? Policy { get; set; }
        public string? BuildError { get; set; }
        public Dictionary<string, Device> Devices { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, Group> Groups { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    public sealed class Device
    {
        public AgentAppControlReport? Report { get; set; }
        public DateTimeOffset? ReportedUtc { get; set; }
        public int Events { get; set; }
    }

    public sealed class Group
    {
        public string FilePath { get; set; } = "";
        public string? Publisher { get; set; }
        public string? Issuer { get; set; }
        public string? IssuerTbs { get; set; }
        public string? Sha256 { get; set; }
        public string? Sha1 { get; set; }
        public int Count { get; set; }
        public int Blocked { get; set; }
        public List<string> Machines { get; set; } = [];
        public List<string> Users { get; set; } = [];
        public DateTimeOffset FirstSeen { get; set; }
        public DateTimeOffset LastSeen { get; set; }
    }

    private readonly string _file = JsonFile.PathOf("appcontrol", "appcontrol.json");
    private readonly string _policyDir = Path.GetDirectoryName(JsonFile.PathOf("appcontrol", "x"))!;
    private readonly Lock _gate = new();
    private readonly SemaphoreSlim _build = new(1, 1);
    private State? _state;
    private State St => _state ??= Normalize(JsonFile.Load<State>(_file) ?? new State());
    private readonly Dictionary<string, string> _cip = new(StringComparer.Ordinal); // sha -> base64 (cache)

    private static State Normalize(State s)
    {
        s.Devices = new(s.Devices, StringComparer.OrdinalIgnoreCase);
        s.Groups = new(s.Groups, StringComparer.OrdinalIgnoreCase);
        return s;
    }

    private void Save() => JsonFile.Save(_file, St);

    public static bool IsServerOs(string? os) => os?.Contains("Server", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>The mode one computer should run (pure, unit-tested).</summary>
    public static string ModeFor(AppControlSettings s, string machine, string? os)
    {
        if (s.Mode == AppControlModes.Off) return AppControlModes.Off;
        if (s.Skip.Contains(machine, StringComparer.OrdinalIgnoreCase)) return AppControlModes.Off;
        if (IsServerOs(os) && !s.IncludeServers) return AppControlModes.Off;
        if (s.Mode == AppControlModes.Enforce && s.Pilot.Count > 0 && !s.Pilot.Contains(machine, StringComparer.OrdinalIgnoreCase)) return AppControlModes.Audit;
        return s.Mode;
    }

    /// <summary>Group key of an event: the file hash when known, else the path.</summary>
    public static string KeyOf(AppControlEvent e) => e.Sha256 is { Length: > 0 } h ? h.ToUpperInvariant() : e.FilePath.ToUpperInvariant();

    // ---------------- agent side ----------------

    public AgentAppControlOrders Orders(string machine, string? os)
    {
        lock (_gate)
        {
            var s = St;
            var mode = ModeFor(s.Settings, machine, os);
            if (mode == AppControlModes.Off || s.Policy is not { } p) return new AgentAppControlOrders(null, AppControlModes.Off, null, null, null);
            var sha = mode == AppControlModes.Enforce ? p.EnforceSha256 : p.AuditSha256;
            var cip = Cip(sha);
            return new AgentAppControlOrders(p.PolicyId.ToString(), mode, p.Version.ToString(System.Globalization.CultureInfo.InvariantCulture), cip is null ? null : sha, cip);
        }
    }

    private string? Cip(string sha)
    {
        if (_cip.TryGetValue(sha, out var b)) return b;
        var file = Path.Combine(_policyDir, sha + ".cip");
        if (!File.Exists(file)) return null;
        return _cip[sha] = Convert.ToBase64String(File.ReadAllBytes(file));
    }

    public void Accept(string machine, AgentAppControlReport report)
    {
        lock (_gate)
        {
            var s = St;
            var d = s.Devices.TryGetValue(machine, out var old) ? old : new Device();
            d.Report = report with { Events = [] };
            d.ReportedUtc = clock.GetUtcNow();
            d.Events += report.Events.Count;
            s.Devices[machine] = d;
            foreach (var e in report.Events.Take(1000)) AddEvent(s, machine, e);
            Trim(s);
            Save();
        }
        var key = "appcontrol:" + machine.ToUpperInvariant();
        if (report.Error is { } err) alerts.Raise(key, Severity.Warning, "security", $"App Control problem on {machine}", err, machine);
        else alerts.Resolve(key);
        var blocked = report.Events.Count(e => e.Enforced);
        if (blocked > 0)
            alerts.Raise($"appcontrol-block:{machine.ToUpperInvariant()}:{clock.GetUtcNow():yyyyMMdd}", Severity.Info, "security",
                $"App Control blocked {blocked} program(s) on {machine}", string.Join(", ", report.Events.Where(e => e.Enforced).Select(e => Path.GetFileName(e.FilePath)).Distinct().Take(5)), machine);
    }

    private static void AddEvent(State s, string machine, AppControlEvent e)
    {
        var k = KeyOf(e);
        if (!s.Groups.TryGetValue(k, out var g))
            s.Groups[k] = g = new Group { FilePath = e.FilePath, FirstSeen = e.At, LastSeen = e.At };
        g.Count++;
        if (e.Enforced) g.Blocked++;
        g.Publisher ??= e.Publisher; g.Issuer ??= e.Issuer; g.IssuerTbs ??= e.IssuerTbs; g.Sha256 ??= e.Sha256; g.Sha1 ??= e.Sha1;
        if (e.At < g.FirstSeen) g.FirstSeen = e.At;
        if (e.At > g.LastSeen) { g.LastSeen = e.At; g.FilePath = e.FilePath; }
        if (!g.Machines.Contains(machine, StringComparer.OrdinalIgnoreCase) && g.Machines.Count < 200) g.Machines.Add(machine);
        if (e.User is { Length: > 0 } u && !g.Users.Contains(u, StringComparer.OrdinalIgnoreCase) && g.Users.Count < 50) g.Users.Add(u);
    }

    private static void Trim(State s)
    {
        if (s.Groups.Count <= MaxGroups) return;
        foreach (var k in s.Groups.OrderBy(kv => kv.Value.LastSeen).Take(s.Groups.Count - MaxGroups).Select(kv => kv.Key).ToList()) s.Groups.Remove(k);
    }

    // ---------------- admin side ----------------

    public AppControlOverview Overview()
    {
        lock (_gate)
        {
            var s = St;
            var rows = agents.List().Select(a =>
            {
                var d = s.Devices.GetValueOrDefault(a.MachineName);
                var wanted = ModeFor(s.Settings, a.MachineName, a.Os);
                var r = d?.Report;
                var applied = r?.AppliedPolicyId is null ? AppControlModes.Off : r.Mode;
                var wantSha = s.Policy is null || wanted == AppControlModes.Off ? null : wanted == AppControlModes.Enforce ? s.Policy.EnforceSha256 : s.Policy.AuditSha256;
                var upToDate = r is not null && (wantSha is null ? r.AppliedPolicyId is null : string.Equals(r.AppliedSha256, wantSha, StringComparison.OrdinalIgnoreCase));
                return new AppControlDeviceRow(a.Id, a.MachineName, a.Online, a.Os, IsServerOs(a.Os), wanted, r is null ? null : applied, upToDate,
                    r?.RebootNeeded ?? false, r?.Supported, r?.Error, d?.Events ?? 0, d?.ReportedUtc);
            }).OrderBy(r => r.Machine, StringComparer.OrdinalIgnoreCase).ToList();
            return new AppControlOverview(s.Settings, s.Policy, s.BuildError, [.. s.Rules.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)], rows,
                rows.Count(r => r.Wanted != AppControlModes.Off), rows.Count(r => r.Applied == AppControlModes.Audit), rows.Count(r => r.Applied == AppControlModes.Enforce),
                rows.Count(r => r.Error is not null), rows.Count(r => !r.UpToDate), s.Groups.Count, File.Exists(TemplatePath));
        }
    }

    public IReadOnlyList<AppControlEventGroup> Events(string? filter, bool blockedOnly, int max = 500)
    {
        lock (_gate)
        {
            var s = St;
            IEnumerable<KeyValuePair<string, Group>> q = s.Groups;
            if (blockedOnly) q = q.Where(kv => kv.Value.Blocked > 0);
            if (!string.IsNullOrWhiteSpace(filter))
                q = q.Where(kv => kv.Value.FilePath.Contains(filter, StringComparison.OrdinalIgnoreCase) || kv.Value.Publisher?.Contains(filter, StringComparison.OrdinalIgnoreCase) == true
                    || kv.Value.Machines.Any(m => m.Contains(filter, StringComparison.OrdinalIgnoreCase)));
            return [.. q.OrderByDescending(kv => kv.Value.LastSeen).Take(Math.Clamp(max, 1, 2000)).Select(kv => ToRow(s, kv.Key, kv.Value))];
        }
    }

    private static AppControlEventGroup ToRow(State s, string key, Group g) =>
        new(key, g.FilePath, g.Publisher, g.Issuer, g.IssuerTbs, g.Sha256, g.Sha1, g.Count, g.Blocked, g.Machines, g.Users, g.FirstSeen, g.LastSeen, Covered(s.Rules, g));

    /// <summary>True when a rule already allows what this group shows (the next policy no longer reports it).</summary>
    private static bool Covered(IReadOnlyList<AppControlRule> rules, Group g) => rules.Any(r => r.Kind switch
    {
        AppControlRuleKinds.Publisher => string.Equals(r.IssuerTbs, g.IssuerTbs, StringComparison.OrdinalIgnoreCase) && string.Equals(r.Publisher, g.Publisher, StringComparison.OrdinalIgnoreCase),
        AppControlRuleKinds.Hash => g.Sha256 is not null && string.Equals(r.Sha256, g.Sha256, StringComparison.OrdinalIgnoreCase),
        _ => false,
    });

    public static void ValidateSettings(AppControlSettings s)
    {
        if (s.Mode is not (AppControlModes.Off or AppControlModes.Audit or AppControlModes.Enforce)) throw new ArgumentException("Mode must be off, audit or enforce.");
        if (s.Pilot.Count > 500 || s.Skip.Count > 2000) throw new ArgumentException("Too many computers in the lists.");
        if (s.Pilot.Concat(s.Skip).Any(m => string.IsNullOrWhiteSpace(m) || m.Length > 64 || m.Any(char.IsControl))) throw new ArgumentException("Invalid computer name.");
    }

    public async Task<AppControlSettings> SaveSettingsAsync(AppControlSettings req, string actor, CancellationToken ct)
    {
        ValidateSettings(req);
        var clean = req with
        {
            EnforceOnly = [.. req.Pilot.Select(m => m.Trim()).Distinct(StringComparer.OrdinalIgnoreCase)],
            Excluded = [.. req.Skip.Select(m => m.Trim()).Distinct(StringComparer.OrdinalIgnoreCase)],
        };
        bool rebuild;
        lock (_gate)
        {
            var old = St.Settings;
            if (clean.Mode == AppControlModes.Enforce && old.Mode == AppControlModes.Off)
                throw new ArgumentException("Run in audit mode first, allow what it reports, then switch to enforce.");
            rebuild = St.Policy is null || old.AllowProgramFiles != clean.AllowProgramFiles || old.UseIsg != clean.UseIsg;
            St.Settings = clean;
            Save();
        }
        if (rebuild && clean.Mode != AppControlModes.Off) await BuildAsync(actor, ct);
        return clean;
    }

    public async Task<AppControlRule> AddRuleAsync(AppControlRuleRequest req, string actor, CancellationToken ct)
    {
        static string? N(string? v) => string.IsNullOrWhiteSpace(v) ? null : v.Trim();
        var rule = new AppControlRule(Guid.NewGuid(), req.Kind?.Trim().ToLowerInvariant() ?? "", req.Name?.Trim() ?? "", N(req.Publisher), N(req.Issuer), N(req.IssuerTbs),
            N(req.Sha256)?.ToUpperInvariant(), N(req.Sha1)?.ToUpperInvariant(), N(req.Path), actor, clock.GetUtcNow(), N(req.Note));
        AppControlPolicyBuilder.Validate(rule);
        lock (_gate)
        {
            if (St.Rules.Count >= MaxRules) throw new ArgumentException($"At most {MaxRules} rules.");
            if (St.Rules.Any(r => Same(r, rule))) throw new ArgumentException("This program is already allowed.");
            St.Rules.Add(rule);
            Save();
        }
        await BuildAsync(actor, ct);
        return rule;
    }

    private static bool Same(AppControlRule a, AppControlRule b) => a.Kind == b.Kind && a.Kind switch
    {
        AppControlRuleKinds.Publisher => string.Equals(a.IssuerTbs, b.IssuerTbs, StringComparison.OrdinalIgnoreCase) && string.Equals(a.Publisher, b.Publisher, StringComparison.OrdinalIgnoreCase),
        AppControlRuleKinds.Hash => string.Equals(a.Sha256, b.Sha256, StringComparison.OrdinalIgnoreCase) && string.Equals(a.Sha1, b.Sha1, StringComparison.OrdinalIgnoreCase),
        _ => string.Equals(a.Path, b.Path, StringComparison.OrdinalIgnoreCase),
    };

    /// <summary>The rule an event group suggests: publisher when signed (survives updates), else the file hash.</summary>
    public AppControlRuleRequest SuggestFromEvent(AppControlFromEvent req)
    {
        lock (_gate)
        {
            if (!St.Groups.TryGetValue(req.Key, out var g)) throw new KeyNotFoundException("That event is no longer in the list.");
            var signed = g.IssuerTbs is not null && g.Publisher is not null;
            var kind = req.Kind ?? (signed ? AppControlRuleKinds.Publisher : AppControlRuleKinds.Hash);
            var file = Path.GetFileName(g.FilePath);
            return kind == AppControlRuleKinds.Publisher
                ? new AppControlRuleRequest(kind, req.Name ?? g.Publisher ?? file, g.Publisher, g.Issuer, g.IssuerTbs, null, null, null, $"from {file}")
                : new AppControlRuleRequest(AppControlRuleKinds.Hash, req.Name ?? file, null, null, null, g.Sha256, g.Sha1, null, g.FilePath);
        }
    }

    public async Task<bool> DeleteRuleAsync(Guid id, string actor, CancellationToken ct)
    {
        lock (_gate)
        {
            if (St.Rules.RemoveAll(r => r.Id == id) == 0) return false;
            Save();
        }
        await BuildAsync(actor, ct);
        return true;
    }

    public void ClearEvents()
    {
        lock (_gate) { St.Groups.Clear(); Save(); }
    }

    /// <summary>Builds both binaries (audit and enforce) from the template and the rules; agents pick them up within minutes.</summary>
    public async Task<AppControlPolicyInfo> BuildAsync(string actor, CancellationToken ct)
    {
        await _build.WaitAsync(ct);
        try
        {
            if (!File.Exists(TemplatePath)) throw Fail($"The Microsoft template policy was not found ({TemplatePath}). Build the policy on Windows Server 2019 / Windows 10 1903 or later.");
            var template = await File.ReadAllTextAsync(TemplatePath, ct);
            Guid id; int version; List<AppControlRule> rules; AppControlSettings settings;
            lock (_gate) { id = St.PolicyId; version = (St.Policy?.Version ?? 0) + 1; rules = [.. St.Rules]; settings = St.Settings; }

            var audit = await CompileAsync(AppControlPolicyBuilder.Build(template, new(id, version, true, settings.AllowProgramFiles, settings.UseIsg), rules), ct);
            var enforce = await CompileAsync(AppControlPolicyBuilder.Build(template, new(id, version, false, settings.AllowProgramFiles, settings.UseIsg), rules), ct);
            var info = new AppControlPolicyInfo(id, version, clock.GetUtcNow(), actor, rules.Count, audit, enforce);
            lock (_gate)
            {
                var old = St.Policy;
                St.Policy = info;
                St.BuildError = null;
                Save();
                foreach (var f in Directory.EnumerateFiles(_policyDir, "*.cip"))
                    if (Path.GetFileNameWithoutExtension(f) is var n && n != audit && n != enforce && n != old?.AuditSha256 && n != old?.EnforceSha256)
                        try { File.Delete(f); } catch (IOException) { }
            }
            alerts.Resolve("appcontrol:build");
            return info;
        }
        finally { _build.Release(); }
    }

    private InvalidOperationException Fail(string message)
    {
        lock (_gate) { St.BuildError = message; Save(); }
        alerts.Raise("appcontrol:build", Severity.Warning, "security", "App Control policy could not be built", message);
        return new InvalidOperationException(message);
    }

    /// <summary>XML -> .cip with ConvertFrom-CIPolicy (ConfigCI, Windows PowerShell); returns the SHA-256 the file is stored under.</summary>
    private async Task<string> CompileAsync(string xml, CancellationToken ct)
    {
        Directory.CreateDirectory(_policyDir);
        var work = Path.Combine(_policyDir, "build-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        try
        {
            var xmlPath = Path.Combine(work, "policy.xml");
            var binPath = Path.Combine(work, "policy.cip");
            await File.WriteAllTextAsync(xmlPath, xml, new UTF8Encoding(false), ct);
            var r = await ps.InvokeAsync(PsCommand.Of("ConvertFrom-CIPolicy").FromModule("ConfigCI").InWindowsPowerShell()
                .With("XmlFilePath", xmlPath).With("BinaryFilePath", binPath), ct);
            if (!r.Success || !File.Exists(binPath))
                throw Fail("ConvertFrom-CIPolicy failed: " + (r.Errors.Count > 0 ? string.Join(" ", r.Errors) : "no output file"));
            var bytes = await File.ReadAllBytesAsync(binPath, ct);
            var sha = Convert.ToHexString(SHA256.HashData(bytes));
            var target = Path.Combine(_policyDir, sha + ".cip");
            if (!File.Exists(target)) File.Move(binPath, target);
            lock (_gate) _cip[sha] = Convert.ToBase64String(bytes);
            return sha;
        }
        finally
        {
            try { Directory.Delete(work, true); } catch (IOException) { }
        }
    }
}
