using System.Runtime.Versioning;
using ServerGuard.Core.Security;
using ServerGuard.Core.Telemetry;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Security;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Telemetry;

/// <param name="Enabled">Install Sysmon on the computers in scope.</param>
/// <param name="Only">Pilot: when not empty, only these computers.</param>
/// <param name="Excluded">Computers ServerGuard never touches (it removes the Sysmon it installed there).</param>
/// <param name="IncludeServers">Servers and domain controllers too (on by default: they matter most).</param>
/// <param name="TakeOver">Manage a Sysmon that was installed before ServerGuard (its configuration is replaced).</param>
/// <param name="ForwardToWazuh">Make the Wazuh agent collect the Sysmon log wherever the Wazuh agent is installed.</param>
/// <param name="Detect">Run the detection rules on the computers and alert.</param>
/// <param name="CustomConfig">Own Sysmon XML instead of the ServerGuard baseline (null = baseline).</param>
/// <param name="AllowLsass">Extra programs (file name or full path) allowed to read lsass memory.</param>
/// <param name="MutedRules">Rules that are still recorded but do not raise alerts.</param>
/// <param name="WazuhManager">Wazuh manager address, used for the Wazuh agent install arguments shown on the page.</param>
public sealed record SysmonSettings(
    bool Enabled = false, IReadOnlyList<string>? Only = null, IReadOnlyList<string>? Excluded = null, bool IncludeServers = true,
    bool TakeOver = false, bool ForwardToWazuh = true, bool Detect = true, string? CustomConfig = null,
    IReadOnlyList<string>? AllowLsass = null, IReadOnlyList<string>? MutedRules = null, string? WazuhManager = null)
{
    public IReadOnlyList<string> Pilot => Only ?? [];
    public IReadOnlyList<string> Skip => Excluded ?? [];
    public IReadOnlyList<string> Allow => AllowLsass ?? [];
    public IReadOnlyList<string> Muted => MutedRules ?? [];
}

public sealed record SysmonDeviceRow(
    Guid AgentId, string Machine, bool Online, string? Os, bool Wanted, AgentSysmonReport? Report, bool UpToDate, int Hits, DateTimeOffset? ReportedUtc);

public sealed record StoredHit(string Machine, SysmonHit Hit);

public sealed record RuleCount(string Rule, string Severity, int Count, int Machines, DateTimeOffset Last);

public sealed record SysmonOverview(
    SysmonSettings Settings, SysmonBinary? Binary, string ConfigSha256, bool CustomConfig, IReadOnlyList<string> ConfigMissing,
    IReadOnlyList<SysmonDeviceRow> Devices, IReadOnlyList<StoredHit> Hits, IReadOnlyList<RuleCount> Rules,
    int InScope, int Installed, int Running, int Outdated, int Errors, int WazuhInstalled, int WazuhForwarding);

/// <summary>
/// Sysmon on every computer (installed and configured by the agents), detection rules on its log with alerts, and the
/// Sysmon log handed to the Wazuh agent for the SIEM. ServerGuard's own alerts reach Wazuh through the syslog setting.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class TelemetryService(AgentRegistry agents, SysmonBinaryStore binary, AlertService alerts, DetectionStore detections, TimeProvider clock)
{
    public const int MaxHits = 2000;

    private sealed class State
    {
        public SysmonSettings Settings { get; set; } = new();
        public Dictionary<string, Device> Devices { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public List<StoredHit> Hits { get; set; } = [];
    }

    public sealed class Device
    {
        public AgentSysmonReport? Report { get; set; }
        public DateTimeOffset? ReportedUtc { get; set; }
        public int Hits { get; set; }
    }

    private readonly string _file = JsonFile.PathOf("telemetry", "telemetry.json");
    private readonly Lock _gate = new();
    private State? _state;
    private State St => _state ??= Normalize(JsonFile.Load<State>(_file) ?? new State());

    private static State Normalize(State s)
    {
        s.Devices = new(s.Devices, StringComparer.OrdinalIgnoreCase);
        return s;
    }

    private void Save() => JsonFile.Save(_file, St);

    private static bool In(IReadOnlyList<string> list, string machine) => list.Contains(machine, StringComparer.OrdinalIgnoreCase);
    public static bool IsServerOs(string? os) => os?.Contains("Server", StringComparison.OrdinalIgnoreCase) == true;

    public static string ConfigOf(SysmonSettings s) => s.CustomConfig ?? SysmonConfigs.Baseline;

    /// <summary>Whether one computer should run Sysmon (pure, unit-tested).</summary>
    public static bool Wanted(SysmonSettings s, string machine, string? os) =>
        s.Enabled && !In(s.Skip, machine) && (s.Pilot.Count == 0 || In(s.Pilot, machine)) && (s.IncludeServers || !IsServerOs(os));

    public static AgentSysmonOrders OrdersFor(SysmonSettings s, SysmonBinary? bin, string machine, string? os) =>
        new(Wanted(s, machine, os), bin?.Sha256, bin?.Version, SysmonConfigs.Sha256(ConfigOf(s)), s.TakeOver, s.ForwardToWazuh, s.Detect, s.Allow);

    /// <summary>The agent did what it was told (pure, unit-tested).</summary>
    public static bool Matches(AgentSysmonOrders want, AgentSysmonReport? r)
    {
        if (r is null) return false;
        if (!want.Managed) return !r.InstalledByServerGuard;
        return r.Installed && r.Running && r.ConfigSha256 == want.ConfigSha256 && !SysmonOlder(r.Version, want.BinaryVersion);
    }

    public static bool SysmonOlder(string? installed, string? wanted) =>
        Version.TryParse(installed?.Split(' ')[0], out var a) && Version.TryParse(wanted?.Split(' ')[0], out var b) && a < b;

    // ---------------- agent side ----------------

    public AgentSysmonOrders Orders(string machine, string? os)
    {
        lock (_gate) return OrdersFor(St.Settings, binary.Current, machine, os);
    }

    public string Config()
    {
        lock (_gate) return ConfigOf(St.Settings);
    }

    public void Accept(string machine, AgentSysmonReport report)
    {
        List<SysmonHit> hits;
        IReadOnlyList<string> muted;
        lock (_gate)
        {
            var s = St;
            var d = s.Devices.TryGetValue(machine, out var old) ? old : new Device();
            d.Report = report with { Hits = [] };
            d.ReportedUtc = clock.GetUtcNow();
            hits = [.. report.Hits.Take(500)];
            d.Hits += hits.Count;
            s.Devices[machine] = d;
            s.Hits.AddRange(hits.Select(h => new StoredHit(machine, h)));
            if (s.Hits.Count > MaxHits) s.Hits.RemoveRange(0, s.Hits.Count - MaxHits);
            muted = s.Settings.Muted;
            Save();
        }
        var key = "sysmon:" + machine.ToUpperInvariant();
        if (report.Error is { } err) alerts.Raise(key, Severity.Warning, "security", $"Sysmon problem on {machine}", err, machine);
        else alerts.Resolve(key);
        if (hits.Count == 0) return;
        detections.Add(hits.Select(h => new Detection("sysmon:" + h.Rule, DetectionSeverityOf(h.Severity), Title(h.Rule, machine),
            $"{h.Detail}{(h.User is null ? "" : $" (user {h.User})")}{(h.Parent is null ? "" : $"; started by {h.Parent}")}", h.At, null, h.User)));
        foreach (var g in hits.Where(h => !muted.Contains(h.Rule)).GroupBy(h => h.Rule))
        {
            var first = g.First();
            alerts.Raise($"sysmon:{g.Key}:{machine.ToUpperInvariant()}:{clock.GetUtcNow():yyyyMMdd}",
                first.Severity is "critical" ? Severity.Critical : first.Severity is "high" ? Severity.Warning : Severity.Info, "security",
                Title(g.Key, machine) + (g.Count() > 1 ? $" ({g.Count()}x)" : ""), first.Detail, machine);
        }
    }

    private static DetectionSeverity DetectionSeverityOf(string s) => s switch
    {
        "critical" => DetectionSeverity.Critical,
        "high" => DetectionSeverity.High,
        "medium" => DetectionSeverity.Medium,
        _ => DetectionSeverity.Low,
    };

    public static string Title(string rule, string machine) => rule switch
    {
        SysmonRules.LsassAccess => $"Program reading passwords from memory (lsass) on {machine}",
        SysmonRules.LsassThread => $"Code injected into lsass on {machine}",
        SysmonRules.CredentialTool => $"Password dumping tool used on {machine}",
        SysmonRules.ShadowDelete => $"Backups / shadow copies being deleted on {machine} (ransomware sign)",
        SysmonRules.LogClear => $"Event logs cleared on {machine}",
        SysmonRules.EncodedPowerShell => $"Hidden (encoded) PowerShell on {machine}",
        SysmonRules.DownloadCradle => $"Program downloading and running code on {machine}",
        SysmonRules.OfficeShell => $"Office document started a command shell on {machine}",
        SysmonRules.AddAdmin => $"Account added to an admin group by command on {machine}",
        SysmonRules.UnsignedDriver => $"Unsigned driver loaded on {machine}",
        SysmonRules.ProcessTampering => $"Process tampering (hollowing) on {machine}",
        _ => $"Sysmon rule {rule} on {machine}",
    };

    // ---------------- admin side ----------------

    public SysmonOverview Overview()
    {
        lock (_gate)
        {
            var s = St;
            var bin = binary.Current;
            var rows = agents.List().Select(a =>
            {
                var d = s.Devices.GetValueOrDefault(a.MachineName);
                var want = OrdersFor(s.Settings, bin, a.MachineName, a.Os);
                return new SysmonDeviceRow(a.Id, a.MachineName, a.Online, a.Os, want.Managed, d?.Report, Matches(want, d?.Report), d?.Hits ?? 0, d?.ReportedUtc);
            }).OrderBy(r => r.Machine, StringComparer.OrdinalIgnoreCase).ToList();
            var reports = rows.Where(r => r.Report is not null).Select(r => r.Report!).ToList();
            var rules = s.Hits.GroupBy(h => h.Hit.Rule)
                .Select(g => new RuleCount(g.Key, SysmonRules.SeverityOf(g.Key), g.Count(), g.Select(h => h.Machine).Distinct(StringComparer.OrdinalIgnoreCase).Count(), g.Max(h => h.Hit.At)))
                .OrderByDescending(r => r.Last).ToList();
            var config = ConfigOf(s.Settings);
            return new SysmonOverview(s.Settings, bin, SysmonConfigs.Sha256(config), s.Settings.CustomConfig is not null, SysmonConfigs.MissingForDetection(config),
                rows, [.. Enumerable.Reverse(s.Hits).Take(500)], rules,
                rows.Count(r => r.Wanted), reports.Count(r => r.Installed), reports.Count(r => r.Running),
                rows.Count(r => r.Wanted && r.Report is { Installed: true } rep && SysmonOlder(rep.Version, bin?.Version)),
                reports.Count(r => r.Error is not null), reports.Count(r => r.WazuhInstalled), reports.Count(r => r.WazuhForwarding));
        }
    }

    public static void Validate(SysmonSettings s)
    {
        if (s.Pilot.Count > 2000 || s.Skip.Count > 2000 || s.Allow.Count > 200) throw new ArgumentException("Too many entries in the lists.");
        if (s.Pilot.Concat(s.Skip).Any(m => string.IsNullOrWhiteSpace(m) || m.Length > 64 || m.Any(char.IsControl)))
            throw new ArgumentException("Invalid computer name.");
        if (s.Allow.Any(a => string.IsNullOrWhiteSpace(a) || a.Length > 260 || a.Any(char.IsControl) || a.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0))
            throw new ArgumentException("Invalid program in the lsass allow list (file name or full path, no wildcards).");
        if (s.Muted.Any(r => !SysmonRules.All.Contains(r))) throw new ArgumentException("Unknown detection rule.");
        if (s.CustomConfig is not null) SysmonConfigs.Validate(s.CustomConfig);
        if (s.WazuhManager is { Length: > 0 } w && (w.Length > 253 || !System.Text.RegularExpressions.Regex.IsMatch(w, @"^[A-Za-z0-9.\-:\[\]]+$")))
            throw new ArgumentException("The Wazuh manager must be a host name or IP address.");
    }

    public SysmonSettings SaveSettings(SysmonSettings req)
    {
        static List<string> Clean(IReadOnlyList<string> l) => [.. l.Select(m => m.Trim()).Where(m => m.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)];
        var custom = string.IsNullOrWhiteSpace(req.CustomConfig) ? null : req.CustomConfig.Trim();
        var clean = req with
        {
            Only = Clean(req.Pilot), Excluded = Clean(req.Skip), AllowLsass = Clean(req.Allow), MutedRules = Clean(req.Muted), CustomConfig = custom,
            WazuhManager = string.IsNullOrWhiteSpace(req.WazuhManager) ? null : req.WazuhManager.Trim(),
        };
        Validate(clean);
        lock (_gate)
        {
            if (clean.Enabled && binary.Current is null) throw new ArgumentException("Upload Sysmon64.exe (or download it from Microsoft) before turning Sysmon on.");
            St.Settings = clean;
            Save();
        }
        return clean;
    }

    public void ClearHits()
    {
        lock (_gate) { St.Hits.Clear(); Save(); }
    }
}
