using System.Runtime.Versioning;
using ServerGuard.Core.CredentialProtection;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.CredentialProtection;

/// <param name="LsaMode">off / audit / enforce: LSA protection (lsass.exe as a protected process).</param>
/// <param name="LsaEnforceOnly">Pilot: with LsaMode = enforce and this list not empty, only these computers enforce; the rest stay in audit.</param>
/// <param name="CredentialGuard">Turn Credential Guard on (Enterprise / Education / Server editions with VBS; never on domain controllers).</param>
/// <param name="CredentialGuardOnly">Pilot: when not empty, Credential Guard only on these computers.</param>
/// <param name="DisableWDigest">No clear-text passwords in memory (WDigest UseLogonCredential = 0).</param>
/// <param name="Excluded">Computers ServerGuard never touches (values it set earlier are put back).</param>
/// <param name="IncludeServers">Servers and domain controllers are left out unless this is on.</param>
public sealed record CredentialSettings(
    string LsaMode = LsaModes.Off, IReadOnlyList<string>? LsaEnforceOnly = null, bool CredentialGuard = false,
    IReadOnlyList<string>? CredentialGuardOnly = null, bool DisableWDigest = false, IReadOnlyList<string>? Excluded = null, bool IncludeServers = false)
{
    public IReadOnlyList<string> LsaPilot => LsaEnforceOnly ?? [];
    public IReadOnlyList<string> CgPilot => CredentialGuardOnly ?? [];
    public IReadOnlyList<string> Skip => Excluded ?? [];
    public bool AnyFeature => LsaMode != LsaModes.Off || CredentialGuard || DisableWDigest;
}

public sealed record CredentialDeviceRow(
    Guid AgentId, string Machine, bool Online, string? Os, bool IsServer, AgentCredentialOrders Wanted, AgentCredentialReport? Report,
    bool UpToDate, int LsaEvents, DateTimeOffset? ReportedUtc);

/// <summary>A plug-in/driver lsass loaded that LSA protection would refuse (or refused), grouped across computers.</summary>
public sealed record LsaEventGroup(string File, int Count, int Blocked, IReadOnlyList<string> Machines, DateTimeOffset FirstSeen, DateTimeOffset LastSeen);

public sealed record CredentialOverview(
    CredentialSettings Settings, IReadOnlyList<CredentialDeviceRow> Devices, IReadOnlyList<LsaEventGroup> LsaEvents,
    int InScope, int Reporting, int LsaProtected, int CredentialGuardRunning, int RestartNeeded, int CgUnsupported, int WDigestOn, int Errors);

/// <summary>
/// Credential theft protection on the computers: LSA protection (audit first), Credential Guard and WDigest off,
/// rolled out by the agents, with the lsass plug-ins/drivers that would break shown before anything is enforced.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class CredentialProtectionService(AgentRegistry agents, AlertService alerts, TimeProvider clock)
{
    public const int MaxGroups = 1000;

    private sealed class State
    {
        public CredentialSettings Settings { get; set; } = new();
        public Dictionary<string, Device> Devices { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, Group> Groups { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    public sealed class Device
    {
        public AgentCredentialReport? Report { get; set; }
        public DateTimeOffset? ReportedUtc { get; set; }
        public int Events { get; set; }
    }

    public sealed class Group
    {
        public string File { get; set; } = "";
        public int Count { get; set; }
        public int Blocked { get; set; }
        public List<string> Machines { get; set; } = [];
        public DateTimeOffset FirstSeen { get; set; }
        public DateTimeOffset LastSeen { get; set; }
    }

    private readonly string _file = JsonFile.PathOf("credprotect", "credprotect.json");
    private readonly Lock _gate = new();
    private State? _state;
    private State St => _state ??= Normalize(JsonFile.Load<State>(_file) ?? new State());

    private static State Normalize(State s)
    {
        s.Devices = new(s.Devices, StringComparer.OrdinalIgnoreCase);
        s.Groups = new(s.Groups, StringComparer.OrdinalIgnoreCase);
        return s;
    }

    private void Save() => JsonFile.Save(_file, St);

    public static bool IsServerOs(string? os) => os?.Contains("Server", StringComparison.OrdinalIgnoreCase) == true;

    private static bool In(IReadOnlyList<string> list, string machine) => list.Contains(machine, StringComparer.OrdinalIgnoreCase);

    /// <summary>What one computer should run (pure, unit-tested).</summary>
    public static AgentCredentialOrders OrdersFor(CredentialSettings s, string machine, string? os)
    {
        if (!s.AnyFeature || In(s.Skip, machine) || (IsServerOs(os) && !s.IncludeServers))
            return new AgentCredentialOrders(false, LsaModes.Off, false, false);
        var lsa = s.LsaMode == LsaModes.Enforce && s.LsaPilot.Count > 0 && !In(s.LsaPilot, machine) ? LsaModes.Audit : s.LsaMode;
        var cg = s.CredentialGuard && (s.CgPilot.Count == 0 || In(s.CgPilot, machine));
        return new AgentCredentialOrders(true, lsa, cg, s.DisableWDigest);
    }

    /// <summary>True when what the agent reports matches what it was told (registry values written; a restart may still be due).</summary>
    public static bool Matches(AgentCredentialOrders want, AgentCredentialReport? r)
    {
        if (r is null) return false;
        if (!want.Managed) return !r.Managed;
        var lsa = want.LsaMode switch
        {
            LsaModes.Enforce => r.LsaConfigured,
            LsaModes.Audit => r.LsaAudit && !r.LsaConfigured,
            _ => true,
        };
        var cgPossible = !r.IsDomainController && r.EditionSupported && r.VbsCapable != false;
        var cg = !want.CredentialGuard || !cgPossible || r.CredentialGuardConfigured;
        return r.Managed && lsa && cg && (!want.DisableWDigest || r.WDigestOff);
    }

    // ---------------- agent side ----------------

    public AgentCredentialOrders Orders(string machine, string? os)
    {
        lock (_gate) return OrdersFor(St.Settings, machine, os);
    }

    public void Accept(string machine, AgentCredentialReport report)
    {
        lock (_gate)
        {
            var s = St;
            var d = s.Devices.TryGetValue(machine, out var old) ? old : new Device();
            d.Report = report with { Events = [] };
            d.ReportedUtc = clock.GetUtcNow();
            d.Events += report.Events.Count;
            s.Devices[machine] = d;
            foreach (var e in report.Events.Take(500)) AddEvent(s, machine, e);
            if (s.Groups.Count > MaxGroups)
                foreach (var k in s.Groups.OrderBy(kv => kv.Value.LastSeen).Take(s.Groups.Count - MaxGroups).Select(kv => kv.Key).ToList()) s.Groups.Remove(k);
            Save();
        }
        var key = "credprotect:" + machine.ToUpperInvariant();
        if (report.Error is { } err) alerts.Raise(key, Severity.Warning, "security", $"Credential protection problem on {machine}", err, machine);
        else alerts.Resolve(key);
        var blocked = report.Events.Where(e => e.Blocked).Select(e => Path.GetFileName(e.File)).Distinct().ToList();
        if (blocked.Count > 0)
            alerts.Raise($"credprotect-block:{machine.ToUpperInvariant()}:{clock.GetUtcNow():yyyyMMdd}", Severity.Warning, "security",
                $"LSA protection refused {blocked.Count} plug-in(s) on {machine}", string.Join(", ", blocked.Take(5)), machine);
    }

    private static void AddEvent(State s, string machine, LsaLoadEvent e)
    {
        var k = e.File.ToUpperInvariant();
        if (!s.Groups.TryGetValue(k, out var g)) s.Groups[k] = g = new Group { File = e.File, FirstSeen = e.At, LastSeen = e.At };
        g.Count++;
        if (e.Blocked) g.Blocked++;
        if (e.At < g.FirstSeen) g.FirstSeen = e.At;
        if (e.At > g.LastSeen) g.LastSeen = e.At;
        if (!In(g.Machines, machine) && g.Machines.Count < 200) g.Machines.Add(machine);
    }

    // ---------------- admin side ----------------

    public CredentialOverview Overview()
    {
        lock (_gate)
        {
            var s = St;
            var rows = agents.List().Select(a =>
            {
                var d = s.Devices.GetValueOrDefault(a.MachineName);
                var want = OrdersFor(s.Settings, a.MachineName, a.Os);
                return new CredentialDeviceRow(a.Id, a.MachineName, a.Online, a.Os, IsServerOs(a.Os), want, d?.Report, Matches(want, d?.Report), d?.Events ?? 0, d?.ReportedUtc);
            }).OrderBy(r => r.Machine, StringComparer.OrdinalIgnoreCase).ToList();
            var reports = rows.Where(r => r.Report is not null).Select(r => r.Report!).ToList();
            var groups = s.Groups.Values.OrderByDescending(g => g.LastSeen)
                .Select(g => new LsaEventGroup(g.File, g.Count, g.Blocked, g.Machines, g.FirstSeen, g.LastSeen)).ToList();
            return new CredentialOverview(s.Settings, rows, groups,
                rows.Count(r => r.Wanted.Managed), reports.Count, reports.Count(r => r.LsaProtected), reports.Count(r => r.CredentialGuardRunning),
                reports.Count(r => r.RebootNeeded), reports.Count(r => !r.IsDomainController && (!r.EditionSupported || r.VbsCapable == false)),
                reports.Count(r => !r.WDigestOff), reports.Count(r => r.Error is not null));
        }
    }

    public static void Validate(CredentialSettings s)
    {
        if (s.LsaMode is not (LsaModes.Off or LsaModes.Audit or LsaModes.Enforce)) throw new ArgumentException("LSA mode must be off, audit or enforce.");
        if (s.LsaPilot.Count > 500 || s.CgPilot.Count > 500 || s.Skip.Count > 2000) throw new ArgumentException("Too many computers in the lists.");
        if (s.LsaPilot.Concat(s.CgPilot).Concat(s.Skip).Any(m => string.IsNullOrWhiteSpace(m) || m.Length > 64 || m.Any(char.IsControl)))
            throw new ArgumentException("Invalid computer name.");
    }

    public CredentialSettings SaveSettings(CredentialSettings req)
    {
        Validate(req);
        static List<string> Clean(IReadOnlyList<string> l) => [.. l.Select(m => m.Trim()).Distinct(StringComparer.OrdinalIgnoreCase)];
        var clean = req with { LsaEnforceOnly = Clean(req.LsaPilot), CredentialGuardOnly = Clean(req.CgPilot), Excluded = Clean(req.Skip) };
        lock (_gate)
        {
            if (clean.LsaMode == LsaModes.Enforce && St.Settings.LsaMode == LsaModes.Off)
                throw new ArgumentException("Run LSA protection in audit mode first and check the plug-ins it reports, then switch to enforce.");
            St.Settings = clean;
            Save();
        }
        return clean;
    }

    public void ClearEvents()
    {
        lock (_gate) { St.Groups.Clear(); Save(); }
    }
}
