using System.Collections.Concurrent;
using ServerGuard.Core.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Infrastructure.Agents;

/// <summary>
/// Signs that a device is on, from sources other than its agent: ZeroTier still sees it, or its computer account
/// still signs in to the domain (Kerberos service tickets on this DC). Memory only: rebuilt within minutes after a restart.
/// </summary>
public sealed class AgentLiveness
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _domain = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<Guid, (DateTimeOffset At, string Network)> _zeroTier = new();

    /// <summary>"PC01$", "PC01$@CONTOSO.LOCAL" or "CONTOSO\PC01$" → "PC01"; null for user accounts.</summary>
    public static string? MachineOf(string? account)
    {
        var a = account?.Trim();
        if (string.IsNullOrEmpty(a)) return null;
        if (a.IndexOf('\\') is var slash and >= 0) a = a[(slash + 1)..];
        if (a.IndexOf('@') is var at and >= 0) a = a[..at];
        return a.Length > 1 && a.EndsWith('$') ? a[..^1].ToUpperInvariant() : null;
    }

    public void SeenOnDomain(string? account, DateTimeOffset at)
    {
        if (MachineOf(account) is { } machine)
            _domain.AddOrUpdate(machine, at, (_, old) => at > old ? at : old);
    }

    public void SeenOnZeroTier(Guid agentId, string network, DateTimeOffset at) =>
        _zeroTier.AddOrUpdate(agentId, (at, network), (_, old) => at > old.At ? (at, network) : old);

    /// <summary>
    /// The ZeroTier member of a device, among authorized members: one named like it, or an unnamed one with an address the
    /// agent last reported (a member named after another PC is that PC, even on the same address). The newest wins.
    /// </summary>
    public static ZtMember? Match(IEnumerable<ZtMember> members, string machine, IReadOnlyCollection<string> ips) =>
        members.Where(m => m.Authorized && (string.Equals(m.Name?.Trim(), machine, StringComparison.OrdinalIgnoreCase)
                || (string.IsNullOrWhiteSpace(m.Name) && m.IpAssignments.Any(ip => ips.Contains(ip, StringComparer.OrdinalIgnoreCase)))))
            .MaxBy(m => m.LastSeen ?? DateTimeOffset.MinValue);

    /// <summary>The newest sign that the device is on, with how it was seen.</summary>
    public (DateTimeOffset At, string Text)? Evidence(Guid agentId, string machine)
    {
        (DateTimeOffset At, string Text)? best = null;
        if (_zeroTier.TryGetValue(agentId, out var z)) best = (z.At, $"Seen on ZeroTier ({z.Network})");
        if (_domain.TryGetValue(machine, out var d) && (best is null || d > best.Value.At)) best = (d, "Signed in to the domain");
        return best;
    }
}

/// <summary>
/// Device alerts the agent cannot silence by going quiet: its agent stopped while the device is on, and protections
/// (Windows Firewall, Defender antivirus, Tamper Protection) turned off. Alerts only: nothing is done automatically.
/// </summary>
public sealed class AgentWatch(AgentRegistry agents, AlertService alerts, AgentLiveness live, TimeProvider clock, DateTimeOffset? startedUtc = null)
{
    /// <summary>When this server started: agents back off while it is down, so silence counts only from here (plus a grace period).</summary>
    private readonly DateTimeOffset _started = startedUtc ?? clock.GetUtcNow();

    /// <summary>No report for this long counts as silent (the device is "offline" after 5 minutes).</summary>
    public static readonly TimeSpan Silent = TimeSpan.FromMinutes(10);
    /// <summary>After a shutdown goodbye, the device must be seen this long later (a long Windows Update keeps the network up).</summary>
    public static readonly TimeSpan AfterShutdown = TimeSpan.FromMinutes(60);
    public static readonly IReadOnlyList<string> Prefixes = ["agent-stopped:", "guard-"];
    /// <summary>The longest an agent waits between tries while the server is unreachable.</summary>
    public static readonly TimeSpan BackOff = TimeSpan.FromMinutes(10);

    public bool Quiet(Guid id) => agents.Get(id)?.QuietUntilUtc is { } q && q > clock.GetUtcNow();

    /// <summary>Whether this device's "antivirus turned off" alert stands (the real-time protection alert is then left out).</summary>
    public bool AntivirusOff(Guid id) => agents.Get(id) is { } a && !Quiet(id) && a.Protections.AntivirusOn && a.Last?.Defender is { AntivirusEnabled: false };

    /// <summary>Why this agent counts as stopped while its device is on; null when it does not.</summary>
    /// <param name="started">When this server started. While it was down agents backed off, so silence counts from
    /// <paramref name="started"/> + <see cref="BackOff"/> at the earliest.</param>
    public static string? StopDetail(AgentRecord a, (DateTimeOffset At, string Text)? evidence, DateTimeOffset now, DateTimeOffset started)
    {
        AgentFarewell? goodbye;
        DateTimeOffset? lastSeen, quiet;
        lock (a) (goodbye, lastSeen, quiet) = (a.Goodbye, a.LastSeenUtc, a.QuietUntilUtc);
        if (lastSeen is not { } last || now - last > TimeSpan.FromDays(7)) return null;
        if (quiet is { } q && q > now) return null;
        var from = last > started + BackOff ? last : started + BackOff;
        if (now - from < Silent) return null;
        var lastText = $"Last report {last:u}.";
        if (goodbye is { Reason: GoodbyeReasons.Stopped } g)
            return $"The agent service was stopped at {g.At:u} while Windows kept running. {lastText}";
        var after = from + Silent;
        if (goodbye is { Reason: GoodbyeReasons.Shutdown } s && s.At + AfterShutdown > after) after = s.At + AfterShutdown;
        return evidence is { } e && e.At > after
            ? $"{e.Text} at {e.At:u}, but its agent is silent (stopped, removed, or it cannot reach this server). {lastText}" : null;
    }

    /// <summary>Raises the alerts that stand and adds their keys to <paramref name="active"/>; returns the agents counted as stopped.</summary>
    public IReadOnlySet<Guid> Evaluate(ISet<string> active)
    {
        var now = clock.GetUtcNow();
        var stopped = new HashSet<Guid>();
        var guards = alerts.List(openOnly: true).Where(x => x.Key.StartsWith("guard-", StringComparison.Ordinal)).ToList();
        var openGuards = guards.Select(x => x.Key).ToList();
        var acknowledged = guards.Where(x => x.AcknowledgedBy is not null).Select(x => x.Key).ToHashSet();
        foreach (var summary in agents.List())
        {
            if (agents.Get(summary.Id) is not { } a) continue;
            if (StopDetail(a, live.Evidence(a.Id, a.MachineName), now, _started) is { } detail)
            {
                var key = $"agent-stopped:{a.Id}";
                active.Add(key);
                // Its protection alerts stand while the agent cannot say otherwise (no resolve-then-notify-again).
                foreach (var open in openGuards.Where(k => k.EndsWith($":{a.Id}", StringComparison.Ordinal))) active.Add(open);
                stopped.Add(a.Id);
                alerts.Raise(key, Severity.Critical, "security", $"{a.MachineName}: the ServerGuard agent stopped while the device is on", detail, a.MachineName);
                continue;
            }
            if (Quiet(a.Id)) continue;
            AgentReport? r;
            List<string> fwOn;
            bool avOn, tamperOn;
            lock (a) (r, fwOn, avOn, tamperOn) = (a.Last, [.. a.Protections.FirewallOn], a.Protections.AntivirusOn, a.Protections.TamperOn);
            if (r is null) continue;

            // An admin acknowledged that a protection is off on purpose: accept it (it alerts again only after it was on again).
            foreach (var kind in new[] { "fw", "av", "tamper" })
                if (acknowledged.Contains($"guard-{kind}:{a.Id}")) agents.ForgetProtection(a.Id, kind);

            const string accept = "Acknowledge the alert if this was done on purpose.";
            if (r.FirewallOff is { } off && ProtectionMemory.Profiles.Where(x => fwOn.Contains(x) && off.Contains(x, StringComparer.OrdinalIgnoreCase)).ToList() is { Count: > 0 } profiles)
                Raise($"guard-fw:{a.Id}", Severity.Critical, $"{a.MachineName}: Windows Firewall turned off ({string.Join(", ", profiles)})", accept);
            if (avOn && r.Defender is { AntivirusEnabled: false })
                Raise($"guard-av:{a.Id}", Severity.Critical, $"{a.MachineName}: Defender antivirus turned off", accept);
            if (tamperOn && r.Defender is { TamperProtected: false })
                Raise($"guard-tamper:{a.Id}", Severity.Warning, $"{a.MachineName}: Tamper Protection turned off",
                    $"Without it, programs with admin rights can switch Defender off. {accept}");

            void Raise(string key, Severity severity, string title, string detail)
            {
                active.Add(key);
                alerts.Raise(key, severity, "security", title, detail, a.MachineName);
            }
        }
        return stopped;
    }
}
