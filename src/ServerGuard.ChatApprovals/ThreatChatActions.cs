using System.Net;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Security;

namespace ServerGuard.ChatApprovals;

/// <summary>
/// The real actions behind threat-card buttons: the same agent commands, isolation and firewall block as the web pages,
/// audited under the admin's name with the Telegram account as the source.
/// </summary>
public sealed class ThreatChatActions(AgentRegistry agents, DecoyAccessLog decoys, FirewallService firewall, IAuditLog audit) : IThreatActions
{
    public const string Remove = "rm", Scan = "scan", Isolate = "iso", Release = "uni", Block = "blk";
    private const string AgentPrefix = "defender-threat:";

    private static readonly ThreatButton RemoveButton = new(Remove, "🧹 شيل التهديدات / Remove");
    private static readonly ThreatButton ScanButton = new(Scan, "🔍 فحص كامل / Full scan");
    private static readonly ThreatButton IsolateButton = new(Isolate, "🔒 اعزل / Isolate");
    private static readonly ThreatButton ReleaseButton = new(Release, "🔓 فك العزل / Release isolation");
    private static readonly ThreatButton BlockButton = new(Block, "⛔ اقفل الـ IP / Block IP");

    /// <param name="canIsolate">False for servers and this ServerGuard host (see <see cref="CanIsolate"/>).</param>
    public static IReadOnlyList<ThreatButton> AgentButtons(string? agentVersion, bool canIsolate)
    {
        var list = new List<ThreatButton>();
        if (AgentFeatures.Supports(agentVersion, AgentCommandTypes.RemoveThreats)) list.Add(RemoveButton);
        list.Add(ScanButton);
        if (canIsolate && AgentFeatures.Supports(agentVersion, AgentCommandTypes.Isolate)) list.Add(IsolateButton);
        return list;
    }

    private static IPAddress? Parse(string? ip)
    {
        if (ip is null || !IPAddress.TryParse(ip.Trim(), out var a)) return null;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6) a.ScopeId = 0;
        return a;
    }

    private static bool AnyOwn(IEnumerable<string?> ips, IEnumerable<string> own)
    {
        var mine = own.Select(Parse).OfType<IPAddress>().ToList();
        return ips.Select(Parse).OfType<IPAddress>().Any(mine.Contains);
    }

    /// <summary>
    /// Servers (domain controllers, this ServerGuard host, file servers) are never isolated from chat: one tap could take the
    /// domain down or cut ServerGuard off from Telegram before the release arrives. The web page can still do it.
    /// </summary>
    public static bool CanIsolate(string? os, IEnumerable<string?> deviceIps, IEnumerable<string> ownAddresses) =>
        os?.Contains("Server", StringComparison.OrdinalIgnoreCase) != true && !AnyOwn(deviceIps, ownAddresses);

    /// <summary>
    /// What a decoy card acts on: the one device with an agent at that address ("a:{id}"), or the address itself ("ip:{ip}")
    /// when no device, or more than one (NAT, reused subnets), has it. Null for this server, loopback or no address.
    /// </summary>
    /// <param name="devices">Agents that had this address: id, agent version, whether it may be isolated.</param>
    public static string? DecoyTarget(string? ip, IReadOnlyList<(Guid Id, string? Version, bool CanIsolate)> devices, IEnumerable<string> ownAddresses)
    {
        var addr = Parse(ip);
        if (addr is null || IPAddress.IsLoopback(addr) || AnyOwn([ip], ownAddresses)) return null;
        if (devices.Count == 1 && devices[0].CanIsolate && AgentFeatures.Supports(devices[0].Version, AgentCommandTypes.Isolate)) return $"a:{devices[0].Id}";
        return $"ip:{addr}";
    }

    private bool Isolatable(AgentRecord a) => CanIsolate(a.Last?.Os, [a.LastIp, .. a.Last?.IpAddresses ?? []], Isolation.OwnAddresses());

    public string? Target(Alert a)
    {
        if (a.Key.StartsWith(AgentPrefix, StringComparison.Ordinal) && Guid.TryParse(a.Key[AgentPrefix.Length..], out var id))
            return agents.Get(id) is null ? null : $"a:{id}";
        if (!a.Key.StartsWith("canary:", StringComparison.Ordinal) || a.Key.EndsWith(":state", StringComparison.Ordinal)) return null;
        // The access that raised this alert: the newest one with its key from before the alert (later ones only bumped its count).
        var access = decoys.List(null, 500).FirstOrDefault(x => DecoyAlerts.Key(x) == a.Key && x.At <= a.RaisedUtc.AddMinutes(1));
        if (access?.Ip is not { } ip) return null;
        var addr = Parse(ip);
        var devices = agents.List().Select(s => agents.Get(s.Id)).OfType<AgentRecord>()
            .Where(r => addr is not null && new[] { r.LastIp }.Concat(r.Last?.IpAddresses ?? []).Select(Parse).Any(x => addr.Equals(x)))
            .Select(r => (r.Id, r.Last?.AgentVersion, Isolatable(r))).ToList();
        return DecoyTarget(ip, devices, Isolation.OwnAddresses());
    }

    private AgentRecord? AgentOf(string? target) =>
        target is not null && target.StartsWith("a:", StringComparison.Ordinal) && Guid.TryParse(target[2..], out var id) ? agents.Get(id) : null;

    public IReadOnlyList<ThreatButton> Buttons(Alert alert, string? target)
    {
        if (target is null) return [];
        if (target.StartsWith("ip:", StringComparison.Ordinal)) return [BlockButton];
        if (AgentOf(target) is not { } agent) return [];
        var canIsolate = Isolatable(agent);
        if (alert.Key.StartsWith("canary:", StringComparison.Ordinal)) return canIsolate ? [IsolateButton] : [];
        return AgentButtons(agent.Last?.AgentVersion, canIsolate);
    }

    public bool CanAct(IReadOnlyList<string> roles, string code)
    {
        var policy = code switch
        {
            Remove or Scan or Isolate or Release => Policies.ManageDirectory,
            Block => Policies.ManageSecurity,
            _ => null,
        };
        return policy is not null && roles.Any(r => Policies.Matrix[policy].Contains(r, StringComparer.OrdinalIgnoreCase));
    }

    public bool NeedsCode(string code) => code is Isolate or Release or Block;

    public string? OpenPath(Alert alert) => alert.Key.StartsWith("canary:", StringComparison.Ordinal) ? "/security" : "/devices";

    public async Task<ThreatResult> RunAsync(Alert alert, string? target, string code, string user, long telegramId, CancellationToken ct)
    {
        var source = $"telegram:{telegramId}";
        if (code == Block)
        {
            var ip = target is not null && target.StartsWith("ip:", StringComparison.Ordinal) ? target[3..] : throw new InvalidOperationException("No address to block for this alert.");
            try { await firewall.BlockAsync(ip, $"Decoy file touched: {alert.Title} (via Telegram)", "telegram", null, user, ct); }
            catch (Core.Execution.PowerShellExecutionException ex) { throw new InvalidOperationException(ex.Message, ex); }
            await audit.AppendAsync(new AuditEvent(user, "security.ip.block", ip, "Decoy file touched — via Telegram", true, source), ct);
            return new ThreatResult(true, $"⛔ اتقفل {ip} / Blocked {ip}");
        }
        var agent = AgentOf(target);
        if (code == Isolate && agent is not null && !Isolatable(agent)) throw new InvalidOperationException("Servers are not isolated from Telegram: use ServerGuard.");
        if (agent is null) throw new InvalidOperationException("The device is no longer registered in ServerGuard.");
        var name = agent.MachineName;
        switch (code)
        {
            case Remove or Scan:
                var type = code == Remove ? AgentCommandTypes.RemoveThreats : AgentCommandTypes.DefenderFullScan;
                agents.Queue(agent.Id, type, null, user);
                await audit.AppendAsync(new AuditEvent(user, $"agent.command.{type}", name, "via Telegram", true, source), ct);
                return new ThreatResult(true, code == Remove ? $"🧹 بيشيل التهديدات من {name} / Removing threats on {name}" : $"🔍 فحص كامل على {name} / Full scan started on {name}");
            case Isolate:
                var (_, allowed) = await Isolation.QueueAsync(agents, agent.Id, user, ct);
                await audit.AppendAsync(new AuditEvent(user, "agent.isolate", name, string.Join(", ", allowed) + " — via Telegram", true, source), ct);
                return new ThreatResult(true, $"🔒 {name} اتعزل عن الشبكة / {name} isolated", [ReleaseButton]);
            case Release:
                agents.Queue(agent.Id, AgentCommandTypes.Unisolate, null, user);
                await audit.AppendAsync(new AuditEvent(user, "agent.unisolate", name, "via Telegram", true, source), ct);
                return new ThreatResult(true, $"🔓 اتفك عزل {name} / Isolation released on {name}");
            default:
                throw new ArgumentException("Unknown action.");
        }
    }
}
