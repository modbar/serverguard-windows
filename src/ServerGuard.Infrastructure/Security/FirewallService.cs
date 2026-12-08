using System.Net;
using System.Net.NetworkInformation;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Security;

public sealed record BlockedIp(string Ip, string Reason, string Source, DateTimeOffset CreatedUtc, DateTimeOffset? ExpiresUtc, string? By);

public sealed record FirewallProfile(string Name, bool Enabled, string? DefaultInbound, string? DefaultOutbound, bool LogBlocked);

/// <summary>
/// Windows Defender Firewall on this server: profile status and an IP blocklist kept as inbound block rules in the
/// "ServerGuard Blocklist" group. Automatic blocks expire; this server's own addresses and whitelisted ranges are never blocked.
/// </summary>
public sealed class FirewallService(IPowerShellExecutor ps, SecuritySettingsStore settings, TimeProvider clock)
{
    public const string RuleGroup = "ServerGuard Blocklist";
    private readonly string _file = JsonFile.PathOf("security", "blocklist.json");
    private readonly SemaphoreSlim _gate = new(1, 1);

    public IReadOnlyList<BlockedIp> List() => JsonFile.Load<List<BlockedIp>>(_file) ?? [];

    public async Task<IReadOnlyList<FirewallProfile>> ProfilesAsync(CancellationToken ct = default)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Get-NetFirewallProfile"), ct);
        r.EnsureSuccess();
        return r.Objects.Select(o => new FirewallProfile(o.Req("Name"), o.Str("Enabled") is "True" or "1" || o.Bool("Enabled"),
            o.Str("DefaultInboundAction"), o.Str("DefaultOutboundAction"), o.Str("LogBlocked") is "True" or "1")).ToList();
    }

    public async Task EnableAllProfilesAsync(CancellationToken ct = default) =>
        (await ps.InvokeAsync(PsCommand.Of("Set-NetFirewallProfile").With("Name", new[] { "Domain", "Private", "Public" })
            .With("Enabled", "True").With("LogBlocked", "True"), ct)).EnsureSuccess();

    public static string RuleName(string ip) => "SG-Block-" + ip.Replace(':', '_').Replace('/', '_');

    /// <summary>Validates and returns the canonical form, or throws when the address must never be blocked.</summary>
    public string CheckBlockable(string input)
    {
        var ip = (input ?? "").Trim();
        if (ip.Contains('/'))
        {
            if (!IPNetwork.TryParse(ip, out var net) || net.PrefixLength < (net.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 16 : 48))
                throw new ArgumentException("Invalid range (IPv4 ranges must be /16 or smaller).");
            ip = net.ToString();
        }
        else
        {
            ip = ThreatDetector.NormalizeIp(ip) ?? throw new ArgumentException("Invalid or loopback IP address.");
            var own = NetworkInterface.GetAllNetworkInterfaces().SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(a => a.Address.ToString());
            if (own.Contains(ip)) throw new ArgumentException("This is one of the server's own addresses.");
            foreach (var gw in NetworkInterface.GetAllNetworkInterfaces().SelectMany(n => n.GetIPProperties().GatewayAddresses).Select(g => g.Address.ToString()))
                if (gw == ip) throw new ArgumentException("This is the network gateway (blocking it would cut the server off).");
        }
        if (!ip.Contains('/') && ThreatDetector.IsWhitelisted(ip, settings.Get().Whitelist))
            throw new ArgumentException("The address is whitelisted in the security settings.");
        return ip;
    }

    public async Task<BlockedIp> BlockAsync(string input, string reason, string source, TimeSpan? duration, string? by, CancellationToken ct = default)
    {
        var ip = CheckBlockable(input);
        await _gate.WaitAsync(ct);
        try
        {
            var list = List().ToList();
            var existing = list.FirstOrDefault(b => b.Ip == ip);
            var entry = new BlockedIp(ip, reason, source, clock.GetUtcNow(), duration is { } d && d > TimeSpan.Zero ? clock.GetUtcNow() + d : null, by);
            if (existing is null)
            {
                var r = await ps.InvokeAsync(PsCommand.Of("New-NetFirewallRule")
                    .With("Name", RuleName(ip)).With("DisplayName", $"ServerGuard block {ip}").With("Group", RuleGroup)
                    .With("Description", reason.Length > 200 ? reason[..200] : reason)
                    .With("Direction", "Inbound").With("Action", "Block").With("RemoteAddress", ip).With("Profile", "Any"), ct);
                r.EnsureSuccess();
            }
            list.RemoveAll(b => b.Ip == ip);
            list.Add(entry);
            JsonFile.Save(_file, list);
            return entry;
        }
        finally { _gate.Release(); }
    }

    public async Task UnblockAsync(string ip, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var r = await ps.InvokeAsync(PsCommand.Of("Remove-NetFirewallRule").With("Name", RuleName(ip)), ct);
            if (!r.Success && !r.Errors.Any(e => e.Contains("No MSFT_NetFirewallRule", StringComparison.OrdinalIgnoreCase))) r.EnsureSuccess();
            JsonFile.Save(_file, List().Where(b => b.Ip != ip).ToList());
        }
        finally { _gate.Release(); }
    }

    /// <summary>Removes expired automatic blocks.</summary>
    public async Task<int> ExpireAsync(CancellationToken ct = default)
    {
        var expired = List().Where(b => b.ExpiresUtc is { } e && e < clock.GetUtcNow()).ToList();
        foreach (var b in expired) await UnblockAsync(b.Ip, ct);
        return expired.Count;
    }
}
