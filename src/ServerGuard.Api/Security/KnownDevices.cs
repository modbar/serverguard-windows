using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Security;

namespace ServerGuard.Api.Security;

public sealed record ZtRef(Guid NetworkId, string NodeId);

public sealed record KnownDevice(bool Known, string? Device, ZtRef? ZeroTier);

/// <summary>
/// Which IPs belong to the company: the server itself, devices with an agent, computers in AD, ZeroTier members and
/// the whitelisted networks of the security settings. Rebuilt every 10 minutes; a source that fails is skipped.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class KnownDevices(
    AgentRegistry agents, DirectoryService directory, JoinService join, SecuritySettingsStore settings, TimeProvider clock, ILogger<KnownDevices> logger)
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private Dictionary<string, (string? Device, ZtRef? Zt)>? _map;
    private DateTimeOffset _built;

    public async Task<KnownDevice> ResolveAsync(string? ip, CancellationToken ct)
    {
        if (ip is null) return new(true, null, null); // on the server itself
        ip = ip.Replace("::ffff:", "");
        var map = await MapAsync(ct);
        if (map.TryGetValue(ip, out var d)) return new(true, d.Device, d.Zt);
        return new(KnownIps.Matches(ip, settings.Get().Whitelist), null, null);
    }

    private async Task<Dictionary<string, (string? Device, ZtRef? Zt)>> MapAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            if (_map is not null && clock.GetUtcNow() - _built < TimeSpan.FromMinutes(10)) return _map;
            var map = new Dictionary<string, (string?, ZtRef?)>(StringComparer.OrdinalIgnoreCase);
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                foreach (var u in ni.GetIPProperties().UnicastAddresses)
                    if (u.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                        map[u.Address.ToString()] = (Environment.MachineName, null);
            map.TryAdd("127.0.0.1", (Environment.MachineName, null));
            map.TryAdd("::1", (Environment.MachineName, null));

            try
            {
                foreach (var c in await directory.GetComputersAsync(ct))
                    if (c.IPv4Address is { Length: > 0 } ip) map.TryAdd(ip, (c.Name, null));
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogInformation("Known devices: AD computers skipped ({Error})", ex.Message); }

            foreach (var n in join.ZeroTierNetworks())
            {
                try
                {
                    foreach (var m in await join.MembersAsync(n.Id, ct))
                        foreach (var ip in m.IpAssignments)
                            map[ip] = (m.Name ?? m.NodeId, new ZtRef(n.Id, m.NodeId));
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogDebug("Known devices: ZeroTier {Network} skipped ({Error})", n.Name, ex.Message); }
            }

            // Agents last: they know the current address of a device best.
            foreach (var a in agents.List())
            {
                var device = a.MachineName;
                foreach (var ip in agents.Get(a.Id)?.Last?.IpAddresses ?? [])
                    map[ip] = (device, map.TryGetValue(ip, out var old) ? old.Item2 : null);
                if (a.LastIp is { } last) map.TryAdd(last, (device, null));
            }
            _map = map;
            _built = clock.GetUtcNow();
            return map;
        }
        finally { _gate.Release(); }
    }
}
