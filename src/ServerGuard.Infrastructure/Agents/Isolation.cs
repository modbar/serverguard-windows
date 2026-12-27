using ServerGuard.Core.Agents;

namespace ServerGuard.Infrastructure.Agents;

/// <summary>Cutting a device off the network: it keeps only the ServerGuard servers (this one on every address, and the standbys).</summary>
public static class Isolation
{
    /// <summary>Shown on the isolated PC (msg.exe, at most 250 characters).</summary>
    public const string Message =
        "ServerGuard: IT isolated this PC from the network because of a security threat. Do not turn it off. / قسم IT عزل الجهاز ده عن الشبكة بسبب تهديد أمني. ما تقفلوش.";

    public static IEnumerable<string> OwnAddresses() =>
        System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(u => u.Address.ToString());

    private static async Task<IEnumerable<string>> ResolveHostsAsync(IEnumerable<string> urls, CancellationToken ct)
    {
        var ips = new List<string>();
        foreach (var url in urls)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) continue;
            try { ips.AddRange((await System.Net.Dns.GetHostAddressesAsync(u.Host, ct)).Select(a => a.ToString())); }
            catch (System.Net.Sockets.SocketException) { }
        }
        return ips;
    }

    /// <summary>Queues the isolate command (and the message to the user). Returns the command and the addresses the device may still reach.</summary>
    public static async Task<(AgentCommand Command, IReadOnlyList<string> Allowed)> QueueAsync(AgentRegistry reg, Guid id, string user, CancellationToken ct)
    {
        var allowed = IsolationAllowList.Build([.. OwnAddresses(), .. await ResolveHostsAsync(reg.Routing.Failover?.Select(f => f.Url) ?? [], ct)]);
        var cmd = reg.Queue(id, AgentCommandTypes.Isolate, IsolationAllowList.Encode(allowed), user);
        reg.Queue(id, AgentCommandTypes.Message, Message, user);
        return (cmd, allowed);
    }
}
