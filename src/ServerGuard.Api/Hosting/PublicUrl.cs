using System.Net;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;

namespace ServerGuard.Api.Hosting;

/// <summary>
/// The address OTHER computers must use to reach ServerGuard (agent and join commands). It must not depend on how the
/// administrator opened the dashboard: "localhost", "127.0.0.1" or a forwarded/proxied port do not work from another PC.
/// </summary>
public static class PublicUrl
{
    /// <summary>The HTTPS port Kestrel actually listens on (from its bound addresses), else the request's port.</summary>
    public static int HttpsPort(HttpContext ctx)
    {
        var addresses = ctx.RequestServices.GetService<IServer>()?.Features.Get<IServerAddressesFeature>()?.Addresses ?? [];
        foreach (var a in addresses)
        {
            if (!a.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) continue;
            var colon = a.LastIndexOf(':');
            if (colon > 0 && int.TryParse(a[(colon + 1)..].TrimEnd('/'), out var port)) return port;
        }
        return ctx.Request.Host.Port ?? 443;
    }

    /// <summary>Host other PCs on the LAN can reach: the request host unless it is a loopback name, then this server's DNS name.</summary>
    public static string LanHost(HttpContext ctx)
    {
        var host = ctx.Request.Host.Host;
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || (IPAddress.TryParse(host.Trim('[', ']'), out var ip) && IPAddress.IsLoopback(ip)))
        {
            try { return Dns.GetHostEntry("").HostName; } catch (System.Net.Sockets.SocketException) { return Environment.MachineName; }
        }
        return host;
    }

    public static string Server(HttpContext ctx, string? host = null)
    {
        var h = host ?? LanHost(ctx);
        if (h.Contains(':') && !h.StartsWith('[')) h = $"[{h}]"; // IPv6 literal
        var port = HttpsPort(ctx);
        return port == 443 ? $"https://{h}" : $"https://{h}:{port}";
    }
}
