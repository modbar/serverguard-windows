using System.Runtime.Versioning;
using ServerGuard.Core.Directory;
using ServerGuard.Infrastructure.Files;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Security;

namespace ServerGuard.Api.Security;

/// <summary>What the admin can do from ServerGuard about someone who touched a decoy. Everything runs on the server.</summary>
[SupportedOSPlatform("windows")]
public sealed class DecoyResponder(
    FileServerService files, SecurityMonitor monitor, DirectoryService directory, FirewallService firewall, JoinService join, KnownDevices known)
{
    public static readonly IReadOnlyList<string> Actions = ["disconnect", "block-shares", "disable-account", "block-ip", "zerotier-remove"];

    public async Task<string> RunAsync(string action, string? user, string? ip, string? by, CancellationToken ct)
    {
        user = string.IsNullOrWhiteSpace(user) ? null : user.Trim();
        ip = string.IsNullOrWhiteSpace(ip) ? null : ip.Trim().Replace("::ffff:", "");
        switch (action)
        {
            case "disconnect":
                await files.DisconnectUserAsync(Need(user, "user"), ct);
                return $"{user} was disconnected from the file shares.";
            case "block-shares":
                var shares = await monitor.BlockOnSharesAsync(Need(user, "user"), "Touched a ransomware decoy file", ct);
                return $"{user} is blocked on {shares} share(s). Unblock on Security > Ransomware.";
            case "disable-account":
                await directory.SetEnabledAsync(Need(user, "user").Split('\\').Last(), false, ct);
                return $"The account {user} was disabled.";
            case "block-ip":
                await firewall.BlockAsync(Need(ip, "IP"), "Touched a ransomware decoy file", "manual", null, by, ct);
                return $"{ip} is blocked in Windows Firewall.";
            case "zerotier-remove":
                var device = await known.ResolveAsync(Need(ip, "IP"), ct);
                if (device.ZeroTier is not { } zt) throw new ArgumentException($"{ip} is not a ZeroTier member with an API token.");
                await join.RejectAsync(zt.NetworkId, zt.NodeId, ct);
                return $"{device.Device ?? zt.NodeId} was removed from ZeroTier.";
            default:
                throw new ArgumentException($"Unknown action '{action}'.");
        }
    }

    private static string Need(string? value, string what) => value ?? throw new ArgumentException($"This access has no {what}.");
}
