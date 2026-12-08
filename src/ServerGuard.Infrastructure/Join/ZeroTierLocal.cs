using System.Diagnostics;
using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ServerGuard.Infrastructure.Join;

/// <param name="ControllerReachable">This server's ZeroTier talks to the network's controller (the first 10 hex digits of
/// the network ID). When it cannot, its membership certificate goes stale and branch PCs stop accepting its traffic.</param>
public sealed record ZtServerHealth(
    bool Installed, bool ServiceResponding, bool Online, string? NetworkStatus, bool ControllerReachable, int? ControllerLatencyMs,
    string? Problem, DateTimeOffset CheckedUtc, bool Unknown = false)
{
    public bool Healthy => Installed && ServiceResponding && NetworkStatus == "OK" && ControllerReachable;
}

/// <summary>ZeroTier One on THIS server, read through its local CLI (zerotier-one_x64.exe -q -j ...).</summary>
[SupportedOSPlatform("windows")]
public static class ZeroTierLocal
{
    public const string ServiceName = "ZeroTierOneService";
    private static string Cli => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"ZeroTier\One\zerotier-one_x64.exe");

    public static bool Installed => File.Exists(Cli);

    public static async Task<ZtServerHealth> CheckAsync(string networkId, TimeProvider clock, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        if (!Installed) return new(false, false, false, null, false, null, "ZeroTier One is not installed on this server.", now);
        var (info, error) = await JsonAsync("info", ct);
        // Not allowed to talk to ZeroTier (not running as SYSTEM/administrator): status unknown, never "down" (no alert, no restart).
        if (error?.Contains("authtoken", StringComparison.OrdinalIgnoreCase) == true)
            return new(true, false, false, null, false, null, "ServerGuard cannot read ZeroTier's authtoken.secret (it must run as the ServerGuard service / SYSTEM).", now, Unknown: true);
        var (peers, _) = await JsonAsync("listpeers", ct);
        var (networks, _) = await JsonAsync("listnetworks", ct);
        if (info is null || peers is null || networks is null)
            return new(true, false, false, null, false, null, "The ZeroTier service does not respond (hung or stopped).", now);
        return Evaluate(info, peers, networks, networkId, now);
    }

    /// <summary>Pure evaluation of the CLI's JSON (unit-tested with captured output).</summary>
    public static ZtServerHealth Evaluate(JsonNode info, JsonNode peers, JsonNode networks, string networkId, DateTimeOffset now)
    {
        var online = info["online"]?.GetValue<bool>() ?? false;
        var network = (networks as JsonArray)?.OfType<JsonObject>().FirstOrDefault(n => n["nwid"]?.GetValue<string>() == networkId || n["id"]?.GetValue<string>() == networkId);
        var status = network?["status"]?.GetValue<string>();
        var controllerId = networkId.Length >= 10 ? networkId[..10] : networkId;
        var controller = (peers as JsonArray)?.OfType<JsonObject>().FirstOrDefault(p => p["address"]?.GetValue<string>() == controllerId);
        int? latency = controller?["latency"]?.GetValue<int>() is int l && l >= 0 ? l : null;
        var recentPath = (controller?["paths"] as JsonArray)?.OfType<JsonObject>().Any(p => IsRecent(p["lastReceive"], now)) ?? false;
        var reachable = controller is not null && (latency is not null || recentPath);

        string? problem = null;
        if (network is null) problem = $"This server is not a member of the ZeroTier network {networkId}.";
        else if (status != "OK") problem = $"ZeroTier network status on this server: {status}.";
        else if (!reachable) problem = online
            ? "This server cannot reach the ZeroTier network controller; branch PCs will soon stop accepting its traffic."
            : "This server's ZeroTier is offline (cannot reach ZeroTier's root servers). Check internet access and UDP 9993 (Sophos).";
        return new(true, true, online, status, reachable, latency, problem, now);
    }

    /// <summary>lastReceive is an epoch-milliseconds timestamp in JSON (older builds: milliseconds ago).</summary>
    private static bool IsRecent(JsonNode? value, DateTimeOffset now)
    {
        if (value is null || !long.TryParse(value.ToString(), out var v) || v <= 0) return false;
        var age = v > 1_000_000_000_000 ? now - DateTimeOffset.FromUnixTimeMilliseconds(v) : TimeSpan.FromMilliseconds(v);
        return age < TimeSpan.FromMinutes(5);
    }

    private static async Task<(JsonNode? Json, string? Error)> JsonAsync(string command, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(Cli) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in new[] { "-q", "-j", command }) psi.ArgumentList.Add(a);
        try
        {
            using var p = Process.Start(psi);
            if (p is null) return (null, "cannot start the ZeroTier CLI");
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(15)); // a hung service can block the CLI
            var stdout = p.StandardOutput.ReadToEndAsync(cts.Token);
            var stderr = p.StandardError.ReadToEndAsync(cts.Token);
            await p.WaitForExitAsync(cts.Token);
            var output = await stdout;
            var error = await stderr;
            return p.ExitCode == 0 ? (JsonNode.Parse(output), null) : (null, (error + output).Trim());
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return (null, "timeout"); }
        catch (Exception ex) when (ex is JsonException or System.ComponentModel.Win32Exception or InvalidOperationException) { return (null, ex.Message); }
    }

    /// <summary>Restart that also works when the service is hung ("cannot be stopped"): kill the process, start the service.</summary>
    public static async Task RestartAsync(CancellationToken ct)
    {
        foreach (var p in Process.GetProcessesByName("zerotier-one_x64"))
        {
            using (p)
            {
                try { p.Kill(entireProcessTree: true); await p.WaitForExitAsync(ct); }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            }
        }
        using var sc = new ServiceController(ServiceName);
        for (var i = 0; i < 30 && sc.Status is ServiceControllerStatus.StopPending or ServiceControllerStatus.Running; i++)
        {
            await Task.Delay(1000, ct);
            sc.Refresh();
        }
        if (sc.Status != ServiceControllerStatus.Running && sc.Status != ServiceControllerStatus.StartPending) sc.Start();
        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
    }
}
