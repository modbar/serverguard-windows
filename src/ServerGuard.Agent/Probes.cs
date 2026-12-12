using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using ServerGuard.Core.Agents;

namespace ServerGuard.Agent;

/// <summary>Runs Windows tools with fixed arguments. Nothing the server sends is ever executed as a script.</summary>
[SupportedOSPlatform("windows")]
public static class Probes
{
    // Fixed script (no external input): Defender status + newest installed update, as one JSON object.
    private const string StatusScript = """
        $ErrorActionPreference = 'SilentlyContinue'
        $s = Get-MpComputerStatus
        $threats = @(Get-MpThreatDetection | Where-Object { -not $_.ActionSuccess }).Count
        $hf = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
        [pscustomobject]@{
          av = [bool]$s.AntivirusEnabled; rt = [bool]$s.RealTimeProtectionEnabled; age = [int]$s.AntivirusSignatureAge
          ver = "$($s.AntivirusSignatureVersion)"; tamper = [bool]$s.IsTamperProtected; threats = $threats
          quick = if ($s.QuickScanEndTime) { $s.QuickScanEndTime.ToUniversalTime().ToString('o') } else { $null }
          hotfix = if ($hf) { $hf.InstalledOn.ToUniversalTime().ToString('o') } else { $null }
          hasDefender = [bool]$s
        } | ConvertTo-Json -Compress
        """;

    public static async Task<(DefenderStatus? Defender, DateTimeOffset? LastUpdate)> StatusAsync(CancellationToken ct)
    {
        var (ok, output) = await RunAsync("powershell.exe",
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Encode(StatusScript)], TimeSpan.FromMinutes(2), ct);
        if (!ok) return (null, null);
        try
        {
            var json = output.Trim().Split('\n').Last(l => l.TrimStart().StartsWith('{'));
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            DateTimeOffset? Date(string p) => r.TryGetProperty(p, out var v) && v.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(v.GetString(), out var d) ? d : null;
            DefenderStatus? defender = r.GetProperty("hasDefender").GetBoolean()
                ? new DefenderStatus(r.GetProperty("av").GetBoolean(), r.GetProperty("rt").GetBoolean(), r.GetProperty("age").GetInt32(),
                    r.GetProperty("ver").GetString(), Date("quick"), r.GetProperty("threats").GetInt32(), r.GetProperty("tamper").GetBoolean())
                : null;
            return (defender, Date("hotfix"));
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException)
        {
            AgentLog.Write("Status probe parse failed: " + ex.Message);
            return (null, null);
        }
    }

    public static async Task<CommandResult> ExecuteAsync(AgentCommand cmd, CancellationToken ct)
    {
        (bool Ok, string Output) r = cmd.Type switch
        {
            AgentCommandTypes.Restart => await RunAsync("shutdown.exe", ["/r", "/t", "60", "/d", "p:4:1", "/c", "ServerGuard: IT restarts this computer in 1 minute. Save your work."], TimeSpan.FromSeconds(30), ct),
            AgentCommandTypes.Shutdown => await RunAsync("shutdown.exe", ["/s", "/t", "60", "/d", "p:4:1", "/c", "ServerGuard: IT shuts down this computer in 1 minute. Save your work."], TimeSpan.FromSeconds(30), ct),
            AgentCommandTypes.Message => await RunAsync("msg.exe", ["*", "/TIME:600", Sanitize(cmd.Argument)], TimeSpan.FromSeconds(30), ct),
            AgentCommandTypes.DefenderQuickScan => Detached("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "Start-MpScan -ScanType QuickScan"]),
            AgentCommandTypes.DefenderFullScan => Detached("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "Start-MpScan -ScanType FullScan"]),
            AgentCommandTypes.DefenderUpdate => await RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "Update-MpSignature"], TimeSpan.FromMinutes(15), ct),
            AgentCommandTypes.GpUpdate => await RunAsync("gpupdate.exe", ["/force"], TimeSpan.FromMinutes(5), ct),
            AgentCommandTypes.Inventory => (true, "Inventory will be sent with the next report."),
            AgentCommandTypes.TimeResync => await TimeResyncAsync(ct),
            _ => (false, $"Unknown command '{cmd.Type}'."),
        };
        var output = r.Output.Length > 2000 ? r.Output[..2000] : r.Output;
        return new CommandResult(cmd.Id, r.Ok, output.Trim(), DateTimeOffset.UtcNow);
    }

    private static string W32tm => Path.Combine(Environment.SystemDirectory, "w32tm.exe");

    /// <summary>Back to the domain hierarchy (a PC may have been pointed at an internet server by hand), then sync now.</summary>
    private static async Task<(bool, string)> TimeResyncAsync(CancellationToken ct)
    {
        var config = await RunAsync(W32tm, ["/config", "/syncfromflags:domhier", "/update"], TimeSpan.FromSeconds(30), ct);
        var resync = await RunAsync(W32tm, ["/resync", "/force"], TimeSpan.FromSeconds(60), ct);
        return (resync.Ok, (config.Output.Trim() + "\n" + resync.Output.Trim()).Trim());
    }

    /// <summary>Where Windows Time syncs from, e.g. "DC1.corp.contoso.com" or "Local CMOS Clock".</summary>
    public static async Task<string?> TimeSourceAsync(CancellationToken ct)
    {
        var (ok, output) = await RunAsync(W32tm, ["/query", "/source"], TimeSpan.FromSeconds(15), ct);
        var line = output.Trim();
        return ok && line.Length is > 0 and <= 200 ? line : null;
    }

    private static string Sanitize(string? text)
    {
        var t = new string((text ?? "").Where(c => !char.IsControl(c)).ToArray()).Trim();
        return t.Length == 0 ? "Message from IT" : t[..Math.Min(250, t.Length)];
    }

    private static string Encode(string script) => Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

    private static (bool, string) Detached(string exe, string[] args)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi);
        return (p is not null, p is null ? "could not start" : "started (runs in the background)");
    }

    public static async Task<(bool Ok, string Output)> RunAsync(string exe, string[] args, TimeSpan timeout, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        try
        {
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync(ct);
            var stderr = p.StandardError.ReadToEndAsync(ct);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            try { await p.WaitForExitAsync(cts.Token); }
            catch (OperationCanceledException) { p.Kill(true); return (false, "timed out"); }
            return (p.ExitCode == 0, (await stdout) + (await stderr));
        }
        catch (System.ComponentModel.Win32Exception ex) { return (false, ex.Message); }
    }
}
