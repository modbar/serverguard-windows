using System.Diagnostics;
using System.Runtime.Versioning;
using ServerGuard.Core.Agents;

namespace ServerGuard.Agent.Performance;

/// <summary>
/// The admin's one-click fixes. Every script here is fixed in the agent; the only input is the close-program argument, which
/// is parsed and checked against the running program before anything happens.
/// </summary>
[SupportedOSPlatform("windows")]
public static class Repairs
{
    private static int _systemRepairRunning;

    /// <summary>Warns the signed-in users, waits a minute, then closes the program if it is still the same one.</summary>
    public static async Task<(bool, string)> CloseProgramAsync(string? argument, PerformancePolicy? policy, CancellationToken ct)
    {
        if (!CloseProgramArgument.TryParse(argument, out var pid, out var name)) return (false, "Invalid program.");
        if (ProtectedProcesses.IsProtected(name, policy?.NeverTouch)) return (false, $"{name} is protected; ServerGuard never closes it.");
        Process p;
        try { p = Process.GetProcessById(pid); }
        catch (ArgumentException) { return (true, $"{name} is not running any more."); }
        using (p)
        {
            if (!string.Equals(p.ProcessName, ProtectedProcesses.Normalize(name), StringComparison.OrdinalIgnoreCase))
                return (false, $"Process {pid} is now {p.ProcessName}, not {name}. Nothing was closed.");
            await Probes.RunAsync("msg.exe", ["*", "/TIME:60", $"IT will close {name} in 1 minute. Save your work now."], TimeSpan.FromSeconds(30), ct);
            await Task.Delay(TimeSpan.FromMinutes(1), ct);
            p.Refresh();
            if (p.HasExited) return (true, $"{name} was closed on the computer before the minute ended.");
            try
            {
                p.Kill();
                using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
                wait.CancelAfter(TimeSpan.FromSeconds(15));
                await p.WaitForExitAsync(wait.Token);
                return (true, $"{name} was closed.");
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or OperationCanceledException)
            {
                return (false, $"Could not close {name}: {ex.Message}");
            }
        }
    }

    /// <summary>DISM repairs Windows' own copy of its files first, then sfc checks the files in use against it. Takes up to 2.5 hours.</summary>
    public static async Task<(bool, string)> SystemAsync(CancellationToken ct)
    {
        if (Interlocked.Exchange(ref _systemRepairRunning, 1) == 1) return (false, "A system file repair is already running on this computer.");
        try
        {
            var sys = Environment.SystemDirectory;
            var dism = await Probes.RunAsync(Path.Combine(sys, "dism.exe"), ["/Online", "/Cleanup-Image", "/RestoreHealth", "/English"], TimeSpan.FromMinutes(90), ct);
            var sfc = await Probes.RunAsync(Path.Combine(sys, "sfc.exe"), ["/scannow"], TimeSpan.FromMinutes(60), ct);
            return (sfc.Ok, $"DISM: {Tail(dism.Output)}\n\nSFC: {Tail(sfc.Output)}");
        }
        finally { Interlocked.Exchange(ref _systemRepairRunning, 0); }
    }

    private const string WindowsUpdateScript = """
        $ErrorActionPreference = 'Continue'
        $svc = 'wuauserv', 'bits', 'cryptsvc', 'msiserver'
        Stop-Service $svc -Force -ErrorAction SilentlyContinue
        Get-ChildItem $env:SystemRoot -Directory -Filter 'SoftwareDistribution.sg-*' | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Get-ChildItem "$env:SystemRoot\System32" -Directory -Filter 'catroot2.sg-*' | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        $stamp = Get-Date -Format yyyyMMddHHmmss
        $ok = $true
        foreach ($d in "$env:SystemRoot\SoftwareDistribution", "$env:SystemRoot\System32\catroot2") {
          $leaf = Split-Path $d -Leaf
          if (Test-Path $d) {
            try { Rename-Item $d "$leaf.sg-$stamp" -ErrorAction Stop; "Reset $leaf" }
            catch { $ok = $false; "Could not reset ${leaf}: $($_.Exception.Message)" }
          }
        }
        foreach ($s in $svc) { $x = Get-Service $s -ErrorAction SilentlyContinue; if ($x -and $x.StartType -ne 'Disabled') { Start-Service $s -ErrorAction SilentlyContinue } }
        'Services: ' + ((Get-Service $svc -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ', ')
        if (-not $ok) { exit 1 }
        """;

    /// <summary>Stops the update services, sets the download cache and catalog aside (renamed, the previous copy removed) and starts them again.
    /// A service that is disabled (updates turned off from ServerGuard) stays off.</summary>
    public static Task<(bool Ok, string Output)> WindowsUpdateAsync(CancellationToken ct) => PowerShell(WindowsUpdateScript, TimeSpan.FromMinutes(10), ct);

    private const string PrinterScript = """
        $ErrorActionPreference = 'Stop'
        $q = "$env:SystemRoot\System32\spool\PRINTERS"
        try {
          Stop-Service Spooler -Force
          $jobs = @(Get-ChildItem $q -File -ErrorAction SilentlyContinue)
          $jobs | Remove-Item -Force
          Start-Service Spooler
          "Print Spooler restarted; $($jobs.Count) stuck job file(s) cleared."
        } catch { Start-Service Spooler -ErrorAction SilentlyContinue; "Failed: $($_.Exception.Message)"; exit 1 }
        """;

    /// <summary>Restarts the Print Spooler and clears its queue (stuck jobs are deleted).</summary>
    public static Task<(bool Ok, string Output)> PrinterAsync(CancellationToken ct) => PowerShell(PrinterScript, TimeSpan.FromMinutes(3), ct);

    /// <summary>Flushes the DNS cache, renews DHCP addresses and registers the computer in DNS again.</summary>
    public static async Task<(bool, string)> NetworkAsync(CancellationToken ct)
    {
        var ipconfig = Path.Combine(Environment.SystemDirectory, "ipconfig.exe");
        var flush = await Probes.RunAsync(ipconfig, ["/flushdns"], TimeSpan.FromSeconds(30), ct);
        var renew = await Probes.RunAsync(ipconfig, ["/renew"], TimeSpan.FromMinutes(2), ct);
        var register = await Probes.RunAsync(ipconfig, ["/registerdns"], TimeSpan.FromSeconds(30), ct);
        static string Short(string s) => string.Join(' ', s.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Take(3));
        return (flush.Ok, $"DNS cache: {Short(flush.Output)}\nRenew: {(renew.Ok ? "done" : Tail(renew.Output, 400))}\nRegister DNS: {Short(register.Output)}");
    }

    /// <summary>Old temp files now, whatever the free space.</summary>
    public static (bool, string) CleanDisk(PerformancePolicy? policy)
    {
        var before = PerformanceManager.SystemDriveFreePercent();
        var (files, bytes) = PerformanceManager.CleanTemp(policy?.TempAgeDays ?? new PerformancePolicy().TempAgeDays, DateTimeOffset.UtcNow);
        var after = PerformanceManager.SystemDriveFreePercent();
        var drive = Path.GetPathRoot(Environment.SystemDirectory)!.TrimEnd('\\');
        return (true, $"{files} files, {PerformanceManager.Size(bytes)} freed. Free space on {drive}: {before:0}% -> {after:0}%");
    }

    private static Task<(bool Ok, string Output)> PowerShell(string script, TimeSpan timeout, CancellationToken ct) =>
        Probes.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Probes.Encode(script)], timeout, ct);

    /// <summary>The end of a long tool output (sfc writes UTF-16, which reads as letters with NULs between them).</summary>
    private static string Tail(string output, int max = 700)
    {
        var lines = output.Replace("\0", "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(l => !l.Contains('%') || !l.Contains('['));  // progress bars
        var text = string.Join('\n', lines).Trim();
        return text.Length <= max ? text : "…" + text[^max..];
    }
}
