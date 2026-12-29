using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;
using ServerGuard.Core.Software;

namespace ServerGuard.Agent.Install;

/// <summary>Scans one file with Microsoft Defender's command-line scanner before a technician install.</summary>
[SupportedOSPlatform("windows")]
public static partial class DefenderScan
{
    public static readonly TimeSpan Timeout = TimeSpan.FromMinutes(5);

    [GeneratedRegex(@"^\s*Threat\s*:\s*(?<name>.+?)\s*$", RegexOptions.Multiline)]
    private static partial Regex ThreatRx();

    /// <summary>MpCmdRun: exit 0 = nothing found, 2 = a threat was found; anything else = the scan did not run.</summary>
    public static (string Outcome, string? Threat) Parse(int exitCode, string output) => exitCode switch
    {
        0 => (ScanOutcomes.Clean, null),
        2 => (ScanOutcomes.Detected, ThreatRx().Match(output) is { Success: true } m ? m.Groups["name"].Value : "unknown threat"),
        _ => (ScanOutcomes.Unavailable, null),
    };

    public static async Task<(string Outcome, string? Threat)> RunAsync(string file, CancellationToken ct)
    {
        var exe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe");
        if (!File.Exists(exe)) return (ScanOutcomes.Unavailable, null);
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var a in new[] { "-Scan", "-ScanType", "3", "-File", file, "-DisableRemediation" }) psi.ArgumentList.Add(a);
        try
        {
            using var p = Process.Start(psi);
            if (p is null) return (ScanOutcomes.Unavailable, null);
            var stdout = p.StandardOutput.ReadToEndAsync(ct);
            var stderr = p.StandardError.ReadToEndAsync(ct);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(Timeout);
            try { await p.WaitForExitAsync(cts.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                p.Kill(true);
                return (ScanOutcomes.Unavailable, null);
            }
            return Parse(p.ExitCode, (await stdout) + (await stderr));
        }
        catch (System.ComponentModel.Win32Exception) { return (ScanOutcomes.Unavailable, null); }
    }
}
