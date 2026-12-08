using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ServerGuard.Agent.Software;

/// <summary>A program's uninstall information from "Apps & features" (the Uninstall registry keys).</summary>
public sealed record UninstallEntry(string Name, string? ProductCode, string? QuietUninstallString, string? UninstallString);

/// <summary>Finds how to remove a program and builds a silent uninstall command.</summary>
[SupportedOSPlatform("windows")]
public static partial class Uninstaller
{
    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    [GeneratedRegex(@"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")]
    private static partial Regex ProductCodeRx();

    public static UninstallEntry? Find(string displayName)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var root = hklm.OpenSubKey(UninstallKey);
            if (root is null) continue;
            foreach (var sub in root.GetSubKeyNames())
            {
                using var k = root.OpenSubKey(sub);
                if (k?.GetValue("DisplayName") is not string name || !name.Contains(displayName, StringComparison.OrdinalIgnoreCase)) continue;
                var msi = k.GetValue("WindowsInstaller") is int w && w == 1 && ProductCodeRx().IsMatch(sub) ? sub : null;
                return new UninstallEntry(name, msi, k.GetValue("QuietUninstallString") as string, k.GetValue("UninstallString") as string);
            }
        }
        return null;
    }

    /// <summary>Splits a registry command line into the program and its arguments.</summary>
    public static (string Exe, string Args) Split(string commandLine)
    {
        var c = commandLine.Trim();
        if (c.StartsWith('"'))
        {
            var end = c.IndexOf('"', 1);
            return end < 0 ? (c.Trim('"'), "") : (c[1..end], c[(end + 1)..].Trim());
        }
        var exe = c.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exe > 0) return (c[..(exe + 4)], c[(exe + 4)..].Trim());
        var space = c.IndexOf(' ');
        return space < 0 ? (c, "") : (c[..space], c[(space + 1)..].Trim());
    }

    /// <summary>
    /// MSI products: msiexec /x {code} /qn. Otherwise the program's own quiet uninstall command, or its uninstall
    /// command plus the package's silent switches (e.g. /S). Null when the program has no uninstall command.
    /// </summary>
    public static ProcessStartInfo? Command(UninstallEntry e, string? uninstallArgs, string logFile)
    {
        var msiexec = Path.Combine(Environment.SystemDirectory, "msiexec.exe");
        var code = e.ProductCode
                   ?? (e.UninstallString is { } u && u.Contains("msiexec", StringComparison.OrdinalIgnoreCase) && ProductCodeRx().Match(u) is { Success: true } m ? m.Value : null);
        if (code is not null)
            return new ProcessStartInfo(msiexec, $"/x {code} /qn /norestart /l*v \"{logFile}\"") { UseShellExecute = false, CreateNoWindow = true };
        string exe, args;
        if (!string.IsNullOrWhiteSpace(e.QuietUninstallString)) (exe, args) = Split(e.QuietUninstallString);
        else if (!string.IsNullOrWhiteSpace(e.UninstallString))
        {
            (exe, args) = Split(e.UninstallString);
            args = $"{args} {uninstallArgs}".Trim();
        }
        else return null;
        return new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(exe) is { Length: > 0 } d ? d : Environment.SystemDirectory };
    }
}
