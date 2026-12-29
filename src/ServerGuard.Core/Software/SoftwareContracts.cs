using System.Text.RegularExpressions;

namespace ServerGuard.Core.Software;

/// <summary>How the agent tells whether a package is installed: a program in "Apps & features" whose name contains
/// <see cref="DisplayName"/> (and, optionally, whose version is at least <see cref="MinVersion"/>).</summary>
public sealed record PackageDetection(string DisplayName, string? MinVersion = null);

/// <summary>A package this computer must have. The agent downloads it from ServerGuard and checks the SHA-256 before running it.</summary>
/// <remarks><see cref="Action"/> "uninstall": remove the program (only sent to agents 1.8.0+, which understand it).
/// <see cref="Sources"/>: the branch distribution point to try before HQ (agents 1.26.0+).</remarks>
public sealed record AgentPackage(
    Guid Id, string Name, string Version, string Kind, string FileName, string Sha256, long Size, string InstallArgs, PackageDetection Detection,
    string Action = PackageActions.Install, string? UninstallArgs = null,
    IReadOnlyList<ServerGuard.Core.Distribution.PackageSource>? Sources = null);

public static class PackageActions
{
    public const string Install = "install";
    public const string Uninstall = "uninstall";
    public static bool IsValid(string? a) => a is Install or Uninstall;
}

public static class PackageKinds
{
    public const string Msi = "msi";
    public const string Exe = "exe";
    public static bool IsValid(string? k) => k is Msi or Exe;
}

public static class PackageStates
{
    public const string Installed = "installed";
    public const string Installing = "installing";
    public const string Failed = "failed";
    public const string Removing = "removing";
    public const string Removed = "removed";
    public static bool IsValid(string? s) => s is Installed or Installing or Failed or Removing or Removed;
}

public sealed record PackageStatusReport(Guid PackageId, string State, int? ExitCode, string? Message, DateTimeOffset At);

public static partial class PackageRules
{
    [GeneratedRegex(@"^[\p{L}\p{N} ._()+\-]{1,100}$")]
    private static partial Regex NameRx();

    public static bool IsName(string? s) => s is not null && NameRx().IsMatch(s);

    /// <summary>Installer arguments are passed as one argument string; refuse shell operators so they cannot chain commands.</summary>
    public static string CleanArgs(string? args)
    {
        var a = (args ?? "").Trim();
        if (a.Length > 500 || a.IndexOfAny(['&', '|', '<', '>', '^', '`', '\r', '\n']) >= 0)
            throw new ArgumentException("Installer arguments may not contain & | < > ^ ` or line breaks (max 500 characters).");
        return a;
    }

    /// <summary>"10.2.1" >= "10.2"; non-numeric parts are ignored.</summary>
    public static bool VersionAtLeast(string? installed, string? minimum)
    {
        if (string.IsNullOrWhiteSpace(minimum)) return true;
        if (string.IsNullOrWhiteSpace(installed)) return false;
        static int[] Parts(string v) => v.Split('.', '-', ' ').Select(p => int.TryParse(new string(p.TakeWhile(char.IsDigit).ToArray()), out var n) ? n : 0).ToArray();
        var a = Parts(installed);
        var b = Parts(minimum);
        for (var i = 0; i < Math.Max(a.Length, b.Length); i++)
        {
            var x = i < a.Length ? a[i] : 0;
            var y = i < b.Length ? b[i] : 0;
            if (x != y) return x > y;
        }
        return true;
    }
}
