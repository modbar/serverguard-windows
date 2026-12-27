using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ServerGuard.Network.Printers;

/// <summary>Validation and naming for printers, ports and Group Policy items (pure, unit-tested).</summary>
public static partial class PrinterRules
{
    [GeneratedRegex(@"^\\\\[A-Za-z0-9\-\.]{1,253}\\[^\\/:*?""<>|]{1,80}$")]
    private static partial Regex UncRegex();

    [GeneratedRegex(@"^[A-Za-z0-9]([A-Za-z0-9\-\.]{0,251}[A-Za-z0-9])?$")]
    private static partial Regex HostRegex();

    private static readonly char[] BadShareChars = ['\\', '/', ':', '*', '?', '"', '<', '>', '|', ';'];

    public static string ShareName(string? value)
    {
        var v = value?.Trim() ?? "";
        if (v.Length is 0 or > 80 || v.IndexOfAny(BadShareChars) >= 0 || v.StartsWith('.') || v.EndsWith('.') || v.Any(char.IsControl))
            throw new ArgumentException("Share name must be 1-80 characters without \\ / : * ? \" < > | ; and not start or end with a dot.");
        return v;
    }

    public static string Host(string? value)
    {
        var v = value?.Trim() ?? "";
        if (v.Contains(':') && IPAddress.TryParse(v, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6) return v;
        if (HostRegex().IsMatch(v)) return v;
        throw new ArgumentException("Printer address must be an IP address or a host name.");
    }

    public static string Unc(string? value)
    {
        var v = value?.Trim() ?? "";
        if (!UncRegex().IsMatch(v)) throw new ArgumentException(@"Printer path must look like \\server\printer.");
        return v;
    }

    public static string InfPath(string? value)
    {
        var v = value?.Trim() ?? "";
        var ok = v.Length is > 6 and < 260 && !v.StartsWith(@"\\", StringComparison.Ordinal) && Path.IsPathFullyQualified(v)
            && v.EndsWith(".inf", StringComparison.OrdinalIgnoreCase)
            && !v.Split('\\', '/').Any(s => s == "..") && v.IndexOfAny(['"', '*', '?', '<', '>', '|', ';']) < 0;
        if (!ok) throw new ArgumentException(@"Driver file must be a full path to an .inf file on this server, like C:\Drivers\HP\hpcu.inf.");
        return v;
    }

    public static string PortName(string? branchPrefix, string host) =>
        $"SG_{(string.IsNullOrWhiteSpace(branchPrefix) ? "GEN" : branchPrefix.Trim().ToUpperInvariant())}_{host.Replace(':', '-')}";

    public static Guid ItemUid(string unc, bool defaultItem) =>
        new(MD5.HashData(Encoding.UTF8.GetBytes((defaultItem ? "default:" : "printer:") + unc.Trim().ToLowerInvariant())));

    public static string HostOf(string unc) => unc.TrimStart('\\').Split('\\')[0];
}
