using System.Text.RegularExpressions;

namespace ServerGuard.Core.Join;

// Wire contracts between ServerGuard.Join.exe (run on a new PC) and the ServerGuard API.

/// <param name="ZeroTierNetworkId">The ZeroTier network the PC joined (tool 1.8.0+); several networks can be in use.</param>
/// <param name="Key">Branch join key (identifies the branch; shown on the "Join devices" page).</param>
public sealed record JoinRequest(
    string Key, string CurrentName, string? Os, string? Edition, string? Serial, IReadOnlyList<string> Macs, string? ZeroTierNodeId, string ToolVersion,
    string? ZeroTierNetworkId = null);

/// <param name="Blob">Offline domain join file (djoin /provision output, base64). Contains the new computer account's secret:
/// it is applied with djoin /requestODJ and deleted; no domain password ever reaches the PC.</param>
public sealed record JoinResponse(
    Guid RequestId, string ComputerName, string Domain, string? Ou, string Blob, IReadOnlyList<string> DnsServers,
    string? AgentServer, string? AgentKey, string? AgentThumbprint);

public sealed record JoinCompletion(string Key, Guid RequestId, bool Success, string? Message);

public sealed record JoinError(string Error);

public static partial class JoinNaming
{
    /// <summary>Branch prefix: 2-7 letters/digits, so PREFIX-PC-NNNN fits NetBIOS's 15 characters.</summary>
    [GeneratedRegex("^[A-Za-z][A-Za-z0-9]{1,6}$")]
    private static partial Regex PrefixRx();

    public static string ValidatePrefix(string? prefix)
    {
        var p = (prefix ?? "").Trim().ToUpperInvariant();
        if (!PrefixRx().IsMatch(p)) throw new ArgumentException("The prefix must be 2-7 letters or digits and start with a letter (e.g. CAI).");
        return p;
    }

    public static string Format(string prefix, int number) => $"{prefix}-PC-{number:000}";

    /// <summary>Next free PREFIX-PC-NNN: above both the stored counter and every existing name with that pattern.</summary>
    public static (string Name, int Number) Next(string prefix, int counter, IEnumerable<string> existingNames)
    {
        var used = new HashSet<string>(existingNames, StringComparer.OrdinalIgnoreCase);
        var pattern = new Regex($"^{Regex.Escape(prefix)}-PC-(\\d+)$", RegexOptions.IgnoreCase);
        var max = used.Select(n => pattern.Match(n)).Where(m => m.Success).Select(m => int.Parse(m.Groups[1].Value)).DefaultIfEmpty(0).Max();
        var n = Math.Max(counter, max + 1);
        while (used.Contains(Format(prefix, n))) n++;
        var name = Format(prefix, n);
        if (name.Length > 15) throw new InvalidOperationException($"Computer name {name} is longer than 15 characters; use a shorter prefix.");
        return (name, n);
    }
}

public static partial class ZeroTierIds
{
    [GeneratedRegex("^[0-9a-f]{16}$")]
    private static partial Regex NetworkRx();

    [GeneratedRegex("^[0-9a-f]{10}$")]
    private static partial Regex NodeRx();

    public static bool IsNetworkId(string? s) => s is not null && NetworkRx().IsMatch(s);
    public static bool IsNodeId(string? s) => s is not null && NodeRx().IsMatch(s);
}
