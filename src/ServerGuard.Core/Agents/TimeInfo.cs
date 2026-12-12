using System.Text.RegularExpressions;

namespace ServerGuard.Core.Agents;

/// <summary>Clock and time-zone checks shared by the server and the agent (pure, unit-tested).</summary>
public static partial class TimeInfo
{
    /// <summary>How far the agent's clock is from the server's, in seconds (positive = agent ahead). Null for older agents.</summary>
    public static double? OffsetSeconds(DateTimeOffset? agentClock, DateTimeOffset received) =>
        agentClock is { } c ? Math.Round((c - received).TotalSeconds, 1) : null;

    /// <summary>A Windows time zone id this computer knows; also safe to pass to tzutil (no quotes or shell characters).</summary>
    public static bool IsValidZone(string? id)
    {
        if (string.IsNullOrWhiteSpace(id) || !ZoneChars().IsMatch(id)) return false;
        try { TimeZoneInfo.FindSystemTimeZoneById(id); return true; }
        catch (TimeZoneNotFoundException) { return false; }
        catch (InvalidTimeZoneException) { return false; }
    }

    [GeneratedRegex(@"^[A-Za-z0-9 ()+.\-_]{1,64}$")]
    private static partial Regex ZoneChars();
}
