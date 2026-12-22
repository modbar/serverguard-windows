using System.Net;
using System.Xml.Linq;

namespace ServerGuard.Core.Security;

/// <summary>
/// One access to a ransomware decoy file, read from the Security log: event 5145 (over a share: user + client IP) or
/// 4663 (on the server itself: user + program). Action is read, write or delete; Source is share or local.
/// </summary>
public sealed record DecoyAccess(
    DateTimeOffset At, string Path, string Action, string Source, string? User, string? Ip, string? Process,
    string? Device = null, bool KnownIp = false, string Verdict = "", bool ZeroTier = false);

public enum DecoyVerdict { Trusted, Mistake, Unknown, Change, LocalProgram }

public static class DecoyEvents
{
    /// <summary>A 5145 (Detailed File Share) event on one of <paramref name="decoyPaths"/>, or null.</summary>
    public static DecoyAccess? Parse5145(string xml, DateTime? time, IReadOnlySet<string> decoyPaths)
    {
        var d = Data(xml);
        var local = Get(d, "ShareLocalPath")?.Replace(@"\??\", "").TrimEnd('\\');
        var relative = Get(d, "RelativeTargetName")?.TrimStart('\\');
        if (local is null || relative is null) return null;
        var path = decoyPaths.FirstOrDefault(p => p.Equals(System.IO.Path.Combine(local, relative), StringComparison.OrdinalIgnoreCase));
        if (path is null || ActionOf(Get(d, "AccessMask")) is not { } action) return null;
        return new DecoyAccess(At(time), path, action, "share", UserOf(d), Get(d, "IpAddress")?.Replace("::ffff:", ""), null);
    }

    /// <summary>A 4663 (File System) event on a decoy by a program on the server, or null (ServerGuard's own reads are skipped).</summary>
    public static DecoyAccess? Parse4663(string xml, DateTime? time, IReadOnlySet<string> decoyPaths, string ownProcessPath)
    {
        var d = Data(xml);
        var obj = Get(d, "ObjectName");
        var path = obj is null ? null : decoyPaths.FirstOrDefault(p => p.Equals(obj, StringComparison.OrdinalIgnoreCase));
        var process = Get(d, "ProcessName");
        if (path is null || ActionOf(Get(d, "AccessMask")) is not { } action) return null;
        if (process is not null && process.Equals(ownProcessPath, StringComparison.OrdinalIgnoreCase)) return null;
        return new DecoyAccess(At(time), path, action, "local", UserOf(d), null, process);
    }

    /// <summary>Folds a burst (Explorer opens a file several times) into one access with the strongest action.</summary>
    public static IReadOnlyList<DecoyAccess> Merge(IEnumerable<DecoyAccess> items, TimeSpan window)
    {
        var result = new List<DecoyAccess>();
        foreach (var a in items.OrderBy(a => a.At))
        {
            var i = result.FindLastIndex(r => Same(r, a) && a.At - r.At <= window);
            if (i < 0) result.Add(a);
            else if (Rank(a.Action) > Rank(result[i].Action)) result[i] = result[i] with { Action = a.Action };
        }
        return result;
    }

    private static bool Same(DecoyAccess x, DecoyAccess y) =>
        x.Path.Equals(y.Path, StringComparison.OrdinalIgnoreCase) && string.Equals(x.User, y.User, StringComparison.OrdinalIgnoreCase)
        && x.Ip == y.Ip && string.Equals(x.Process, y.Process, StringComparison.OrdinalIgnoreCase);

    private static int Rank(string action) => action switch { "delete" => 2, "write" => 1, _ => 0 };

    private static string? ActionOf(string? mask)
    {
        if (mask is null || !uint.TryParse(mask.Replace("0x", ""), System.Globalization.NumberStyles.HexNumber, null, out var m)) return null;
        return (m & 0x10000) != 0 ? "delete" : (m & 0x6) != 0 ? "write" : (m & 0x1) != 0 ? "read" : null;
    }

    private static string? UserOf(Dictionary<string, string> d)
    {
        var user = Get(d, "SubjectUserName");
        if (user is null || user.EndsWith('$')) return null;
        return Get(d, "SubjectDomainName") is { } dom ? $"{dom}\\{user}" : user;
    }

    private static DateTimeOffset At(DateTime? t) => t is { } v ? new DateTimeOffset(v.ToUniversalTime(), TimeSpan.Zero) : DateTimeOffset.UtcNow;

    private static Dictionary<string, string> Data(string xml) =>
        XElement.Parse(xml).Descendants().Where(e => e.Name.LocalName == "Data" && e.Attribute("Name") is not null)
            .GroupBy(e => e.Attribute("Name")!.Value, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Value, StringComparer.OrdinalIgnoreCase);

    private static string? Get(Dictionary<string, string> d, string key) => d.TryGetValue(key, out var v) && v is { Length: > 0 } and not "-" ? v : null;
}

public static class KnownIps
{
    /// <summary>True when <paramref name="ip"/> equals an address or falls in a CIDR range of <paramref name="ipsOrCidrs"/>.</summary>
    public static bool Matches(string ip, IEnumerable<string> ipsOrCidrs)
    {
        if (!IPAddress.TryParse(ip.Replace("::ffff:", ""), out var addr)) return false;
        if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
        foreach (var entry in ipsOrCidrs)
        {
            var e = entry.Trim();
            if (e.Contains('/') ? IPNetwork.TryParse(e, out var net) && net.Contains(addr) : IPAddress.TryParse(e, out var one) && one.Equals(addr))
                return true;
        }
        return false;
    }
}

public static class DecoyClassifier
{
    public static (DecoyVerdict Verdict, DetectionSeverity Severity) Classify(DecoyAccess a, bool knownIp, IReadOnlyList<string> trustedPrograms)
    {
        if (a.Process is { } p && trustedPrograms.Any(t => ProgramName(t).Equals(ProgramName(p), StringComparison.OrdinalIgnoreCase)))
            return (DecoyVerdict.Trusted, DetectionSeverity.Low);
        if (a.Action is "write" or "delete") return (DecoyVerdict.Change, DetectionSeverity.Critical);
        if (a.Source == "share" && !knownIp) return (DecoyVerdict.Unknown, DetectionSeverity.Critical);
        if (a.Source == "local") return (DecoyVerdict.LocalProgram, DetectionSeverity.Medium);
        return (DecoyVerdict.Mistake, DetectionSeverity.Medium);
    }

    /// <summary>"C:\Backup\Agent.EXE" and "agent.exe" both become "Agent"/"agent".</summary>
    public static string ProgramName(string p)
    {
        var name = System.IO.Path.GetFileName(p.Trim());
        return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
    }
}

public static class DecoyAlerts
{
    public static string Key(DecoyAccess a) => $"canary:{a.Path}:{a.User ?? a.Ip ?? a.Process ?? "?"}";

    public static string Title(DecoyAccess a, DecoyVerdict v) => v switch
    {
        DecoyVerdict.Unknown => $"Decoy touched from unknown IP {a.Ip}",
        DecoyVerdict.Change => $"Decoy {(a.Action == "delete" ? "deleted" : "changed")} by {a.User ?? a.Ip ?? Prog(a)}",
        DecoyVerdict.LocalProgram => $"Decoy opened by program {Prog(a)} on the server",
        _ => $"Decoy opened by {a.User ?? a.Ip} (by mistake?)",
    };

    public static string Detail(DecoyAccess a)
    {
        var parts = new List<string> { $"Decoy {a.Path} was {(a.Action == "read" ? "opened" : a.Action == "write" ? "changed" : "deleted")}" };
        if (a.User is { } u) parts.Add($"user {u}");
        if (a.Ip is { } ip) parts.Add($"IP {ip}" + (a.KnownIp ? "" : " (unknown)"));
        if (a.Device is { } d) parts.Add($"device {d}");
        if (a.Process is { } p) parts.Add($"program {p}");
        return string.Join(", ", parts) + ".";
    }

    private static string Prog(DecoyAccess a) => a.Process is { } p ? System.IO.Path.GetFileName(p) : "?";
}
