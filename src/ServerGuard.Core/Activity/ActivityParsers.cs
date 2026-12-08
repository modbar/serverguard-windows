using System.Text;
using System.Text.RegularExpressions;

namespace ServerGuard.Core.Activity;

/// <summary>Parses the "Mark of the Web" (file:Zone.Identifier stream) Windows writes on every downloaded file.</summary>
public static class ZoneIdentifier
{
    public sealed record Info(int? ZoneId, string? HostUrl, string? ReferrerUrl);

    public static Info? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        int? zone = null;
        string? host = null, referrer = null;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            var key = line[..eq].Trim();
            var value = line[(eq + 1)..].Trim();
            if (key.Equals("ZoneId", StringComparison.OrdinalIgnoreCase) && int.TryParse(value, out var z)) zone = z;
            else if (key.Equals("HostUrl", StringComparison.OrdinalIgnoreCase)) host = value;
            else if (key.Equals("ReferrerUrl", StringComparison.OrdinalIgnoreCase)) referrer = value;
        }
        return zone is null && host is null ? null : new Info(zone, NullIfBlank(host), NullIfBlank(referrer));
    }

    private static string? NullIfBlank(string? s) => string.IsNullOrWhiteSpace(s) || s == "about:internet" ? null : s;
}

/// <summary>Minimal reader for Windows shortcut (.lnk) files: the target path of the "Recent" items.</summary>
public static class ShellLink
{
    public sealed record Target(string Path, bool IsDirectory);

    public static Target? Read(ReadOnlySpan<byte> d)
    {
        try
        {
            if (d.Length < 0x4C || BitConverter.ToUInt32(d[..4]) != 0x4C) return null;
            var flags = BitConverter.ToUInt32(d[0x14..]);
            var attributes = BitConverter.ToUInt32(d[0x18..]);
            var isDir = (attributes & 0x10) != 0;
            var pos = 0x4C;
            if ((flags & 0x1) != 0) pos += 2 + BitConverter.ToUInt16(d[pos..]); // HasLinkTargetIDList
            if ((flags & 0x2) == 0) return null;                                 // no LinkInfo
            var info = d[pos..];
            var infoFlags = BitConverter.ToUInt32(info[8..]);
            var headerSize = BitConverter.ToUInt32(info[4..]);
            string? path = null;
            if ((infoFlags & 0x1) != 0) // VolumeIDAndLocalBasePath
            {
                var localOffset = (int)BitConverter.ToUInt32(info[16..]);
                path = headerSize >= 0x24 && BitConverter.ToUInt32(info[28..]) is var uOff && uOff != 0
                    ? Utf16(info[(int)uOff..])
                    : Ansi(info[localOffset..]);
            }
            else if ((infoFlags & 0x2) != 0) // CommonNetworkRelativeLink (\\server\share)
            {
                var cnrOffset = (int)BitConverter.ToUInt32(info[20..]);
                var cnr = info[cnrOffset..];
                var netName = Ansi(cnr[(int)BitConverter.ToUInt32(cnr[8..])..]);
                path = netName;
            }
            var suffixOffset = (int)BitConverter.ToUInt32(info[24..]);
            var suffix = suffixOffset > 0 ? Ansi(info[suffixOffset..]) : "";
            if (path is null) return null;
            if (suffix.Length > 0) path = path.TrimEnd('\\') + "\\" + suffix;
            return path.Length == 0 ? null : new Target(path, isDir);
        }
        catch (ArgumentOutOfRangeException) { return null; }
        catch (ArgumentException) { return null; }
    }

    private static string Ansi(ReadOnlySpan<byte> s)
    {
        var end = s.IndexOf((byte)0);
        return Encoding.Latin1.GetString(end < 0 ? s : s[..end]);
    }

    private static string Utf16(ReadOnlySpan<byte> s)
    {
        for (var i = 0; i + 1 < s.Length; i += 2)
            if (s[i] == 0 && s[i + 1] == 0) return Encoding.Unicode.GetString(s[..i]);
        return Encoding.Unicode.GetString(s);
    }
}

/// <summary>Parses query lines of the Windows DNS Server debug log (dns.log).</summary>
public static partial class DnsDebugLog
{
    public sealed record Query(string ClientIp, string Name, string Type);

    // ... PACKET  000001D5 UDP Rcv 192.168.1.20    3f1a   Q [0001   D   NOERROR] A      (3)www(6)google(3)com(0)
    [GeneratedRegex(@"\b(?:UDP|TCP)\s+Rcv\s+(?<ip>[0-9A-Fa-f\.:]+)\s+[0-9A-Fa-f]+\s+(?<resp>R)?\s*Q\s+\[[^\]]*\]\s+(?<type>\w+)\s+(?<name>\S+)")]
    private static partial Regex Line();

    [GeneratedRegex(@"\((\d+)\)")]
    private static partial Regex Label();

    public static Query? Parse(string line)
    {
        var m = Line().Match(line);
        if (!m.Success || m.Groups["resp"].Success) return null; // responses are not user lookups
        var name = Label().Replace(m.Groups["name"].Value, ".").Trim('.').ToLowerInvariant();
        return name.Length == 0 ? null : new Query(m.Groups["ip"].Value, name, m.Groups["type"].Value.ToUpperInvariant());
    }

    /// <summary>Lookups worth showing: real names, not reverse/service/infrastructure lookups or the company's own domain.</summary>
    public static bool IsInteresting(Query q, IEnumerable<string> internalSuffixes)
    {
        if (q.Type is not ("A" or "AAAA" or "CNAME" or "HTTPS")) return false;
        var n = q.Name;
        if (!n.Contains('.') || n.EndsWith(".arpa", StringComparison.Ordinal) || n.EndsWith(".local", StringComparison.Ordinal)
            || n.StartsWith('_') || n.StartsWith("wpad", StringComparison.Ordinal) || n.StartsWith("isatap", StringComparison.Ordinal))
            return false;
        return !internalSuffixes.Any(s => s.Length > 0 && (n == s || n.EndsWith("." + s, StringComparison.Ordinal)));
    }
}

public static class BrowserTime
{
    private static readonly DateTimeOffset Epoch1601 = new(1601, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Chromium (Chrome/Edge/Brave): microseconds since 1601-01-01 UTC.</summary>
    public static DateTimeOffset FromChromium(long microseconds) => Epoch1601.AddTicks(microseconds * 10);

    public static long ToChromium(DateTimeOffset t) => (t - Epoch1601).Ticks / 10;

    /// <summary>Firefox: microseconds since the Unix epoch.</summary>
    public static DateTimeOffset FromFirefox(long microseconds) => DateTimeOffset.UnixEpoch.AddTicks(microseconds * 10);

    public static long ToFirefox(DateTimeOffset t) => (t - DateTimeOffset.UnixEpoch).Ticks / 10;

    /// <summary>Only real web pages (no browser-internal, extension, file or data URLs).</summary>
    public static bool IsWebUrl(string? url) =>
        url is not null && (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("https://", StringComparison.OrdinalIgnoreCase));
}

/// <summary>Files that are noise in user-folder monitoring (Office lock files, temp files, shell metadata).</summary>
public static class FileNoise
{
    private static readonly string[] Extensions = [".tmp", ".crdownload", ".part", ".partial", ".download", ".lnk", ".ini", ".db", ".~tmp"];

    public static bool IsNoise(string path)
    {
        var name = Path.GetFileName(path);
        if (name.Length == 0 || name.StartsWith("~$", StringComparison.Ordinal) || name.StartsWith("~", StringComparison.Ordinal)
            || name.StartsWith(".~lock", StringComparison.Ordinal))
            return true;
        if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase) || name.Equals("thumbs.db", StringComparison.OrdinalIgnoreCase)) return true;
        var ext = Path.GetExtension(name);
        return Extensions.Contains(ext, StringComparer.OrdinalIgnoreCase) || (ext.Length == 0 && name.Length == 8 && name.All(char.IsAsciiHexDigit));
    }
}
