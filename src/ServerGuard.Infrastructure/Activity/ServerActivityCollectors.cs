using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Text;
using System.Xml.Linq;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Activity;
using ActivityEvent = ServerGuard.Core.Activity.ActivityEvent;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Activity;

public sealed record ServerActivityStatus(bool ShareAuditEnabled, string? ShareAuditError, bool DnsInstalled, bool DnsLoggingEnabled, string? DnsLogPath, string? DnsError);

/// <summary>
/// Server-side activity sources: file share access (Security event 5145, "Detailed File Share" auditing) and DNS
/// lookups of every client (DNS Server debug log). Neither needs the agent.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ServerActivityCollectors(IPowerShellExecutor ps, ILogger<ServerActivityCollectors> logger)
{
    /// <summary>Audit subcategory "Detailed File Share".</summary>
    public const string DetailedFileShareGuid = "{0CCE9244-69AE-11D9-BED3-505054503030}";
    private static readonly HashSet<string> SystemShares = new(StringComparer.OrdinalIgnoreCase) { "IPC$", "ADMIN$", "SYSVOL", "NETLOGON", "print$" };

    private long? _shareCursor;
    private long _dnsOffset = -1;
    private readonly Dictionary<string, DateTimeOffset> _seen = new(StringComparer.OrdinalIgnoreCase);

    public string DnsLogPath => JsonFile.PathOf("dns", "dns.log");

    // ---------------- file shares ----------------

    public IReadOnlyList<ActivityEvent> ReadShareAccess(int max = 20_000)
    {
        var events = new List<ActivityEvent>();
        var position = _shareCursor is { } c ? $"EventRecordID>{c}" : "TimeCreated[timediff(@SystemTime) <= 600000]";
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, $"*[System[EventID=5145 and {position}]]"));
        var count = 0;
        for (var rec = reader.ReadEvent(); rec is not null && count < max; rec = reader.ReadEvent(), count++)
        {
            using (rec)
            {
                if (rec.RecordId is { } rid && rid > (_shareCursor ?? 0)) _shareCursor = rid;
                if (ParseShareEvent(rec.ToXml(), rec.TimeCreated) is { } e && FirstInWindow($"share|{e.User}|{e.Target}|{e.Detail}", e.At, TimeSpan.FromMinutes(10)))
                    events.Add(e);
            }
        }
        if (_shareCursor is null) _shareCursor = LatestRecordId("Security");
        return events;
    }

    /// <summary>Parses a 5145 event into a share activity record (null for system shares, folders, machine accounts and noise).</summary>
    public static ActivityEvent? ParseShareEvent(string xml, DateTime? time)
    {
        var doc = XElement.Parse(xml);
        var data = doc.Descendants().Where(e => e.Name.LocalName == "Data" && e.Attribute("Name") is not null)
            .ToDictionary(e => e.Attribute("Name")!.Value, e => e.Value, StringComparer.OrdinalIgnoreCase);
        string? D(string k) => data.TryGetValue(k, out var v) && v is { Length: > 0 } and not "-" ? v : null;

        var user = D("SubjectUserName");
        if (user is null || user.EndsWith('$')) return null; // computer accounts (GPO refresh, DFS...)
        var share = D("ShareName")?.Split('\\').LastOrDefault();
        var relative = D("RelativeTargetName");
        if (share is null || SystemShares.Contains(share) || share.EndsWith('$')) return null;
        if (relative is null || relative == "\\" || string.IsNullOrEmpty(Path.GetExtension(relative)) || FileNoise.IsNoise(relative)) return null;

        var mask = Convert.ToUInt32((D("AccessMask") ?? "0").Replace("0x", ""), 16);
        var action = (mask & 0x10000) != 0 ? "delete" : (mask & 0x6) != 0 ? "write" : (mask & 0x1) != 0 ? "read" : null;
        if (action is null) return null;
        var domain = D("SubjectDomainName");
        var ip = D("IpAddress")?.Replace("::ffff:", "");
        var at = time is { } t ? new DateTimeOffset(t.ToUniversalTime(), TimeSpan.Zero) : DateTimeOffset.UtcNow;
        return new ActivityEvent(at, ActivityKinds.Share, domain is null ? user : $"{domain}\\{user}",
            $"\\\\{Environment.MachineName}\\{share}\\{relative.TrimStart('\\')}", action, "share", Ip: ip);
    }

    public ServerActivityStatus Status()
    {
        var (shareOn, shareErr) = AuditStatus();
        var dnsInstalled = ServiceExists("DNS");
        var dnsOn = File.Exists(DnsLogPath) && File.GetLastWriteTimeUtc(DnsLogPath) > DateTime.UtcNow.AddHours(-1);
        return new ServerActivityStatus(shareOn, shareErr, dnsInstalled, dnsOn, DnsLogPath, dnsInstalled ? null : "DNS Server role is not installed on this server.");
    }

    /// <summary>Turns on "Detailed File Share" success auditing and makes sure the Security log can hold it (1 GB).</summary>
    public async Task<string> EnableShareAuditAsync(CancellationToken ct)
    {
        var log = new StringBuilder();
        log.AppendLine(await RunAsync("auditpol.exe", ["/set", $"/subcategory:{DetailedFileShareGuid}", "/success:enable"], ct));
        using var cfg = new EventLogConfiguration("Security");
        if (cfg.MaximumSizeInBytes < 1L << 30)
        {
            cfg.MaximumSizeInBytes = 1L << 30;
            cfg.SaveChanges();
            log.AppendLine("Security log maximum size set to 1 GB.");
        }
        return log.ToString().Trim();
    }

    public async Task<string> DisableShareAuditAsync(CancellationToken ct) =>
        await RunAsync("auditpol.exe", ["/set", $"/subcategory:{DetailedFileShareGuid}", "/success:disable"], ct);

    private static (bool, string?) AuditStatus()
    {
        try
        {
            var psi = new ProcessStartInfo("auditpol.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in new[] { "/get", $"/subcategory:{DetailedFileShareGuid}", "/r" }) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(10_000);
            if (p.ExitCode != 0) return (false, output.Trim() is { Length: > 0 } o ? o : "auditpol failed (run as administrator / SYSTEM).");
            // CSV: Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting
            var line = output.Split('\n').FirstOrDefault(l => l.Contains(DetailedFileShareGuid, StringComparison.OrdinalIgnoreCase));
            return (line is not null && line.Contains("Success", StringComparison.OrdinalIgnoreCase), null);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { return (false, ex.Message); }
    }

    // ---------------- DNS ----------------

    /// <summary>Enables DNS Server debug logging of received queries to ProgramData\ServerGuard\dns\dns.log.</summary>
    public async Task<PsResult> EnableDnsLoggingAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(DnsLogPath)!);
        return await ps.InvokeAsync(PsCommand.Of("Set-DnsServerDiagnostics").FromModule("DnsServer")
            .With("Queries", true).With("QuestionTransactions", true).With("Answers", false)
            .With("ReceivePackets", true).With("SendPackets", false).With("UdpPackets", true).With("TcpPackets", true)
            .With("EnableLoggingToFile", true).With("EnableLogFileRollover", false)
            .With("LogFilePath", DnsLogPath).With("MaxMBFileSize", 500_000_000u), ct);
    }

    public async Task<PsResult> DisableDnsLoggingAsync(CancellationToken ct) =>
        await ps.InvokeAsync(PsCommand.Of("Set-DnsServerDiagnostics").FromModule("DnsServer")
            .With("Queries", false).With("QuestionTransactions", false).With("ReceivePackets", false)
            .With("UdpPackets", false).With("TcpPackets", false), ct);

    /// <summary>New lookups appended to dns.log since the last call (each client/name pair once per hour).</summary>
    public IReadOnlyList<ActivityEvent> ReadDns(int maxBytes = 64 * 1024 * 1024)
    {
        var events = new List<ActivityEvent>();
        if (!File.Exists(DnsLogPath)) return events;
        using var fs = new FileStream(DnsLogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (_dnsOffset < 0 || _dnsOffset > fs.Length) _dnsOffset = _dnsOffset < 0 ? fs.Length : 0; // first run: start at the end; truncated: restart
        fs.Seek(_dnsOffset, SeekOrigin.Begin);
        var buffer = new byte[Math.Min(maxBytes, fs.Length - _dnsOffset)];
        var read = fs.Read(buffer, 0, buffer.Length);
        if (read == 0) return events;
        var lastNewline = Array.LastIndexOf(buffer, (byte)'\n', Math.Max(0, read - 1));
        if (lastNewline < 0) return events;
        _dnsOffset += lastNewline + 1;
        var suffixes = InternalSuffixes();
        var now = DateTimeOffset.UtcNow;
        foreach (var line in Encoding.Latin1.GetString(buffer, 0, lastNewline).Split('\n'))
        {
            if (DnsDebugLog.Parse(line) is not { } q || !DnsDebugLog.IsInteresting(q, suffixes)) continue;
            if (!FirstInWindow($"dns|{q.ClientIp}|{q.Name}", now, TimeSpan.FromHours(1))) continue;
            events.Add(new ActivityEvent(now, ActivityKinds.Dns, null, q.Name, q.Type, "dns", Ip: q.ClientIp));
        }
        return events;
    }

    private static string[] InternalSuffixes()
    {
        var domain = IPGlobalProperties.GetIPGlobalProperties().DomainName?.ToLowerInvariant() ?? "";
        return [domain, "localhost"];
    }

    // ---------------- helpers ----------------

    private bool FirstInWindow(string key, DateTimeOffset at, TimeSpan window)
    {
        lock (_seen)
        {
            if (_seen.TryGetValue(key, out var last) && at - last < window && at >= last) return false;
            _seen[key] = at;
            if (_seen.Count > 200_000)
                foreach (var k in _seen.Where(kv => at - kv.Value > TimeSpan.FromHours(1)).Select(kv => kv.Key).ToList()) _seen.Remove(k);
            return true;
        }
    }

    private static long LatestRecordId(string log)
    {
        using var reader = new EventLogReader(new EventLogQuery(log, PathType.LogName) { ReverseDirection = true });
        using var rec = reader.ReadEvent();
        return rec?.RecordId ?? 0;
    }

    private static bool ServiceExists(string name)
    {
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
        return key is not null;
    }

    private async Task<string> RunAsync(string exe, string[] args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var output = await p.StandardOutput.ReadToEndAsync(ct) + await p.StandardError.ReadToEndAsync(ct);
        await p.WaitForExitAsync(ct);
        if (p.ExitCode != 0)
        {
            logger.LogWarning("{Exe} failed ({Code}): {Output}", exe, p.ExitCode, output);
            throw new InvalidOperationException($"{exe} failed: {output.Trim()}");
        }
        return output.Trim();
    }
}
