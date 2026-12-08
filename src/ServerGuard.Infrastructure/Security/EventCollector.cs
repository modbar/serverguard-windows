using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Security;

namespace ServerGuard.Infrastructure.Security;

/// <summary>Reads new security-relevant events since the last poll (Security, System and Application logs).</summary>
[SupportedOSPlatform("windows")]
public sealed partial class EventCollector(ILogger<EventCollector> logger)
{
    private static readonly (string Log, int[] Ids)[] Sources =
    [
        ("Security", [4625, 4771, 4740, 4769, 4728, 4732, 4756, 1102, 4720]),
        ("System", [7045]),
        ("Application", [8215]),
    ];

    private readonly Dictionary<string, long> _cursor = [];
    public string? LastError { get; private set; }
    public DateTimeOffset? LastPoll { get; private set; }

    public IReadOnlyList<SecEvent> ReadNew(int max = 5000)
    {
        var result = new List<SecEvent>();
        LastError = null;
        foreach (var (log, ids) in Sources)
        {
            var idFilter = string.Join(" or ", ids.Select(i => $"EventID={i}"));
            // First poll: only the last 10 minutes, so a restart does not replay old attacks.
            var position = _cursor.TryGetValue(log, out var last) ? $"EventRecordID>{last}" : "TimeCreated[timediff(@SystemTime) <= 600000]";
            var query = new EventLogQuery(log, PathType.LogName, $"*[System[({idFilter}) and {position}]]");
            try
            {
                using var reader = new EventLogReader(query);
                var count = 0;
                for (var rec = reader.ReadEvent(); rec is not null && count < max; rec = reader.ReadEvent(), count++)
                {
                    using (rec)
                    {
                        if (rec.RecordId is { } rid && rid > _cursor.GetValueOrDefault(log)) _cursor[log] = rid;
                        if (Parse(log, rec) is { } e) result.Add(e);
                    }
                }
                if (!_cursor.ContainsKey(log)) _cursor[log] = LatestRecordId(log);
            }
            catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
            {
                LastError = $"{log}: {ex.Message}";
                logger.LogDebug(ex, "Cannot read {Log} log", log);
            }
        }
        LastPoll = DateTimeOffset.UtcNow;
        return result;
    }

    private static long LatestRecordId(string log)
    {
        using var reader = new EventLogReader(new EventLogQuery(log, PathType.LogName) { ReverseDirection = true });
        using var rec = reader.ReadEvent();
        return rec?.RecordId ?? 0;
    }

    private static SecEvent? Parse(string log, EventRecord rec)
    {
        var xml = XElement.Parse(rec.ToXml());
        var data = xml.Descendants().Where(e => e.Name.LocalName == "Data" && e.Attribute("Name") is not null)
            .GroupBy(e => e.Attribute("Name")!.Value).ToDictionary(g => g.Key, g => g.First().Value, StringComparer.OrdinalIgnoreCase);
        // 1102 stores its fields under UserData, not EventData.
        foreach (var el in xml.Descendants().Where(e => !e.HasElements && e.Name.LocalName is "SubjectUserName" or "SubjectDomainName"))
            data.TryAdd(el.Name.LocalName, el.Value);
        string? D(string k) => data.TryGetValue(k, out var v) && v is { Length: > 0 } and not "-" ? v : null;

        var time = rec.TimeCreated is { } t ? new DateTimeOffset(t.ToUniversalTime(), TimeSpan.Zero) : DateTimeOffset.UtcNow;
        var id = rec.Id;
        var rid = rec.RecordId ?? 0;
        var subject = D("SubjectUserName") is { } su ? $"{D("SubjectDomainName")}\\{su}".TrimStart('\\') : null;

        return id switch
        {
            4625 or 4771 => new SecEvent(rid, id, time, log, D("TargetUserName"), D("TargetDomainName"), D("IpAddress"), D("WorkstationName"),
                Status: D("Status")),
            4740 => new SecEvent(rid, id, time, log, D("TargetUserName"), Workstation: D("TargetDomainName"), SubjectUser: subject),
            4769 => new SecEvent(rid, id, time, log, D("TargetUserName"), SourceIp: D("IpAddress"), ServiceName: D("ServiceName"),
                TicketEncryption: D("TicketEncryptionType"), Status: D("Status")),
            4728 or 4732 or 4756 => new SecEvent(rid, id, time, log, CnOf(D("MemberName")) ?? D("MemberSid"), SubjectUser: subject,
                TargetSid: D("TargetSid"), GroupName: D("TargetUserName")),
            1102 => new SecEvent(rid, id, time, log, SubjectUser: subject),
            4720 => new SecEvent(rid, id, time, log, D("TargetUserName"), SubjectUser: subject),
            7045 => new SecEvent(rid, id, time, log, ServiceName: D("ServiceName"), ImagePath: D("ImagePath"), SubjectUser: D("AccountName")),
            8215 => ParseFsrm(rec, rid, time, log),
            _ => null,
        };
    }

    private static SecEvent? ParseFsrm(EventRecord rec, long rid, DateTimeOffset time, string log)
    {
        if (!string.Equals(rec.ProviderName, "SRMSVC", StringComparison.OrdinalIgnoreCase)) return null;
        string? text = null;
        try { text = rec.FormatDescription(); } catch (EventLogException) { }
        var m = text is null ? null : FsrmRegex().Match(text);
        var props = rec.Properties.Select(p => p.Value?.ToString()).ToList();
        return new SecEvent(rid, 8215, time, log,
            TargetUser: m is { Success: true } ? m.Groups[1].Value : props.ElementAtOrDefault(0),
            FilePath: m is { Success: true } ? m.Groups[2].Value : props.ElementAtOrDefault(1));
    }

    private static string? CnOf(string? dn) =>
        dn is not null && dn.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? dn[3..].Split(',')[0] : dn;

    [GeneratedRegex(@"User\s+(\S+)\s+attempted to save\s+(.+?)\s+to", RegexOptions.IgnoreCase)]
    private static partial Regex FsrmRegex();
}
