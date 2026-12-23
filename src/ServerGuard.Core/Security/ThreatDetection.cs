using System.Net;

namespace ServerGuard.Core.Security;

public enum DetectionSeverity { Low, Medium, High, Critical }

/// <summary>A Windows event reduced to the fields the detector needs (filled from EventData by name).</summary>
public sealed record SecEvent(
    long RecordId, int EventId, DateTimeOffset Time, string Log = "Security",
    string? TargetUser = null, string? TargetDomain = null, string? SourceIp = null, string? Workstation = null,
    string? SubjectUser = null, string? TargetSid = null, string? GroupName = null, string? ServiceName = null,
    string? TicketEncryption = null, string? Status = null, string? ImagePath = null, string? FilePath = null);

public sealed record Detection(
    string Kind, DetectionSeverity Severity, string Title, string Detail, DateTimeOffset Time,
    string? SourceIp = null, string? User = null, bool BlockSuggested = false)
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    /// <summary>A block was suggested but not applied because the IP is a known company device.</summary>
    public bool Held { get; init; }
    /// <summary>The company device the IP belongs to, when the block was held.</summary>
    public string? Device { get; init; }
}

public enum AutoBlockAction { None, Block, Hold }

/// <summary>
/// Whether a detection blocks its source IP. A company device (AD computer, ZeroTier member, agent) is held instead
/// of blocked unless the admin opted in: a user mistyping a password must not cut the PC off the network.
/// </summary>
public static class AutoBlockPolicy
{
    public static AutoBlockAction Decide(bool blockSuggested, bool autoBlock, bool blockKnownDevices, string? ip, bool known) =>
        !blockSuggested || !autoBlock || ip is null ? AutoBlockAction.None
        : known && !blockKnownDevices ? AutoBlockAction.Hold
        : AutoBlockAction.Block;
}

public sealed record DetectionSettings
{
    public bool AutoBlock { get; init; } = true;
    /// <summary>Also auto-block IPs of known company devices (off: their blocks are held for the admin).</summary>
    public bool BlockKnownDevices { get; init; }
    public int BlockHours { get; init; } = 24;
    public int BruteForceThreshold { get; init; } = 10;
    public int BruteForceWindowMinutes { get; init; } = 5;
    public int SprayDistinctUsers { get; init; } = 8;
    public int SprayWindowMinutes { get; init; } = 10;
    public int KerberoastServices { get; init; } = 5;
    public IReadOnlyList<string> Whitelist { get; init; } = [];
    public bool RansomwareBlockSmb { get; init; } = true;
    public bool RansomwareDisableAccount { get; init; }
    public bool RespondToFileScreen { get; init; } = true;
    /// <summary>Programs on the server allowed to touch the decoys (e.g. backup), by file name without .exe: logged, never alerted.</summary>
    public IReadOnlyList<string> TrustedPrograms { get; init; } = [];
    public IReadOnlyList<string> IntegrityPaths { get; init; } = [];
}

/// <summary>
/// Stateful detector over a stream of security events (sliding windows). Each condition fires once per
/// window per source so a single attack does not flood alerts.
/// </summary>
public sealed class ThreatDetector(Func<DetectionSettings> settings)
{
    // Failed logon from an IP: 4625 (NTLM/interactive), 4771 (Kerberos pre-auth), 4776 (NTLM validation).
    private static readonly HashSet<int> FailedLogon = [4625, 4771, 4776];

    // Well-known privileged groups by SID suffix (language independent).
    private static readonly Dictionary<string, string> PrivilegedRids = new()
    {
        ["-512"] = "Domain Admins", ["-518"] = "Schema Admins", ["-519"] = "Enterprise Admins", ["-520"] = "Group Policy Creator Owners",
        ["S-1-5-32-544"] = "Administrators", ["S-1-5-32-548"] = "Account Operators", ["S-1-5-32-549"] = "Server Operators",
        ["S-1-5-32-551"] = "Backup Operators",
    };

    private readonly Dictionary<string, List<(DateTimeOffset Time, string User)>> _failures = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<(DateTimeOffset Time, string Service)>> _tgs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _cooldown = new();

    public IReadOnlyList<Detection> Process(IEnumerable<SecEvent> events)
    {
        var s = settings();
        var found = new List<Detection>();
        foreach (var e in events.OrderBy(e => e.Time))
        {
            switch (e.EventId)
            {
                case var id when FailedLogon.Contains(id) && IsFailure(e):
                    OnFailure(e, s, found);
                    break;
                case 4740:
                    Add(found, $"lockout:{e.TargetUser}", e.Time, TimeSpan.FromMinutes(30), new Detection("account-lockout", DetectionSeverity.Medium,
                        $"Account locked out: {e.TargetUser}", $"Too many wrong passwords. Caller computer: {e.Workstation ?? "?"}", e.Time, null, e.TargetUser));
                    break;
                case 4769:
                    OnServiceTicket(e, s, found);
                    break;
                case 4728 or 4732 or 4756:
                    if (PrivilegedGroup(e.TargetSid) is { } group)
                        found.Add(new Detection("privileged-group-change", DetectionSeverity.Critical,
                            $"Member added to {group}", $"{e.SubjectUser ?? "?"} added {e.TargetUser ?? "?"} to {group} ({e.GroupName}).", e.Time, null, e.SubjectUser));
                    break;
                case 1102:
                    found.Add(new Detection("log-cleared", DetectionSeverity.Critical, "Security log was cleared",
                        $"Cleared by {e.SubjectUser ?? "?"}. Attackers clear logs to hide their tracks.", e.Time, null, e.SubjectUser));
                    break;
                case 7045:
                    found.Add(new Detection("service-installed", DetectionSeverity.Medium, $"New service installed: {e.ServiceName}",
                        $"Path: {e.ImagePath}. Unexpected services are a common persistence technique.", e.Time, null, e.SubjectUser));
                    break;
                case 4720:
                    found.Add(new Detection("user-created", DetectionSeverity.Low, $"User account created: {e.TargetUser}",
                        $"Created by {e.SubjectUser ?? "?"}.", e.Time, null, e.SubjectUser));
                    break;
                case 8215:
                    found.Add(new Detection("file-screen", DetectionSeverity.High, "Blocked a ransomware-type file on a share",
                        $"{e.TargetUser ?? "?"} tried to save {e.FilePath}.", e.Time, null, e.TargetUser, BlockSuggested: false));
                    break;
            }
        }
        Prune(found.Count > 0 ? found.Max(d => d.Time) : DateTimeOffset.UtcNow);
        return found;
    }

    private static bool IsFailure(SecEvent e) =>
        e.EventId != 4776 || (e.Status is { Length: > 0 } st && st != "0x0");

    private void OnFailure(SecEvent e, DetectionSettings s, List<Detection> found)
    {
        var ip = NormalizeIp(e.SourceIp);
        if (ip is null) return;
        var list = _failures.TryGetValue(ip, out var l) ? l : _failures[ip] = [];
        list.Add((e.Time, (e.TargetUser ?? "?").ToLowerInvariant()));
        var sprayWindow = list.Where(x => x.Time > e.Time.AddMinutes(-s.SprayWindowMinutes)).ToList();
        var users = sprayWindow.Select(x => x.User).Distinct().Count();
        var whitelisted = IsWhitelisted(ip, s.Whitelist);

        if (users >= s.SprayDistinctUsers)
        {
            Add(found, $"spray:{ip}", e.Time, TimeSpan.FromMinutes(s.SprayWindowMinutes), new Detection("password-spray", DetectionSeverity.Critical,
                $"Password spray from {ip}", $"{sprayWindow.Count} failed logons against {users} different accounts in {s.SprayWindowMinutes} minutes.",
                e.Time, ip, null, !whitelisted));
            return;
        }
        var recent = list.Count(x => x.Time > e.Time.AddMinutes(-s.BruteForceWindowMinutes));
        if (recent >= s.BruteForceThreshold)
            Add(found, $"brute:{ip}", e.Time, TimeSpan.FromMinutes(s.BruteForceWindowMinutes), new Detection("brute-force", DetectionSeverity.High,
                $"Brute-force attempt from {ip}", $"{recent} failed logons in {s.BruteForceWindowMinutes} minutes (last account: {e.TargetUser}).",
                e.Time, ip, e.TargetUser, !whitelisted));
    }

    private void OnServiceTicket(SecEvent e, DetectionSettings s, List<Detection> found)
    {
        // Kerberoasting: one account requesting RC4 tickets (0x17/0x18) for many different service accounts.
        if (e.TicketEncryption is not ("0x17" or "0x18")) return;
        var svc = e.ServiceName ?? "";
        if (svc.EndsWith('$') || svc.Equals("krbtgt", StringComparison.OrdinalIgnoreCase)) return;
        var who = e.TargetUser ?? "?";
        var list = _tgs.TryGetValue(who, out var l) ? l : _tgs[who] = [];
        list.Add((e.Time, svc.ToLowerInvariant()));
        var services = list.Where(x => x.Time > e.Time.AddMinutes(-10)).Select(x => x.Service).Distinct().Count();
        if (services >= s.KerberoastServices)
            Add(found, $"kerberoast:{who}", e.Time, TimeSpan.FromHours(1), new Detection("kerberoasting", DetectionSeverity.High,
                $"Possible Kerberoasting by {who}", $"RC4 service tickets requested for {services} service accounts in 10 minutes.",
                e.Time, NormalizeIp(e.SourceIp), who));
    }

    private void Add(List<Detection> found, string key, DateTimeOffset at, TimeSpan cooldown, Detection d)
    {
        if (_cooldown.TryGetValue(key, out var until) && at < until) return;
        _cooldown[key] = at + cooldown;
        found.Add(d);
    }

    private void Prune(DateTimeOffset now)
    {
        foreach (var k in _failures.Keys.ToList())
        {
            _failures[k].RemoveAll(x => x.Time < now.AddHours(-1));
            if (_failures[k].Count == 0) _failures.Remove(k);
        }
        foreach (var k in _tgs.Keys.ToList())
        {
            _tgs[k].RemoveAll(x => x.Time < now.AddHours(-1));
            if (_tgs[k].Count == 0) _tgs.Remove(k);
        }
        foreach (var k in _cooldown.Where(c => c.Value < now.AddHours(-2)).Select(c => c.Key).ToList()) _cooldown.Remove(k);
    }

    public static string? PrivilegedGroup(string? sid)
    {
        if (string.IsNullOrEmpty(sid)) return null;
        foreach (var (suffix, name) in PrivilegedRids)
            if (suffix.StartsWith("S-1-", StringComparison.Ordinal) ? sid.Equals(suffix, StringComparison.OrdinalIgnoreCase) : sid.EndsWith(suffix, StringComparison.Ordinal))
                return name;
        return null;
    }

    public static string? NormalizeIp(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip) || ip is "-" or "::1" or "127.0.0.1") return null;
        if (!IPAddress.TryParse(ip.Trim(), out var a)) return null;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        return IPAddress.IsLoopback(a) ? null : a.ToString();
    }

    /// <summary>Whitelist entries: single IPs or CIDR ranges (e.g. 10.0.0.0/24).</summary>
    public static bool IsWhitelisted(string ip, IEnumerable<string> whitelist)
    {
        if (!IPAddress.TryParse(ip, out var addr)) return false;
        foreach (var entry in whitelist)
        {
            var e = entry.Trim();
            if (e.Contains('/'))
            {
                if (IPNetwork.TryParse(e, out var net) && net.Contains(addr)) return true;
            }
            else if (IPAddress.TryParse(e, out var single) && single.Equals(addr)) return true;
        }
        return false;
    }
}
