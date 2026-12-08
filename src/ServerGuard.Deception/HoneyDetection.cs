using System.Globalization;

namespace ServerGuard.Deception;

/// <summary>What touched a decoy account.</summary>
public static class HoneyHitKinds
{
    /// <summary>Someone asked for a service ticket for the decoy SPN: Kerberoasting (offline password cracking).</summary>
    public const string Kerberoast = "kerberoast";
    /// <summary>Someone asked for a ticket without pre-authentication: AS-REP roasting.</summary>
    public const string AsRepRoast = "asrep-roast";
    /// <summary>A wrong password was tried on the decoy: password spray / guessing with an enumerated user list.</summary>
    public const string LogonAttempt = "logon-attempt";
    /// <summary>A logon with the decoy succeeded: its password was reset or the account was tampered with.</summary>
    public const string LogonSuccess = "logon-success";
}

/// <summary>One security event about a decoy account (fields from EventData by name).</summary>
public sealed record HoneyEvent(long RecordId, int EventId, DateTimeOffset Time, IReadOnlyDictionary<string, string> Data);

public sealed record HoneyHit(DateTimeOffset At, string Account, string Kind, int EventId, string? SourceIp, string? Requester, string? Workstation);

/// <summary>Pure logic for the decoy-account watch: the event query and how an event is classified (unit-tested).</summary>
public static class HoneyDetection
{
    public static readonly int[] EventIds = [4624, 4625, 4768, 4769, 4771, 4776];

    /// <summary>Decoys per query: Windows rejects event filters with too many conditions.</summary>
    public const int AccountsPerQuery = 3;

    /// <summary>
    /// XPath queries for the Security log: only events that name one of the decoys (as the account or as the service), so
    /// the watch costs nothing on a busy DC. Records (after, upTo]; first run = the last 10 minutes. Names are validated
    /// sAMAccountNames (no quotes); case variants are matched because XPath comparison is case-sensitive.
    /// </summary>
    public static IReadOnlyList<string> Queries(IEnumerable<string> accounts, long afterRecordId, long upToRecordId)
    {
        var list = accounts.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (list.Count == 0) return [];
        if (list.Any(n => n.Length == 0 || n.Any(c => c is '\'' or '"' or '[' or ']' or '<' or '>' or '&' or '=' || char.IsControl(c))))
            throw new ArgumentException("Invalid account name.");
        var ids = string.Join(" or ", EventIds.Select(i => $"EventID={i}"));
        var position = afterRecordId > 0
            ? $"EventRecordID>{afterRecordId.ToString(CultureInfo.InvariantCulture)} and EventRecordID<={upToRecordId.ToString(CultureInfo.InvariantCulture)}"
            : $"TimeCreated[timediff(@SystemTime) <= 600000] and EventRecordID<={upToRecordId.ToString(CultureInfo.InvariantCulture)}";
        return [.. list.Chunk(AccountsPerQuery).Select(chunk =>
        {
            var names = chunk.SelectMany(a => new[] { a, a.ToLowerInvariant(), a.ToUpperInvariant() }).Distinct(StringComparer.Ordinal);
            var cond = string.Join(" or ", names.Select(n => $"Data[@Name='TargetUserName']='{n}' or Data[@Name='ServiceName']='{n}'"));
            return $"*[System[({ids}) and {position}] and EventData[{cond}]]";
        })];
    }

    /// <summary>"::ffff:10.0.0.5" → "10.0.0.5"; "-", "::1", "127.0.0.1" → null (no remote source).</summary>
    public static string? NormalizeIp(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip) || ip is "-" or "::1" or "127.0.0.1") return null;
        var v = ip.Trim();
        if (v.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase)) v = v[7..];
        return v == "127.0.0.1" ? null : v;
    }

    private static string? D(HoneyEvent e, string key) =>
        e.Data.TryGetValue(key, out var v) && v is { Length: > 0 } and not "-" ? v : null;

    /// <summary>Turns one event into a hit on a decoy (null when it does not concern one).</summary>
    public static HoneyHit? Classify(HoneyEvent e, IReadOnlyCollection<string> accounts)
    {
        string? Match(string? name)
        {
            if (name is null) return null;
            var bare = name.Split('@')[0].Split('\\')[^1].TrimEnd('$');
            return accounts.FirstOrDefault(a => string.Equals(a, bare, StringComparison.OrdinalIgnoreCase));
        }
        var ip = NormalizeIp(D(e, "IpAddress"));
        var status = D(e, "Status");
        var ok = status is null || status == "0x0";
        if (e.EventId == 4769)
        {
            // Requester = TargetUserName (user@REALM); the decoy is the service.
            return Match(D(e, "ServiceName")) is { } svc && ok
                ? new HoneyHit(e.Time, svc, HoneyHitKinds.Kerberoast, e.EventId, ip, D(e, "TargetUserName"), null) : null;
        }
        if (Match(D(e, "TargetUserName")) is not { } acct) return null;
        var ws = D(e, "WorkstationName") ?? D(e, "Workstation");
        var kind = e.EventId switch
        {
            4768 when D(e, "PreAuthType") == "0" && ok => HoneyHitKinds.AsRepRoast,
            4768 => ok ? HoneyHitKinds.LogonSuccess : HoneyHitKinds.LogonAttempt,
            4776 => ok ? HoneyHitKinds.LogonSuccess : HoneyHitKinds.LogonAttempt,
            4624 => HoneyHitKinds.LogonSuccess,
            _ => HoneyHitKinds.LogonAttempt, // 4625, 4771
        };
        return new HoneyHit(e.Time, acct, kind, e.EventId, ip, null, ws);
    }

    public static string Title(HoneyHit h) => h.Kind switch
    {
        HoneyHitKinds.Kerberoast => $"Kerberoasting: service ticket requested for decoy {h.Account}",
        HoneyHitKinds.AsRepRoast => $"AS-REP roasting: ticket requested for decoy {h.Account}",
        HoneyHitKinds.LogonSuccess => $"Logon with decoy account {h.Account}",
        _ => $"Password tried on decoy account {h.Account}",
    };

    public static string Detail(HoneyHit h) =>
        (h.Kind switch
        {
            HoneyHitKinds.Kerberoast => $"{h.Requester ?? "An account"} asked for a ticket to crack offline. That account (or its computer) is very likely compromised.",
            HoneyHitKinds.AsRepRoast => "Someone asked for the account's hash without a password (offline cracking attempt).",
            HoneyHitKinds.LogonSuccess => "Nobody uses this account and its password is unknown: it was reset or tampered with. Investigate now.",
            _ => "Nobody uses this account: someone is guessing passwords with a list of users taken from Active Directory.",
        }) + (h.SourceIp is { } ip ? $" Source: {ip}." : "") + (h.Workstation is { } w ? $" Workstation: {w}." : "") + $" (event {h.EventId})";

    /// <summary>Random 64-character password nobody ever sees (the decoy is never used).</summary>
    public static string RandomPassword()
    {
        const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%*-_+?";
        var p = new char[64];
        for (var i = 0; i < p.Length; i++) p[i] = chars[System.Security.Cryptography.RandomNumberGenerator.GetInt32(chars.Length)];
        p[0] = 'A'; p[1] = 'z'; p[2] = '7'; p[3] = '!'; // every character class, whatever the draw
        return new string(p);
    }

    // Advanced audit subcategories the watch needs on the DCs (GUIDs: language independent).
    public static readonly (string Guid, string Name)[] AuditSubcategories =
    [
        ("{0CCE9242-69AE-11D9-BED3-505054503030}", "Kerberos Authentication Service"),
        ("{0CCE9240-69AE-11D9-BED3-505054503030}", "Kerberos Service Ticket Operations"),
        ("{0CCE923F-69AE-11D9-BED3-505054503030}", "Credential Validation"),
        ("{0CCE9215-69AE-11D9-BED3-505054503030}", "Logon"),
    ];

    /// <summary>Parses "auditpol /get /subcategory:... /r" (CSV; last column 0-3 = none/success/failure/both) → name → value.</summary>
    public static Dictionary<string, int> ParseAuditPol(string csv)
    {
        var result = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in csv.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0))
        {
            var cols = line.Split(',');
            if (cols.Length < 7) continue;
            var guid = cols[3].Trim();
            var sub = AuditSubcategories.FirstOrDefault(s => string.Equals(s.Guid, guid, StringComparison.OrdinalIgnoreCase));
            if (sub.Name is null || !int.TryParse(cols[^1].Trim(), out var v)) continue;
            result[sub.Name] = v;
        }
        return result;
    }
}
