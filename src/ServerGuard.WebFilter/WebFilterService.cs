using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Activity;
using ServerGuard.Core.Directory;
using ServerGuard.Core.WebFilter;
using ServerGuard.Infrastructure.Activity;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Insights;

namespace ServerGuard.WebFilter;

public sealed class GroupRule
{
    public string GroupDn { get; set; } = "";
    public string GroupName { get; set; } = "";
    /// <summary>Members are not filtered at all (e.g. IT administrators signing in on users' PCs).</summary>
    public bool Unrestricted { get; set; }
    public List<string> Domains { get; set; } = [];
}

public sealed class UserRule
{
    public string User { get; set; } = "";
    public string Domain { get; set; } = "";
    public DateTimeOffset? ExpiresUtc { get; set; }
    public string AddedBy { get; set; } = "";
    public DateTimeOffset AddedUtc { get; set; }
}

public sealed class Unrestricted
{
    public string User { get; set; } = "";
    public DateTimeOffset ExpiresUtc { get; set; }
    public string Reason { get; set; } = "";
    public string By { get; set; } = "";
}

public sealed class WebFilterSettings
{
    public string Mode { get; set; } = WebFilterModes.Off;
    public DateTimeOffset? ModeChangedUtc { get; set; }
    public List<string> AllowAll { get; set; } = [];
    public List<GroupRule> Groups { get; set; } = [];
    public List<UserRule> Users { get; set; } = [];
    public List<Unrestricted> Exceptions { get; set; } = [];
}

public sealed class SiteRequest
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string User { get; set; } = "";
    public string? Machine { get; set; }
    public string Url { get; set; } = "";
    public string Domain { get; set; } = "";
    public string Reason { get; set; } = "";
    public string Status { get; set; } = "pending"; // pending | approved | denied
    public DateTimeOffset CreatedUtc { get; set; }
    public string? DecidedBy { get; set; }
    public DateTimeOffset? DecidedUtc { get; set; }
    public string? Scope { get; set; }            // user | group | all
    public string? GroupName { get; set; }
    public DateTimeOffset? ExpiresUtc { get; set; }
    public string? Note { get; set; }
}

public sealed record Decision(bool Approve, string? Scope, string? GroupDn, int? Hours, string? Note);

public sealed record BlockedSite(string Domain, int Visits, int Users, IReadOnlyList<string> UserNames);

public sealed record UserBlockedSite(string User, string Domain, int Visits, int Days);

public sealed record WouldBlockReport(int Days, int TotalVisits, int BlockedVisits, IReadOnlyList<BlockedSite> Sites, IReadOnlyList<UserBlockedSite> PerUser);

/// <summary>
/// Website policy: allowed sites for everyone, per AD group and per user (optionally until a date), temporary
/// "unrestricted" exceptions, and employees' requests. Produces the per-user policy each agent applies to the browsers.
/// </summary>
public sealed class WebFilterService(
    DirectoryService directory, ActivityStore activity, AlertService alerts, TimeProvider clock, ILogger<WebFilterService> logger)
{
    private readonly string _settingsFile = JsonFile.PathOf("webfilter", "settings.json");
    private readonly string _requestsFile = JsonFile.PathOf("webfilter", "requests.json");
    private readonly Lock _gate = new();
    private readonly ConcurrentDictionary<string, (DateTimeOffset At, IReadOnlyList<string> Groups)> _memberOf = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>"CONTOSO\sara", "sara@contoso.local", "SARA" → "sara".</summary>
    public static string UserKey(string user)
    {
        var u = user.Trim();
        if (u.Contains('\\')) u = u[(u.LastIndexOf('\\') + 1)..];
        if (u.Contains('@')) u = u[..u.IndexOf('@')];
        return u.ToLowerInvariant();
    }

    // ---------------- settings ----------------

    public WebFilterSettings Settings()
    {
        lock (_gate)
        {
            var s = JsonFile.Load<WebFilterSettings>(_settingsFile) ?? new WebFilterSettings();
            var now = clock.GetUtcNow();
            var expired = s.Users.RemoveAll(r => r.ExpiresUtc is { } e && e <= now) + s.Exceptions.RemoveAll(x => x.ExpiresUtc <= now);
            if (expired > 0) JsonFile.Save(_settingsFile, s);
            return s;
        }
    }

    private void Update(Action<WebFilterSettings> change)
    {
        lock (_gate)
        {
            var s = Settings();
            change(s);
            JsonFile.Save(_settingsFile, s);
        }
    }

    public static List<string> CleanDomains(IEnumerable<string>? input, bool throwOnInvalid = true)
    {
        var list = new List<string>();
        foreach (var raw in input ?? [])
        {
            var d = WebDomains.Normalize(raw);
            if (d is null)
            {
                if (throwOnInvalid && !string.IsNullOrWhiteSpace(raw)) throw new ArgumentException($"'{raw}' is not a website domain (example: company.com).");
                continue;
            }
            if (!list.Contains(d)) list.Add(d);
        }
        return list;
    }

    public void SetMode(string mode)
    {
        if (!WebFilterModes.IsValid(mode)) throw new ArgumentException("Mode must be off, audit or enforce.");
        Update(s => { s.Mode = mode; s.ModeChangedUtc = clock.GetUtcNow(); });
    }

    public void SetAllowAll(IEnumerable<string> domains) => Update(s => s.AllowAll = CleanDomains(domains).Order().ToList());

    public int AddAllowAll(IEnumerable<string> domains)
    {
        var added = 0;
        Update(s =>
        {
            foreach (var d in CleanDomains(domains, throwOnInvalid: false).Where(d => !s.AllowAll.Contains(d))) { s.AllowAll.Add(d); added++; }
            s.AllowAll.Sort(StringComparer.Ordinal);
        });
        return added;
    }

    public void SetGroups(IEnumerable<GroupRule> groups) => Update(s => s.Groups = groups
        .Where(g => !string.IsNullOrWhiteSpace(g.GroupDn))
        .Select(g => new GroupRule { GroupDn = g.GroupDn.Trim(), GroupName = g.GroupName.Trim(), Unrestricted = g.Unrestricted, Domains = CleanDomains(g.Domains).Order().ToList() })
        .GroupBy(g => g.GroupDn, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList());

    public void AllowForUser(string user, IEnumerable<string> domains, int? hours, string by)
    {
        var key = UserKey(user);
        if (key.Length == 0) throw new ArgumentException("User is required.");
        var list = CleanDomains(domains);
        if (list.Count == 0) throw new ArgumentException("Add at least one domain.");
        var now = clock.GetUtcNow();
        Update(s =>
        {
            foreach (var d in list)
            {
                s.Users.RemoveAll(r => r.User == key && r.Domain == d);
                s.Users.Add(new UserRule { User = key, Domain = d, ExpiresUtc = hours > 0 ? now.AddHours(hours.Value) : null, AddedBy = by, AddedUtc = now });
            }
        });
    }

    public bool RemoveUserRule(string user, string domain)
    {
        var removed = false;
        Update(s => removed = s.Users.RemoveAll(r => r.User == UserKey(user) && r.Domain == domain) > 0);
        return removed;
    }

    public void SetUnrestricted(string user, int hours, string reason, string by)
    {
        if (hours is < 1 or > 24 * 31) throw new ArgumentException("An exception lasts 1 hour to 31 days.");
        if (string.IsNullOrWhiteSpace(reason)) throw new ArgumentException("A reason is required.");
        var key = UserKey(user);
        Update(s =>
        {
            s.Exceptions.RemoveAll(x => x.User == key);
            s.Exceptions.Add(new Unrestricted { User = key, ExpiresUtc = clock.GetUtcNow().AddHours(hours), Reason = reason.Trim(), By = by });
        });
    }

    public bool RemoveUnrestricted(string user)
    {
        var removed = false;
        Update(s => removed = s.Exceptions.RemoveAll(x => x.User == UserKey(user)) > 0);
        return removed;
    }

    // ---------------- effective policy ----------------

    /// <summary>The DNs of the AD groups the user is a direct member of (cached 10 minutes; none when AD is unavailable).</summary>
    private async Task<IReadOnlyList<string>> GroupsOfAsync(string key, CancellationToken ct)
    {
        if (_memberOf.TryGetValue(key, out var hit) && clock.GetUtcNow() - hit.At < TimeSpan.FromMinutes(10)) return hit.Groups;
        IReadOnlyList<string> groups = [];
        try { groups = (await directory.GetUserAsync(key, ct)).MemberOf; }
        catch (Exception ex) when (ex is DirectoryValidationException or Core.Execution.PowerShellExecutionException)
        {
            logger.LogDebug("Groups of {User} unavailable: {Error}", key, ex.Message);
        }
        _memberOf[key] = (clock.GetUtcNow(), groups);
        return groups;
    }

    public async Task<UserWebPolicy> EffectiveAsync(string user, CancellationToken ct)
    {
        var s = Settings();
        var key = UserKey(user);
        if (s.Exceptions.Any(x => x.User == key)) return new UserWebPolicy(user, true, []);
        var groups = await GroupsOfAsync(key, ct);
        var matching = s.Groups.Where(g => groups.Contains(g.GroupDn, StringComparer.OrdinalIgnoreCase)).ToList();
        if (matching.Any(g => g.Unrestricted)) return new UserWebPolicy(user, true, []);
        var allow = new SortedSet<string>(s.AllowAll, StringComparer.Ordinal);
        foreach (var g in matching) allow.UnionWith(g.Domains);
        allow.UnionWith(s.Users.Where(r => r.User == key).Select(r => r.Domain));
        return new UserWebPolicy(user, false, [.. allow]);
    }

    /// <summary>ServerGuard itself (request page) must always open, by name and by address.</summary>
    public static IReadOnlyList<string> ServerHosts()
    {
        var hosts = new SortedSet<string>(StringComparer.OrdinalIgnoreCase) { Environment.MachineName.ToLowerInvariant() };
        try { hosts.Add(Dns.GetHostEntry("").HostName.ToLowerInvariant()); } catch (SocketException) { }
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
            foreach (var a in nic.GetIPProperties().UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address)))
                hosts.Add(a.Address.ToString());
        return [.. hosts];
    }

    public async Task<AgentWebPolicy> AgentPolicyAsync(IEnumerable<string> users, CancellationToken ct)
    {
        var s = Settings();
        if (s.Mode != WebFilterModes.Enforce) return AgentWebPolicy.Off with { Mode = s.Mode };
        var list = new List<UserWebPolicy>();
        foreach (var u in users.Where(u => !string.IsNullOrWhiteSpace(u)).Distinct(StringComparer.OrdinalIgnoreCase).Take(50))
            list.Add(await EffectiveAsync(u, ct));
        var always = ServerHosts();
        var version = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            string.Join('|', always) + "#" + string.Join(';', list.Select(p => $"{UserKey(p.User)}:{p.Unrestricted}:{string.Join(',', p.Allow)}")))))[..16];
        return new AgentWebPolicy(s.Mode, always, list, version);
    }

    // ---------------- requests ----------------

    public IReadOnlyList<SiteRequest> Requests() => (JsonFile.Load<List<SiteRequest>>(_requestsFile) ?? []).OrderByDescending(r => r.CreatedUtc).ToList();

    public SiteRequest Request(string user, string? machine, string url, string reason)
    {
        var domain = WebDomains.Normalize(url) ?? throw new ArgumentException("Enter the website address (example: www.company.com).");
        if (string.IsNullOrWhiteSpace(reason) || reason.Trim().Length < 3) throw new ArgumentException("Please write why you need this website.");
        var key = UserKey(user);
        lock (_gate)
        {
            var list = JsonFile.Load<List<SiteRequest>>(_requestsFile) ?? [];
            var open = list.FirstOrDefault(r => r.Status == "pending" && r.User == key && r.Domain == domain);
            if (open is not null) return open;
            if (list.Count(r => r.Status == "pending" && r.User == key) >= 20) throw new ArgumentException("You already have 20 pending requests.");
            var req = new SiteRequest
            {
                User = key, Machine = machine, Url = url.Trim()[..Math.Min(url.Trim().Length, 500)], Domain = domain,
                Reason = reason.Trim()[..Math.Min(reason.Trim().Length, 500)], CreatedUtc = clock.GetUtcNow(),
            };
            list.Add(req);
            if (list.Count > 5000) list.RemoveRange(0, list.Count - 5000);
            JsonFile.Save(_requestsFile, list);
            alerts.Raise($"web-request:{req.Id}", Severity.Info, "security", $"{key} asks to open {domain}", req.Reason, key);
            return req;
        }
    }

    public async Task<SiteRequest> DecideAsync(Guid id, Decision d, string by, CancellationToken ct)
    {
        SiteRequest req;
        lock (_gate)
        {
            var list = JsonFile.Load<List<SiteRequest>>(_requestsFile) ?? [];
            req = list.FirstOrDefault(r => r.Id == id) ?? throw new KeyNotFoundException("Request not found.");
            if (req.Status != "pending") throw new ArgumentException("This request was already decided.");
            req.Status = d.Approve ? "approved" : "denied";
            req.DecidedBy = by;
            req.DecidedUtc = clock.GetUtcNow();
            req.Note = d.Note?.Trim();
            req.Scope = d.Approve ? d.Scope ?? "user" : null;
            req.ExpiresUtc = d.Approve && d.Hours > 0 ? clock.GetUtcNow().AddHours(d.Hours.Value) : null;
            if (d.Approve && req.Scope == "group")
            {
                var g = Settings().Groups.FirstOrDefault(x => x.GroupDn.Equals(d.GroupDn, StringComparison.OrdinalIgnoreCase))
                        ?? throw new ArgumentException("Choose a group that has a rule on the Website Policy page.");
                req.GroupName = g.GroupName;
            }
            JsonFile.Save(_requestsFile, list);
        }
        if (d.Approve)
        {
            switch (req.Scope)
            {
                case "all": AddAllowAll([req.Domain]); break;
                case "group":
                    Update(s =>
                    {
                        var g = s.Groups.First(x => x.GroupDn.Equals(d.GroupDn, StringComparison.OrdinalIgnoreCase));
                        if (!g.Domains.Contains(req.Domain)) g.Domains.Add(req.Domain);
                    });
                    break;
                default: AllowForUser(req.User, [req.Domain], d.Hours, by); break;
            }
        }
        alerts.Resolve($"web-request:{req.Id}");
        await Task.CompletedTask;
        return req;
    }

    // ---------------- audit mode: what WOULD be blocked ----------------

    public async Task<WouldBlockReport> WouldBlockAsync(int days, CancellationToken ct)
    {
        var to = clock.GetUtcNow();
        var from = to.AddDays(-Math.Clamp(days, 1, 60));
        var visits = activity.Scan(from, to, ActivityKinds.Web).Where(e => !string.IsNullOrEmpty(e.User)).ToList();
        var allowedByUser = new Dictionary<string, UserWebPolicy>(StringComparer.OrdinalIgnoreCase);
        foreach (var u in visits.Select(v => UserKey(v.User!)).Distinct())
            allowedByUser[u] = await EffectiveAsync(u, ct);

        var blocked = visits.Where(v => allowedByUser[UserKey(v.User!)] is { Unrestricted: false } p && !WebDomains.IsAllowed(v.Target, p.Allow))
            .Select(v => (v, Site: DomainName.Of(v.Target) ?? "?", User: UserKey(v.User!))).ToList();
        var sites = blocked.GroupBy(b => b.Site).Select(g => new BlockedSite(g.Key, g.Count(), g.Select(b => b.User).Distinct().Count(),
                g.Select(b => b.User).Distinct().Order().Take(20).ToList()))
            .OrderByDescending(s => s.Users).ThenByDescending(s => s.Visits).Take(200).ToList();
        var perUser = blocked.GroupBy(b => (b.User, b.Site)).Select(g => new UserBlockedSite(g.Key.User, g.Key.Site, g.Count(),
                g.Select(b => DateOnly.FromDateTime(b.v.At.UtcDateTime)).Distinct().Count()))
            .OrderBy(x => x.User).ThenByDescending(x => x.Days).ThenByDescending(x => x.Visits).ToList();
        return new WouldBlockReport(days, visits.Count, blocked.Count, sites, perUser);
    }
}
