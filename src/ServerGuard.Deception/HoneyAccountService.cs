using System.Collections;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using System.Xml.Linq;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Security;
using ServerGuard.Infrastructure.Storage;
using V = ServerGuard.Core.Directory.DirectoryValidation;

namespace ServerGuard.Deception;

/// <param name="BlockSource">Block the attacking IP in the Windows firewall (a decoy has no legitimate use, so no false positives).</param>
/// <param name="DisableRequester">On Kerberoasting, disable the account that asked for the decoy's ticket (it is very likely compromised).</param>
public sealed record HoneySettings(bool BlockSource = true, bool DisableRequester = false);

public sealed record HoneyAccount(
    Guid Id, string Sam, string Dn, string DisplayName, string? Spn, bool AsRep, bool LooksAdmin, DateTimeOffset CreatedUtc, string CreatedBy,
    int Hits, DateTimeOffset? LastHitUtc);

/// <param name="Kerberoast">Give it a fake SQL service name (SPN) so Kerberoasting tools pick it.</param>
/// <param name="AsRep">Turn off Kerberos pre-authentication so AS-REP roasting tools pick it.</param>
/// <param name="LooksAdmin">adminCount = 1, like real admin accounts (what attackers search for first). It is NOT in any admin group.</param>
public sealed record HoneyCreateRequest(string Sam, string? DisplayName, string? OuDn, string? Description, bool Kerberoast = true, bool AsRep = false, bool LooksAdmin = true);

public sealed record HoneyAuditStatus(string Subcategory, bool Success, bool Failure);

public sealed record HoneyOverview(
    HoneySettings Settings, IReadOnlyList<HoneyAccount> Accounts, IReadOnlyList<HoneyHit> Hits, IReadOnlyList<HoneyAuditStatus> Audit, string? AuditError,
    DateTimeOffset? LastPoll, string? WatchError);

/// <summary>Reads Security log events (abstracted for tests).</summary>
public interface ISecurityLogReader
{
    long LatestRecordId();
    IEnumerable<HoneyEvent> Read(string xpath);
}

[SupportedOSPlatform("windows")]
public sealed class WindowsSecurityLogReader : ISecurityLogReader
{
    public long LatestRecordId()
    {
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName) { ReverseDirection = true });
        using var rec = reader.ReadEvent();
        return rec?.RecordId ?? 0;
    }

    public IEnumerable<HoneyEvent> Read(string xpath)
    {
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, xpath));
        var n = 0;
        for (var rec = reader.ReadEvent(); rec is not null && n < 2000; rec = reader.ReadEvent(), n++)
            using (rec)
            {
                var xml = XElement.Parse(rec.ToXml());
                var data = xml.Descendants().Where(e => e.Name.LocalName == "Data" && e.Attribute("Name") is not null)
                    .GroupBy(e => e.Attribute("Name")!.Value).ToDictionary(g => g.Key, g => g.First().Value, StringComparer.OrdinalIgnoreCase);
                var time = rec.TimeCreated is { } t ? new DateTimeOffset(t.ToUniversalTime(), TimeSpan.Zero) : DateTimeOffset.UtcNow;
                yield return new HoneyEvent(rec.RecordId ?? 0, rec.Id, time, data);
            }
    }
}

/// <summary>
/// Decoy ("honey") accounts in Active Directory: users nobody uses, made to look attractive (a fake SQL service name,
/// adminCount, optionally no pre-authentication). Any authentication with them is an attack — Kerberoasting, AS-REP
/// roasting, password spraying with an enumerated user list — and is reported at once with no false positives.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class HoneyAccountService(
    IPowerShellExecutor ps, DirectoryService directory, ISecurityLogReader log, DetectionStore detections, FirewallService firewall,
    SecuritySettingsStore securitySettings, AlertService alerts, IAuditLog audit, TimeProvider clock, ILogger<HoneyAccountService> logger)
{
    public const int MaxAccounts = 12;
    public const int MaxHits = 1000;
    private const string Ad = "ActiveDirectory";

    private sealed class State
    {
        public HoneySettings Settings { get; set; } = new();
        public List<HoneyAccount> Accounts { get; set; } = [];
        public List<HoneyHit> Hits { get; set; } = [];
        public long Cursor { get; set; }
    }

    private readonly string _file = JsonFile.PathOf("deception", "honey.json");
    private readonly Lock _gate = new();
    private readonly SemaphoreSlim _poll = new(1, 1);
    private readonly Dictionary<string, DateTimeOffset> _cooldown = new(StringComparer.OrdinalIgnoreCase);
    private State? _state;
    private State St => _state ??= JsonFile.Load<State>(_file) ?? new State();
    private void Save() => JsonFile.Save(_file, St);

    public DateTimeOffset? LastPoll { get; private set; }
    public string? WatchError { get; private set; }

    /// <summary>The decoy accounts (other features can leave them alone, e.g. stale-account clean-ups).</summary>
    public IReadOnlyList<string> AccountNames()
    {
        lock (_gate) return [.. St.Accounts.Select(a => a.Sam)];
    }

    // ---------------- overview / settings ----------------

    public async Task<HoneyOverview> OverviewAsync(CancellationToken ct)
    {
        var (auditRows, auditError) = await AuditStatusAsync(ct);
        lock (_gate)
            return new HoneyOverview(St.Settings, [.. St.Accounts.OrderBy(a => a.Sam, StringComparer.OrdinalIgnoreCase)],
                [.. St.Hits.OrderByDescending(h => h.At)], auditRows, auditError, LastPoll, WatchError);
    }

    public HoneySettings SaveSettings(HoneySettings s)
    {
        lock (_gate) { St.Settings = s; Save(); }
        return s;
    }

    public void ClearHits()
    {
        lock (_gate) { St.Hits.Clear(); Save(); }
    }

    // ---------------- decoys in AD ----------------

    public async Task<HoneyAccount> CreateAsync(HoneyCreateRequest req, string actor, CancellationToken ct)
    {
        var sam = V.Sam(req.Sam);
        var display = V.ObjectName(string.IsNullOrWhiteSpace(req.DisplayName) ? sam : req.DisplayName, "Display name");
        var ou = string.IsNullOrWhiteSpace(req.OuDn) ? null : V.DistinguishedName(req.OuDn);
        var description = V.Optional(req.Description, 256);
        lock (_gate)
        {
            if (St.Accounts.Count >= MaxAccounts) throw new ArgumentException($"At most {MaxAccounts} decoy accounts (a few well-placed ones are enough).");
            if (St.Accounts.Any(a => a.Sam.Equals(sam, StringComparison.OrdinalIgnoreCase))) throw new ArgumentException("That decoy already exists.");
        }
        var exists = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("LDAPFilter", $"(sAMAccountName={DirectoryService.LdapEscape(sam)})"), ct);
        exists.EnsureSuccess();
        if (exists.Objects.Count > 0) throw new ArgumentException($"'{sam}' already exists in Active Directory: choose a new name (a decoy must never be a real account).");

        var dom = await ps.InvokeAsync(PsCommand.Of("Get-ADDomain").FromModule(Ad), ct);
        dom.EnsureSuccess();
        var dnsRoot = dom.Objects[0].Req("DNSRoot");
        string? spn = null;
        if (req.Kerberoast)
        {
            spn = $"MSSQLSvc/sql-{sam.ToLowerInvariant().Replace('_', '-').Replace('.', '-')}.{dnsRoot}:1433";
            var taken = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("LDAPFilter", $"(servicePrincipalName={DirectoryService.LdapEscape(spn)})"), ct);
            taken.EnsureSuccess();
            if (taken.Objects.Count > 0) throw new ArgumentException($"The service name {spn} is already used.");
        }

        var cmd = PsCommand.Of("New-ADUser").FromModule(Ad).With("Name", display).With("SamAccountName", sam).With("UserPrincipalName", $"{sam}@{dnsRoot}")
            .With("DisplayName", display).With("AccountPassword", Secure.From(HoneyDetection.RandomPassword())).With("Enabled", true)
            .With("PasswordNeverExpires", true).With("CannotChangePassword", true).Switch("PassThru");
        if (ou is not null) cmd.With("Path", ou);
        if (description is not null) cmd.With("Description", description);
        var created = await ps.InvokeAsync(cmd, ct);
        created.EnsureSuccess();
        var dn = created.Objects.FirstOrDefault()?.Req("DistinguishedName") is { Length: > 0 } d ? d : throw new InvalidOperationException("The account was not created.");
        try
        {
            if (spn is not null)
                (await ps.InvokeAsync(PsCommand.Of("Set-ADUser").FromModule(Ad).With("Identity", dn).With("Add", new Hashtable { ["servicePrincipalName"] = spn }), ct)).EnsureSuccess();
            if (req.LooksAdmin)
                (await ps.InvokeAsync(PsCommand.Of("Set-ADUser").FromModule(Ad).With("Identity", dn).With("Replace", new Hashtable { ["adminCount"] = 1 }), ct)).EnsureSuccess();
            (await ps.InvokeAsync(PsCommand.Of("Set-ADAccountControl").FromModule(Ad).With("Identity", dn).With("AccountNotDelegated", true)
                .With("DoesNotRequirePreAuth", req.AsRep), ct)).EnsureSuccess();
        }
        catch (PowerShellExecutionException)
        {
            // half-made decoy: remove it rather than leave an odd account behind
            await ps.InvokeAsync(PsCommand.Of("Remove-ADUser").FromModule(Ad).With("Identity", dn).With("Confirm", false), ct);
            throw;
        }
        var acct = new HoneyAccount(Guid.NewGuid(), sam, dn, display, spn, req.AsRep, req.LooksAdmin, clock.GetUtcNow(), actor, 0, null);
        lock (_gate) { St.Accounts.Add(acct); Save(); }
        return acct;
    }

    /// <summary>Stops watching a decoy; with removeFromAd it is also deleted from Active Directory.</summary>
    public async Task<HoneyAccount?> DeleteAsync(Guid id, bool removeFromAd, CancellationToken ct)
    {
        HoneyAccount? acct;
        lock (_gate) acct = St.Accounts.FirstOrDefault(a => a.Id == id);
        if (acct is null) return null;
        if (removeFromAd)
        {
            var r = await ps.InvokeAsync(PsCommand.Of("Remove-ADUser").FromModule(Ad).With("Identity", acct.Dn).With("Confirm", false), ct);
            if (!r.Success && !string.Join(" ", r.Errors).Contains("Cannot find", StringComparison.OrdinalIgnoreCase)) r.EnsureSuccess();
        }
        lock (_gate) { St.Accounts.RemoveAll(a => a.Id == id); Save(); }
        return acct;
    }

    // ---------------- audit policy on this DC ----------------

    private static async Task<(bool Ok, string Output)> AuditPolAsync(IReadOnlyList<string> args, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo("auditpol.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var output = await p.StandardOutput.ReadToEndAsync(ct) + await p.StandardError.ReadToEndAsync(ct);
            await p.WaitForExitAsync(ct);
            return (p.ExitCode == 0, output);
        }
        catch (System.ComponentModel.Win32Exception ex) { return (false, ex.Message); }
    }

    public async Task<(IReadOnlyList<HoneyAuditStatus>, string?)> AuditStatusAsync(CancellationToken ct)
    {
        var (ok, output) = await AuditPolAsync(["/get", "/subcategory:" + string.Join(",", HoneyDetection.AuditSubcategories.Select(s => s.Guid)), "/r"], ct);
        if (!ok) return ([], output.Trim() is { Length: > 0 } o ? o : "auditpol failed (needs administrator rights).");
        var values = HoneyDetection.ParseAuditPol(output);
        return ([.. HoneyDetection.AuditSubcategories.Select(s => values.TryGetValue(s.Name, out var v)
            ? new HoneyAuditStatus(s.Name, (v & 1) != 0, (v & 2) != 0) : new HoneyAuditStatus(s.Name, false, false))], null);
    }

    /// <summary>Turns on success + failure auditing for the subcategories the watch needs, on this DC (a GPO audit policy can override it).</summary>
    public async Task EnableAuditingAsync(CancellationToken ct)
    {
        foreach (var (guid, name) in HoneyDetection.AuditSubcategories)
        {
            var (ok, output) = await AuditPolAsync(["/set", "/subcategory:" + guid, "/success:enable", "/failure:enable"], ct);
            if (!ok) throw new InvalidOperationException($"Could not turn on auditing for {name}: {output.Trim()}");
        }
    }

    // ---------------- the watch ----------------

    /// <summary>Reads new Security events about the decoys and responds; returns the new hits.</summary>
    public async Task<IReadOnlyList<HoneyHit>> PollAsync(CancellationToken ct)
    {
        await _poll.WaitAsync(ct);
        try
        {
            List<string> names; long cursor;
            lock (_gate) { names = [.. St.Accounts.Select(a => a.Sam)]; cursor = St.Cursor; }
            if (names.Count == 0) return [];
            var hits = new List<HoneyHit>();
            long latest;
            try
            {
                latest = log.LatestRecordId();
                if (latest <= cursor && cursor > 0) { LastPoll = clock.GetUtcNow(); WatchError = null; return []; }
                var seen = new HashSet<long>();
                foreach (var q in HoneyDetection.Queries(names, cursor, latest))
                    foreach (var e in log.Read(q))
                        if ((cursor == 0 || e.RecordId > cursor) && e.RecordId <= latest && seen.Add(e.RecordId) && HoneyDetection.Classify(e, names) is { } hit)
                            hits.Add(hit);
                WatchError = null;
            }
            catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
            {
                WatchError = ex.Message;
                return [];
            }
            LastPoll = clock.GetUtcNow();
            lock (_gate)
            {
                St.Cursor = latest;
                foreach (var h in hits.OrderBy(h => h.At))
                {
                    St.Hits.Add(h);
                    var i = St.Accounts.FindIndex(a => a.Sam.Equals(h.Account, StringComparison.OrdinalIgnoreCase));
                    if (i >= 0) St.Accounts[i] = St.Accounts[i] with { Hits = St.Accounts[i].Hits + 1, LastHitUtc = h.At };
                }
                if (St.Hits.Count > MaxHits) St.Hits.RemoveRange(0, St.Hits.Count - MaxHits);
                Save();
            }
            foreach (var h in hits.OrderBy(h => h.At)) await RespondAsync(h, ct);
            return hits;
        }
        finally { _poll.Release(); }
    }

    private async Task RespondAsync(HoneyHit h, CancellationToken ct)
    {
        // one detection/alert/response per decoy, kind and source every 10 minutes (a spray hits many times)
        var key = $"{h.Account}|{h.Kind}|{h.SourceIp ?? h.Requester ?? "?"}";
        if (_cooldown.TryGetValue(key, out var until) && h.At < until) return;
        _cooldown[key] = h.At.AddMinutes(10);

        var title = HoneyDetection.Title(h);
        var detail = HoneyDetection.Detail(h);
        HoneySettings s;
        lock (_gate) s = St.Settings;
        var actions = new List<string>();
        if (s.BlockSource && h.SourceIp is { } ip)
        {
            try
            {
                var hours = securitySettings.Get().BlockHours;
                await firewall.BlockAsync(ip, title, "honey", hours > 0 ? TimeSpan.FromHours(hours) : null, "ServerGuard", ct);
                actions.Add($"blocked {ip}");
            }
            catch (ArgumentException ex) { actions.Add($"not blocked: {ex.Message}"); }
            catch (PowerShellExecutionException ex) { logger.LogWarning(ex, "Firewall block of {Ip} failed", ip); actions.Add("firewall block failed"); }
        }
        if (s.DisableRequester && h.Kind == HoneyHitKinds.Kerberoast && h.Requester is { } req)
        {
            var sam = req.Split('@')[0].Split('\\')[^1];
            try { await directory.SetEnabledAsync(sam, false, ct); actions.Add($"disabled {sam}"); }
            catch (Exception ex) when (ex is DirectoryValidationException or PowerShellExecutionException) { actions.Add($"could not disable {sam}: {ex.Message}"); }
        }
        var full = actions.Count > 0 ? $"{detail} Response: {string.Join("; ", actions)}." : detail;
        detections.Add([new Detection("honey-account", DetectionSeverity.Critical, title, full, h.At, h.SourceIp, h.Requester ?? h.Account)]);
        alerts.Raise($"honey:{h.Account}:{h.Kind}:{h.SourceIp ?? h.Requester}", Severity.Critical, "security", title, full, h.SourceIp ?? h.Account);
        await audit.AppendAsync(new AuditEvent("ServerGuard", "honey.triggered", h.Account, full, true, h.SourceIp), ct);
    }
}
