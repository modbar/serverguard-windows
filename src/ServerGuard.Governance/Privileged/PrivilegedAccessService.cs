using System.Runtime.Versioning;
using System.Text;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Governance.Approvals;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Software;

namespace ServerGuard.Governance.Privileged;

public sealed record PrivilegedSettings(IReadOnlyList<string>? EligibleGroups = null, int MaxMinutes = 480, bool RequireApproval = true)
{
    public static readonly IReadOnlyList<string> DefaultGroups =
        ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Server Operators", "Backup Operators", "Group Policy Creator Owners", "DnsAdmins"];

    public IReadOnlyList<string> Groups => EligibleGroups is { Count: > 0 } g ? g : DefaultGroups;
}

public static class ElevationStatus
{
    public const string Pending = "pending", Active = "active", Expired = "expired", Rejected = "rejected", Revoked = "revoked", Failed = "failed", Cancelled = "cancelled";
}

public sealed record Elevation(
    Guid Id, string User, string Group, int Minutes, string Reason, string RequestedBy, DateTimeOffset RequestedUtc, string Status,
    Guid? ApprovalId = null, string? ApprovedBy = null, DateTimeOffset? StartUtc = null, DateTimeOffset? EndUtc = null,
    bool AdTimeToLive = false, string? Error = null, string? EndedBy = null);

public sealed record ElevationRequest(string? User, string Group, int Minutes, string Reason);

public sealed record AdminMember(string Group, string Name, string? Sam, string ObjectClass, string Dn, bool Temporary, bool BuiltIn);

public sealed record TieringStatus(bool Deployed, Guid? GpoId, IReadOnlyList<string> LinkedTo, DateTimeOffset? UpdatedUtc);

public sealed record PrivilegedOverview(
    PrivilegedSettings Settings, bool PamFeature, IReadOnlyList<Elevation> Active, IReadOnlyList<Elevation> Pending, IReadOnlyList<Elevation> History,
    IReadOnlyList<AdminMember> Standing, IReadOnlyList<AdGroupMember> ProtectedUsers, TieringStatus Tiering, string? Error);

public sealed record TieringRequest(IReadOnlyList<string> TargetDns);
public sealed record MemberBody(string Group, string Member);

/// <summary>
/// Just-in-time admin rights: a user asks for a privileged group for N minutes with a reason, a second admin approves,
/// ServerGuard adds the membership and removes it when the time is up. When the forest has the Privileged Access
/// Management feature, AD itself also expires the membership (time-to-live link), so it ends even if ServerGuard is down.
/// Also: standing admin memberships, the Protected Users group and the admin-tiering policy (admins cannot log on to
/// workstations).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PrivilegedAccessService(
    IPowerShellExecutor ps, DirectoryService directory, DomainService domain, GpoService gpo, ApprovalService approvals, AlertService alerts,
    TimeProvider clock, ILogger<PrivilegedAccessService> logger)
{
    public const string TieringGpoName = "ServerGuard Admin Tiering";
    /// <summary>Security settings client-side extension (user rights live in GptTmpl.inf).</summary>
    public const string SecurityCse = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]";
    private const string Ad = "ActiveDirectory";

    private sealed class State
    {
        public PrivilegedSettings Settings { get; set; } = new();
        public List<Elevation> Elevations { get; set; } = [];
        public Guid? TieringGpo { get; set; }
        public List<string> TieringLinks { get; set; } = [];
        public DateTimeOffset? TieringUpdated { get; set; }
    }

    private readonly string _file = JsonFile.PathOf("governance", "privileged.json");
    private readonly SemaphoreSlim _gate = new(1, 1);
    private State Load() => JsonFile.Load<State>(_file) ?? new State();
    private void Save(State s)
    {
        s.Elevations = [.. s.Elevations.OrderByDescending(e => e.RequestedUtc).Take(1000)];
        JsonFile.Save(_file, s);
    }

    public PrivilegedSettings Settings() => Load().Settings;

    public PrivilegedSettings SaveSettings(PrivilegedSettings s)
    {
        if (s.MaxMinutes is < 15 or > 1440) throw new ArgumentException("Maximum duration must be 15 to 1440 minutes.");
        var groups = s.Groups.Select(g => DirectoryValidation.ObjectName(g, "Group")).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var st = Load();
        st.Settings = s with { EligibleGroups = groups };
        Save(st);
        return st.Settings;
    }

    /// <summary>Validates a request (pure, unit-tested).</summary>
    public static (string User, string Group, int Minutes, string Reason) Validate(ElevationRequest r, string requester, bool canRequestForOthers, PrivilegedSettings s)
    {
        var user = string.IsNullOrWhiteSpace(r.User) ? ApprovalService.Bare(requester) : DirectoryValidation.Sam(r.User);
        if (!user.Equals(ApprovalService.Bare(requester), StringComparison.OrdinalIgnoreCase) && !canRequestForOthers)
            throw new UnauthorizedAccessException("You can only request admin rights for your own account.");
        var group = s.Groups.FirstOrDefault(g => g.Equals(r.Group?.Trim(), StringComparison.OrdinalIgnoreCase))
                    ?? throw new ArgumentException($"'{r.Group}' is not in the list of groups that can be requested.");
        if (r.Minutes < 5 || r.Minutes > s.MaxMinutes) throw new ArgumentException($"Duration must be 5 to {s.MaxMinutes} minutes.");
        var reason = r.Reason?.Trim() ?? "";
        if (reason.Length < 5) throw new ArgumentException("Write the reason (what you need the rights for).");
        return (user, group, r.Minutes, reason.Length > 500 ? reason[..500] : reason);
    }

    public async Task<Elevation> RequestAsync(ElevationRequest r, string requester, bool canRequestForOthers, bool canSelfApprove, CancellationToken ct,
        bool skipApproval = false)
    {
        var st = Load();
        var (user, group, minutes, reason) = Validate(r, requester, canRequestForOthers, st.Settings);
        if (st.Elevations.Any(e => e.Status is ElevationStatus.Pending or ElevationStatus.Active
                                   && e.User.Equals(user, StringComparison.OrdinalIgnoreCase) && e.Group.Equals(group, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException($"{user} already has a pending or active request for {group}.");

        var e = new Elevation(Guid.NewGuid(), user, group, minutes, reason, requester, clock.GetUtcNow(), ElevationStatus.Pending);
        if (!(canSelfApprove && (skipApproval || !st.Settings.RequireApproval)))
        {
            var a = approvals.Create(ApprovalKinds.Elevation, "POST", "/api/privileged/elevations", null, $"{{\"id\":\"{e.Id}\"}}", requester,
                $"{user} → {group} for {minutes} min: {reason}", reason);
            e = e with { ApprovalId = a.Id };
            await _gate.WaitAsync(ct);
            try { var s2 = Load(); s2.Elevations.Add(e); Save(s2); }
            finally { _gate.Release(); }
            return e;
        }
        await _gate.WaitAsync(ct);
        try { var s2 = Load(); s2.Elevations.Add(e); Save(s2); }
        finally { _gate.Release(); }
        return await GrantAsync(e.Id, requester + (skipApproval ? " (administrator, approvals skipped)" : " (no approval required)"), ct);
    }

    /// <summary>Called when the linked approval is decided.</summary>
    public async Task<Elevation> DecideAsync(Guid elevationId, bool approve, string approver, IEnumerable<string> approverRoles, string? note, CancellationToken ct)
    {
        var e = Load().Elevations.FirstOrDefault(x => x.Id == elevationId) ?? throw new KeyNotFoundException("Request not found.");
        if (e.Status != ElevationStatus.Pending) throw new InvalidOperationException($"This request is already {e.Status}.");
        if (e.ApprovalId is { } aid) approvals.Decide(aid, new ApprovalDecision(approve, note), approver, approverRoles);
        else if (ApprovalService.SameUser(e.RequestedBy, approver)) throw new InvalidOperationException("You cannot approve your own request.");
        if (!approve) return await UpdateAsync(elevationId, x => x with { Status = ElevationStatus.Rejected, ApprovedBy = approver, EndedBy = approver }, ct);
        var granted = await GrantAsync(elevationId, approver, ct);
        if (e.ApprovalId is { } used) approvals.MarkUsed(used);
        return granted;
    }

    public async Task<Elevation> CancelAsync(Guid id, string user, CancellationToken ct)
    {
        var e = Load().Elevations.FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Request not found.");
        if (!ApprovalService.SameUser(e.RequestedBy, user)) throw new UnauthorizedAccessException("Only the requester can cancel.");
        if (e.Status != ElevationStatus.Pending) throw new InvalidOperationException($"This request is already {e.Status}.");
        if (e.ApprovalId is { } aid) { try { approvals.Cancel(aid, user); } catch (InvalidOperationException) { } }
        return await UpdateAsync(id, x => x with { Status = ElevationStatus.Cancelled, EndedBy = user }, ct);
    }

    private async Task<Elevation> GrantAsync(Guid id, string approver, CancellationToken ct)
    {
        var e = Load().Elevations.First(x => x.Id == id);
        var start = clock.GetUtcNow();
        var ttl = TimeSpan.FromMinutes(e.Minutes);
        var pam = await PamEnabledAsync(ct);
        var cmd = PsCommand.Of("Add-ADGroupMember").FromModule(Ad).With("Identity", e.Group).With("Members", new[] { e.User });
        if (pam) cmd = cmd.With("MemberTimeToLive", ttl);
        var r = await ps.InvokeAsync(cmd, ct);
        if (!r.Success)
        {
            var err = string.Join(" ", r.Errors);
            logger.LogWarning("JIT grant {User} -> {Group} failed: {Error}", e.User, e.Group, err);
            return await UpdateAsync(id, x => x with { Status = ElevationStatus.Failed, ApprovedBy = approver, Error = err }, ct);
        }
        logger.LogInformation("JIT: {User} added to {Group} until {End} (AD TTL: {Pam})", e.User, e.Group, start + ttl, pam);
        return await UpdateAsync(id, x => x with { Status = ElevationStatus.Active, ApprovedBy = approver, StartUtc = start, EndUtc = start + ttl, AdTimeToLive = pam }, ct);
    }

    /// <summary>Ends an active elevation now (manual revoke) or when it expires (scheduler).</summary>
    public async Task<Elevation> RevokeAsync(Guid id, string by, CancellationToken ct)
    {
        var e = Load().Elevations.FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Request not found.");
        if (e.Status != ElevationStatus.Active) throw new InvalidOperationException($"This elevation is {e.Status}.");
        var r = await ps.InvokeAsync(PsCommand.Of("Remove-ADGroupMember").FromModule(Ad).With("Identity", e.Group).With("Members", new[] { e.User }).With("Confirm", false), ct);
        // "is not a member" = AD already expired the TTL link: fine.
        if (!r.Success && !string.Join(" ", r.Errors).Contains("member", StringComparison.OrdinalIgnoreCase))
        {
            var err = string.Join(" ", r.Errors);
            alerts.Raise($"jit-revoke:{e.Id}", Severity.Critical, "security", $"Could not remove {e.User} from {e.Group} (temporary admin rights ended)", err);
            return await UpdateAsync(id, x => x with { Error = err }, ct);
        }
        alerts.Resolve($"jit-revoke:{e.Id}");
        var expired = by == "expiry";
        return await UpdateAsync(id, x => x with { Status = expired ? ElevationStatus.Expired : ElevationStatus.Revoked, EndedBy = by, EndUtc = expired ? x.EndUtc : clock.GetUtcNow(), Error = null }, ct);
    }

    /// <summary>Scheduler tick: removes memberships whose time is up; expires requests nobody approved.</summary>
    public async Task<int> SweepAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var n = 0;
        foreach (var e in Load().Elevations.Where(x => x.Status == ElevationStatus.Active && x.EndUtc <= now).ToList())
        {
            try { await RevokeAsync(e.Id, "expiry", ct); n++; }
            catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException) { logger.LogWarning(ex, "JIT expiry for {User} failed", e.User); }
        }
        foreach (var e in Load().Elevations.Where(x => x.Status == ElevationStatus.Pending && x.ApprovalId is { } a && SafeStatus(a) is ApprovalStatus.Expired or ApprovalStatus.Cancelled).ToList())
            await UpdateAsync(e.Id, x => x with { Status = ElevationStatus.Cancelled, EndedBy = "expired (not approved in time)" }, ct);
        return n;
    }

    private string? SafeStatus(Guid approvalId)
    {
        try { _ = approvals.List(); return approvals.Get(approvalId).Status; }
        catch (KeyNotFoundException) { return ApprovalStatus.Expired; }
    }

    private async Task<Elevation> UpdateAsync(Guid id, Func<Elevation, Elevation> change, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var st = Load();
            var i = st.Elevations.FindIndex(x => x.Id == id);
            if (i < 0) throw new KeyNotFoundException("Request not found.");
            st.Elevations[i] = change(st.Elevations[i]);
            Save(st);
            return st.Elevations[i];
        }
        finally { _gate.Release(); }
    }

    public IReadOnlyList<Elevation> Elevations() => Load().Elevations;

    // ---------------- AD: PAM feature, standing admins, Protected Users ----------------

    public async Task<bool> PamEnabledAsync(CancellationToken ct)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADOptionalFeature").FromModule(Ad).With("Filter", "Name -like 'Privileged*'"), ct);
        return r.Success && r.Objects.FirstOrDefault() is { } f && f.List("EnabledScopes").Count > 0;
    }

    /// <summary>Turns on the forest's Privileged Access Management feature. Irreversible; needs forest level Windows Server 2016+.</summary>
    public async Task EnablePamAsync(CancellationToken ct)
    {
        var forest = await ps.InvokeAsync(PsCommand.Of("Get-ADForest").FromModule(Ad), ct);
        forest.EnsureSuccess();
        var name = forest.Objects.FirstOrDefault()?.Str("Name") ?? throw new InvalidOperationException("Cannot read the forest.");
        var r = await ps.InvokeAsync(PsCommand.Of("Enable-ADOptionalFeature").FromModule(Ad).With("Identity", "Privileged Access Management Feature")
            .With("Scope", "ForestOrConfigurationSet").With("Target", name).With("Confirm", false), ct);
        if (!r.Success)
            throw new InvalidOperationException("Could not enable the feature (the forest functional level must be Windows Server 2016 or newer, and you need Enterprise Admins): "
                                                + string.Join(" ", r.Errors));
    }

    public async Task<PrivilegedOverview> OverviewAsync(CancellationToken ct)
    {
        await SweepAsync(ct);
        var st = Load();
        var active = st.Elevations.Where(e => e.Status == ElevationStatus.Active).ToList();
        var pending = st.Elevations.Where(e => e.Status == ElevationStatus.Pending).ToList();
        var history = st.Elevations.Where(e => e.Status is not (ElevationStatus.Active or ElevationStatus.Pending)).Take(200).ToList();
        var tiering = new TieringStatus(st.TieringGpo is not null, st.TieringGpo, st.TieringLinks, st.TieringUpdated);
        try
        {
            var pam = await PamEnabledAsync(ct);
            var standing = new List<AdminMember>();
            foreach (var g in st.Settings.Groups)
            {
                IReadOnlyList<AdGroupMember> members;
                try { members = await directory.GetGroupMembersAsync(g, ct); }
                catch (Exception ex) when (ex is PowerShellExecutionException or DirectoryValidationException) { continue; } // group missing (e.g. DnsAdmins without DNS)
                foreach (var m in members)
                {
                    var temp = active.Any(e => e.Group.Equals(g, StringComparison.OrdinalIgnoreCase) && e.User.Equals(m.SamAccountName, StringComparison.OrdinalIgnoreCase));
                    standing.Add(new AdminMember(g, m.Name, m.SamAccountName, m.ObjectClass, m.DistinguishedName, temp, IsBuiltIn(g, m)));
                }
            }
            var prot = await directory.GetGroupMembersAsync("Protected Users", ct);
            return new PrivilegedOverview(st.Settings, pam, active, pending, history, standing, prot, tiering, null);
        }
        catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException or DirectoryValidationException)
        {
            return new PrivilegedOverview(st.Settings, false, active, pending, history, [], [], tiering, AdError(ex));
        }
    }

    internal static string AdError(Exception ex) => ex.Message.Contains("'ActiveDirectory'", StringComparison.OrdinalIgnoreCase)
        ? "Active Directory tools are not available here: run ServerGuard on a domain controller (or install RSAT AD tools)."
        : ex.Message;

    /// <summary>Members that must stay: nested built-in groups and the built-in Administrator (break-glass).</summary>
    public static bool IsBuiltIn(string group, AdGroupMember m) =>
        m.ObjectClass.Equals("group", StringComparison.OrdinalIgnoreCase) && group.Equals("Administrators", StringComparison.OrdinalIgnoreCase)
        || m.SamAccountName?.Equals("Administrator", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Removes a standing (permanent) member of an admin group. Refuses to leave the group with nobody, and keeps break-glass members.</summary>
    public async Task RemoveStandingAsync(MemberBody b, CancellationToken ct)
    {
        var st = Load();
        var group = st.Settings.Groups.FirstOrDefault(g => g.Equals(b.Group, StringComparison.OrdinalIgnoreCase)) ?? throw new ArgumentException("Not an admin group managed here.");
        var members = await directory.GetGroupMembersAsync(group, ct);
        var m = members.FirstOrDefault(x => x.DistinguishedName.Equals(b.Member, StringComparison.OrdinalIgnoreCase) || x.SamAccountName?.Equals(b.Member, StringComparison.OrdinalIgnoreCase) == true)
                ?? throw new KeyNotFoundException($"{b.Member} is not a member of {group}.");
        if (IsBuiltIn(group, m)) throw new InvalidOperationException("The built-in Administrator and built-in groups are kept as the emergency (break-glass) access.");
        if (members.Count(x => x.ObjectClass.Equals("user", StringComparison.OrdinalIgnoreCase)) <= 1 && group.Equals("Domain Admins", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Domain Admins would be left with no user: keep at least one (break-glass) account.");
        await directory.RemoveGroupMembersAsync(group, [m.DistinguishedName], ct);
    }

    public Task AddProtectedAsync(string member, CancellationToken ct) => directory.AddGroupMembersAsync("Protected Users", [member], ct);
    public Task RemoveProtectedAsync(string member, CancellationToken ct) => directory.RemoveGroupMembersAsync("Protected Users", [member], ct);

    // ---------------- admin tiering policy ----------------

    /// <summary>GptTmpl.inf that denies Domain/Enterprise/Schema Admins every kind of logon on the computers it applies to (pure, unit-tested).</summary>
    public static string TieringTemplate(string domainSid)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(domainSid, @"^S-1-5-21-\d+-\d+-\d+$")) throw new ArgumentException("Bad domain SID.");
        var sids = string.Join(",", new[] { "512", "519", "518" }.Select(rid => $"*{domainSid}-{rid}"));
        var sb = new StringBuilder();
        sb.Append("[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n[Privilege Rights]\r\n");
        foreach (var right in new[] { "SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight", "SeDenyBatchLogonRight", "SeDenyServiceLogonRight" })
            sb.Append(right).Append(" = ").Append(sids).Append("\r\n");
        return sb.ToString();
    }

    public async Task<TieringStatus> DeployTieringAsync(TieringRequest req, CancellationToken ct)
    {
        var targets = (req.TargetDns ?? []).Select(t => t.Trim()).Where(t => t.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (targets.Count == 0) throw new ArgumentException("Choose the OUs that contain the users' computers (workstations).");
        var info = await domain.GetDomainInfoAsync(ct);
        targets = targets.Select(DirectoryValidation.DistinguishedName).ToList();
        if (targets.Any(t => t.Equals(info.DistinguishedName, StringComparison.OrdinalIgnoreCase) || t.Contains("OU=Domain Controllers,", StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("Link this policy only to workstation OUs: never to the whole domain or Domain Controllers (admins must still log on to servers and DCs).");

        var d = await ps.InvokeAsync(PsCommand.Of("Get-ADDomain").FromModule(Ad), ct);
        d.EnsureSuccess();
        var sid = d.Objects.FirstOrDefault()?.Str("DomainSID") ?? throw new InvalidOperationException("Cannot read the domain SID.");

        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters");
        var sysvolRoot = key?.GetValue("SysVol") as string ?? throw new InvalidOperationException("This server is not a domain controller (no SYSVOL).");
        var sysvol = Path.Combine(sysvolRoot, info.DnsRoot);

        var st = Load();
        var existing = (await gpo.ListAsync(ct)).FirstOrDefault(g => g.Name.Equals(TieringGpoName, StringComparison.OrdinalIgnoreCase));
        var id = existing?.Id ?? await gpo.CreateAsync(new NewGpoRequest(TieringGpoName,
            "Domain, Enterprise and Schema Admins cannot log on to workstations (protects admin credentials). Managed by ServerGuard.", null), ct);

        var gpoFolder = Path.Combine(sysvol, "Policies", $"{{{id.ToString().ToUpperInvariant()}}}");
        var secedit = Path.Combine(gpoFolder, "Machine", "Microsoft", "Windows NT", "SecEdit");
        Directory.CreateDirectory(secedit);
        await File.WriteAllTextAsync(Path.Combine(secedit, "GptTmpl.inf"), TieringTemplate(sid), new UnicodeEncoding(false, true), ct);

        var gpoDn = $"CN={{{id.ToString().ToUpperInvariant()}}},CN=Policies,CN=System,{info.DistinguishedName}";
        var read = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("Identity", gpoDn).With("Properties", new[] { "versionNumber", "gPCMachineExtensionNames" }), ct);
        read.EnsureSuccess();
        var obj = read.Objects.FirstOrDefault() ?? throw new InvalidOperationException($"GPO object not found in AD: {gpoDn}");
        var version = AgentRollout.NextMachineVersion(int.TryParse(obj.GetValueOrDefault("versionNumber")?.ToString(), out var v) ? v : 0);
        var extensions = AgentRollout.MergeExtensionNames(obj.GetValueOrDefault("gPCMachineExtensionNames")?.ToString(), SecurityCse);
        (await ps.InvokeAsync(PsCommand.Of("Set-ADObject").FromModule(Ad).With("Identity", gpoDn)
            .With("Replace", new System.Collections.Hashtable { ["versionNumber"] = version, ["gPCMachineExtensionNames"] = extensions }), ct)).EnsureSuccess();
        await File.WriteAllTextAsync(Path.Combine(gpoFolder, "GPT.INI"), $"[General]\r\nVersion={version}\r\ndisplayName={TieringGpoName}\r\n", Encoding.ASCII, ct);

        var links = (await gpo.GetLinksAsync(ct)).GetValueOrDefault(id) ?? [];
        foreach (var t in targets)
            if (!links.Any(l => l.TargetDn.Equals(t, StringComparison.OrdinalIgnoreCase)))
                await gpo.LinkAsync(id, new LinkRequest(t, true, false), ct);

        st = Load();
        st.TieringGpo = id;
        st.TieringLinks = [.. st.TieringLinks.Union(targets, StringComparer.OrdinalIgnoreCase)];
        st.TieringUpdated = clock.GetUtcNow();
        Save(st);
        return new TieringStatus(true, id, st.TieringLinks, st.TieringUpdated);
    }
}

/// <summary>Removes expired just-in-time memberships every minute (and once at start-up, after a restart or outage).</summary>
[SupportedOSPlatform("windows")]
public sealed class ElevationScheduler(PrivilegedAccessService s, ILogger<ElevationScheduler> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            try { await s.SweepAsync(stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "JIT sweep failed"); }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
