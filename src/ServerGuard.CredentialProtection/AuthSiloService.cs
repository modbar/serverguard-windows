using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;

namespace ServerGuard.CredentialProtection;

public sealed record SiloMember(string Dn, string Name, string? Sam, string ObjectClass, bool Granted, bool Assigned);

public sealed record SiloEvent(DateTimeOffset At, int Id, bool Audit, string Message);

/// <summary>State of the Tier 0 authentication policy silo.</summary>
/// <param name="DomainMode">Domain functional level (silos need Windows Server 2012 R2 or later).</param>
/// <param name="ArmoringDeployed">The "ServerGuard Kerberos Armoring" policy (KDC + client claims support) exists.</param>
/// <param name="BreakGlass">Domain Admins members left outside the silo (at least one is required before enforcing).</param>
public sealed record SiloStatus(
    string? DomainMode, bool Supported, bool ArmoringDeployed, bool Exists, bool Enforced, int TgtMinutes,
    IReadOnlyList<SiloMember> Members, IReadOnlyList<string> BreakGlass, IReadOnlyList<SiloEvent> Events, string? EventsError, string? Error);

/// <param name="Members">Accounts in the silo: admin users, their admin workstations (PAWs), domain controllers, gMSAs.</param>
/// <param name="TgtMinutes">Kerberos ticket lifetime for the admin users (default 4 hours, no renewal past it).</param>
/// <param name="Enforce">False = audit (failures are only logged on the DCs).</param>
public sealed record SiloRequest(IReadOnlyList<string> Members, int TgtMinutes = 240, bool Enforce = false);

/// <summary>
/// Tier 0 isolation with an authentication policy silo: the admin accounts in the silo can only get a Kerberos ticket on
/// computers that are also in the silo (domain controllers and admin workstations), with a short ticket lifetime, so a
/// stolen admin password or hash is useless on an ordinary PC. Runs in audit first; the DCs log what would fail.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AuthSiloService(IPowerShellExecutor ps)
{
    public const string SiloName = "SG-Tier0";
    public const string PolicyName = "SG-Tier0-Policy";
    public const string ArmoringGpo = "ServerGuard Kerberos Armoring";
    public const string FailuresLog = "Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController";
    private const string Ad = "ActiveDirectory";
    private const string Gp = "GroupPolicy";
    public const int MaxMembers = 200;

    /// <summary>Users of the silo can only authenticate from computers in the same silo (claims-based condition).</summary>
    public const string AllowedFromSddl = "O:SYG:SYD:(XA;OICI;CR;;;WD;(@USER.ad://ext/AuthenticationSilo == \"" + SiloName + "\"))";

    public static readonly (string Key, string Name, int Value)[] ArmoringValues =
    [
        (@"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters", "EnableCbacAndArmor", 1),
        (@"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters", "CbacAndArmorLevel", 1), // supported
        (@"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters", "EnableCbacAndArmor", 1),
    ];

    private readonly SemaphoreSlim _gate = new(1, 1);

    private static PsCommand AdCmd(string name) => PsCommand.Of(name).FromModule(Ad);

    /// <summary>Silos and authentication policies need the Windows Server 2012 R2 domain functional level or later.</summary>
    public static bool SupportsSilos(string? domainMode) =>
        domainMode is not null && (domainMode.Contains("2012R2", StringComparison.OrdinalIgnoreCase)
            || new[] { "2016", "2019", "2022", "2025", "Threshold" }.Any(v => domainMode.Contains(v, StringComparison.OrdinalIgnoreCase)));

    /// <summary>Name of an account from its DN (CN=Name,OU=...).</summary>
    public static string NameOf(string dn)
    {
        var first = dn.Split(',')[0];
        return first.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? first[3..] : first;
    }

    public async Task<SiloStatus> StatusAsync(CancellationToken ct)
    {
        string? mode = null;
        try
        {
            var dom = await ps.InvokeAsync(AdCmd("Get-ADDomain"), ct);
            dom.EnsureSuccess();
            mode = dom.Objects.FirstOrDefault()?.Str("DomainMode");
            var armoring = (await ps.InvokeAsync(PsCommand.Of("Get-GPO").FromModule(Gp).InWindowsPowerShell().With("Name", ArmoringGpo), ct)) is { Success: true, Objects.Count: > 0 };
            var silo = await GetSiloAsync(ct);
            var pol = await ps.InvokeAsync(AdCmd("Get-ADAuthenticationPolicy").With("Filter", $"Name -eq '{PolicyName}'").With("Properties", new[] { "UserTGTLifetimeMins" }), ct);
            var tgt = pol.Success ? pol.Objects.FirstOrDefault()?.Int("UserTGTLifetimeMins") ?? 240 : 240;
            var members = silo is null ? [] : await MembersAsync(silo.Value.Dn, silo.Value.Granted, ct);
            var breakGlass = await BreakGlassAsync(members, ct);
            var (events, evError) = await EventsAsync(ct);
            return new SiloStatus(mode, SupportsSilos(mode), armoring, silo is not null, silo?.Enforced ?? false, tgt, members, breakGlass, events, evError, null);
        }
        catch (PowerShellExecutionException ex)
        {
            return new SiloStatus(mode, SupportsSilos(mode), false, false, false, 240, [], [], [], null, ex.Message);
        }
    }

    private async Task<(string Dn, bool Enforced, IReadOnlyList<string> Granted)?> GetSiloAsync(CancellationToken ct)
    {
        var r = await ps.InvokeAsync(AdCmd("Get-ADAuthenticationPolicySilo").With("Filter", $"Name -eq '{SiloName}'")
            .With("Properties", new[] { "msDS-AuthNPolicySiloMembers", "msDS-AuthNPolicySiloEnforced" }), ct);
        r.EnsureSuccess();
        if (r.Objects.FirstOrDefault() is not { } o) return null;
        var enforced = o.Bool("Enforce") || o.Bool("msDS-AuthNPolicySiloEnforced");
        return (o.Req("DistinguishedName"), enforced, o.List("msDS-AuthNPolicySiloMembers"));
    }

    private async Task<IReadOnlyList<SiloMember>> MembersAsync(string siloDn, IReadOnlyList<string> granted, CancellationToken ct)
    {
        var r = await ps.InvokeAsync(AdCmd("Get-ADObject").With("LDAPFilter", $"(msDS-AssignedAuthNPolicySilo={DirectoryService.LdapEscape(siloDn)})")
            .With("Properties", new[] { "sAMAccountName", "objectClass" }), ct);
        r.EnsureSuccess();
        var assigned = r.Objects.ToDictionary(o => o.Req("DistinguishedName"), o => o, StringComparer.OrdinalIgnoreCase);
        var all = granted.Concat(assigned.Keys).Distinct(StringComparer.OrdinalIgnoreCase);
        return [.. all.Select(dn =>
        {
            var o = assigned.GetValueOrDefault(dn);
            return new SiloMember(dn, NameOf(dn), o?.Str("sAMAccountName"), o?.Str("ObjectClass") ?? "?", granted.Contains(dn, StringComparer.OrdinalIgnoreCase), o is not null);
        }).OrderBy(m => m.ObjectClass).ThenBy(m => m.Name, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Domain Admins user accounts that are not in the silo (they can still log on if the silo locks someone out).</summary>
    private async Task<IReadOnlyList<string>> BreakGlassAsync(IReadOnlyList<SiloMember> members, CancellationToken ct)
    {
        var r = await ps.InvokeAsync(AdCmd("Get-ADGroupMember").With("Identity", "Domain Admins").Switch("Recursive"), ct);
        if (!r.Success) return [];
        return BreakGlass(r.Objects.Where(o => string.Equals(o.Str("objectClass"), "user", StringComparison.OrdinalIgnoreCase))
            .Select(o => (o.Req("distinguishedName"), o.Str("SamAccountName") ?? o.Req("Name"))), members);
    }

    /// <summary>Admins (DN, name) not in the silo (pure, unit-tested).</summary>
    public static IReadOnlyList<string> BreakGlass(IEnumerable<(string Dn, string Name)> admins, IReadOnlyList<SiloMember> members) =>
        [.. admins.Where(a => !members.Any(m => string.Equals(m.Dn, a.Dn, StringComparison.OrdinalIgnoreCase))).Select(a => a.Name).Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary>The DC's authentication policy failure log (this server, when it is a domain controller). Ids 3xx are audit.</summary>
    private async Task<(IReadOnlyList<SiloEvent>, string?)> EventsAsync(CancellationToken ct)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Get-WinEvent").With("LogName", FailuresLog).With("MaxEvents", 200), ct);
        if (!r.Success)
        {
            var err = string.Join(" ", r.Errors);
            return ([], err.Contains("No events", StringComparison.OrdinalIgnoreCase) ? null : err);
        }
        return ([.. r.Objects.Select(o =>
        {
            var id = o.Int("Id") ?? 0;
            var msg = o.Str("Message") ?? "";
            return new SiloEvent(o.Date("TimeCreated") ?? DateTimeOffset.UtcNow, id, id >= 300, msg.Length > 600 ? msg[..600] : msg);
        })], null);
    }

    /// <summary>
    /// Creates/updates the "ServerGuard Kerberos Armoring" policy (claims + armoring support for KDCs and clients, needed by
    /// the silo's conditions) linked to the domain, and turns on the DC failure log on this server.
    /// </summary>
    public async Task PrepareAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var dom = await ps.InvokeAsync(AdCmd("Get-ADDomain"), ct);
            dom.EnsureSuccess();
            var domainDn = dom.Objects[0].Req("DistinguishedName");
            if (!SupportsSilos(dom.Objects[0].Str("DomainMode")))
                throw new InvalidOperationException("Authentication silos need the Windows Server 2012 R2 domain functional level or later. Raise the domain level first.");
            var gpo = await ps.InvokeAsync(PsCommand.Of("Get-GPO").FromModule(Gp).InWindowsPowerShell().With("Name", ArmoringGpo), ct);
            var id = gpo.Success && gpo.Objects.FirstOrDefault() is { } g && Guid.TryParse(g.Str("Id"), out var gid) ? gid : (Guid?)null;
            if (id is null)
            {
                var created = await ps.InvokeAsync(PsCommand.Of("New-GPO").FromModule(Gp).InWindowsPowerShell().With("Name", ArmoringGpo)
                    .With("Comment", "ServerGuard: Kerberos claims and armoring support (needed by the Tier 0 authentication silo)."), ct);
                created.EnsureSuccess();
                id = Guid.Parse(created.Objects[0].Req("Id"));
            }
            foreach (var (key, name, value) in ArmoringValues)
                (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule(Gp).InWindowsPowerShell().With("Guid", id.Value).With("Key", key)
                    .With("ValueName", name).With("Type", "DWord").With("Value", value), ct)).EnsureSuccess();
            var link = await ps.InvokeAsync(PsCommand.Of("New-GPLink").FromModule(Gp).InWindowsPowerShell().With("Guid", id.Value).With("Target", domainDn).With("LinkEnabled", "Yes"), ct);
            if (!link.Success && !string.Join(" ", link.Errors).Contains("already linked", StringComparison.OrdinalIgnoreCase)) link.EnsureSuccess();
            EnableFailureLog();
        }
        finally { _gate.Release(); }
    }

    private static void EnableFailureLog()
    {
        try
        {
            using var cfg = new EventLogConfiguration(FailuresLog);
            if (!cfg.IsEnabled) { cfg.IsEnabled = true; cfg.SaveChanges(); }
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException) { /* not a DC: the log does not exist here */ }
    }

    /// <summary>Checks a silo change before anything is written (pure, unit-tested).</summary>
    public static void ValidateRequest(SiloRequest req, bool exists, bool currentlyEnforced, bool armoring)
    {
        if (req.TgtMinutes is < 30 or > 600) throw new ArgumentException("Ticket lifetime must be 30-600 minutes.");
        if (req.Members.Count > MaxMembers) throw new ArgumentException($"At most {MaxMembers} accounts in the silo.");
        if (req.Enforce && !currentlyEnforced)
        {
            if (!exists) throw new ArgumentException("Create the silo in audit mode first and check the DC log for what would fail.");
            if (!armoring) throw new ArgumentException("Deploy the Kerberos armoring policy first (and let it reach the DCs and admin computers).");
        }
    }

    /// <summary>Creates or updates the silo, its policy and its members.</summary>
    public async Task<SiloStatus> SaveAsync(SiloRequest req, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var current = await GetSiloAsync(ct);
            var armoring = (await ps.InvokeAsync(PsCommand.Of("Get-GPO").FromModule(Gp).InWindowsPowerShell().With("Name", ArmoringGpo), ct)) is { Success: true, Objects.Count: > 0 };
            ValidateRequest(req, current is not null, current?.Enforced ?? false, armoring);

            // resolve every requested account to its DN (users, computers, service accounts; no groups)
            var wanted = new List<(string Dn, string Class, string Name)>();
            foreach (var raw in req.Members.Select(m => m?.Trim() ?? "").Where(m => m.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
                wanted.Add(await ResolveAsync(DirectoryValidation.Identity(raw), ct));
            wanted = [.. wanted.DistinctBy(w => w.Dn, StringComparer.OrdinalIgnoreCase)];

            if (req.Enforce)
            {
                if (!wanted.Any(w => w.Class == "computer")) throw new ArgumentException("Add the domain controllers / admin workstations to the silo before enforcing: its users can only log on there.");
                if (!wanted.Any(w => w.Class == "user")) throw new ArgumentException("The silo has no admin users to protect.");
                var da = await ps.InvokeAsync(AdCmd("Get-ADGroupMember").With("Identity", "Domain Admins").Switch("Recursive"), ct);
                da.EnsureSuccess();
                var admins = da.Objects.Where(o => string.Equals(o.Str("objectClass"), "user", StringComparison.OrdinalIgnoreCase)).Select(o => (o.Req("distinguishedName"), o.Req("Name"))).ToList();
                var members = wanted.Select(w => new SiloMember(w.Dn, w.Name, null, w.Class, true, true)).ToList();
                if (admins.Count > 0 && BreakGlass(admins, members).Count == 0)
                    throw new ArgumentException("Keep at least one Domain Admins account outside the silo as a break-glass account.");
            }

            // policy + silo (created in audit; the enforce flag is set afterwards with the Set- cmdlets)
            if ((await ps.InvokeAsync(AdCmd("Get-ADAuthenticationPolicy").With("Filter", $"Name -eq '{PolicyName}'"), ct)) is not { Success: true, Objects.Count: > 0 })
                (await ps.InvokeAsync(AdCmd("New-ADAuthenticationPolicy").With("Name", PolicyName)
                    .With("Description", "ServerGuard Tier 0: admins can only get a ticket on computers in the SG-Tier0 silo.")
                    .With("ProtectedFromAccidentalDeletion", true), ct)).EnsureSuccess();
            (await ps.InvokeAsync(AdCmd("Set-ADAuthenticationPolicy").With("Identity", PolicyName).With("UserTGTLifetimeMins", req.TgtMinutes)
                .With("UserAllowedToAuthenticateFrom", AllowedFromSddl).With("Enforce", req.Enforce), ct)).EnsureSuccess();
            if (current is null)
                (await ps.InvokeAsync(AdCmd("New-ADAuthenticationPolicySilo").With("Name", SiloName)
                    .With("Description", "ServerGuard Tier 0: domain controllers, admin workstations and admin accounts.")
                    .With("UserAuthenticationPolicy", PolicyName).With("ComputerAuthenticationPolicy", PolicyName).With("ServiceAuthenticationPolicy", PolicyName)
                    .With("ProtectedFromAccidentalDeletion", true), ct)).EnsureSuccess();
            (await ps.InvokeAsync(AdCmd("Set-ADAuthenticationPolicySilo").With("Identity", SiloName).With("Enforce", req.Enforce), ct)).EnsureSuccess();

            // membership: grant access + assign, and the reverse for accounts no longer listed
            var silo = await GetSiloAsync(ct) ?? throw new InvalidOperationException("The silo was not created.");
            var existing = await MembersAsync(silo.Dn, silo.Granted, ct);
            foreach (var w in wanted)
            {
                var m = existing.FirstOrDefault(e => string.Equals(e.Dn, w.Dn, StringComparison.OrdinalIgnoreCase));
                if (m is not { Granted: true })
                    (await ps.InvokeAsync(AdCmd("Grant-ADAuthenticationPolicySiloAccess").With("Identity", SiloName).With("Account", w.Dn), ct)).EnsureSuccess();
                if (m is not { Assigned: true })
                    (await ps.InvokeAsync(AdCmd("Set-ADAccountAuthenticationPolicySilo").With("Identity", w.Dn).With("AuthenticationPolicySilo", SiloName), ct)).EnsureSuccess();
            }
            foreach (var e in existing.Where(e => !wanted.Any(w => string.Equals(w.Dn, e.Dn, StringComparison.OrdinalIgnoreCase))))
                await RemoveMemberAsync(e, ct);
        }
        finally { _gate.Release(); }
        return await StatusAsync(ct);
    }

    private async Task RemoveMemberAsync(SiloMember m, CancellationToken ct)
    {
        if (m.Assigned)
            (await ps.InvokeAsync(AdCmd("Set-ADObject").With("Identity", m.Dn).With("Clear", new[] { "msDS-AssignedAuthNPolicySilo" }), ct)).EnsureSuccess();
        if (m.Granted)
            (await ps.InvokeAsync(AdCmd("Revoke-ADAuthenticationPolicySiloAccess").With("Identity", SiloName).With("Account", m.Dn).With("Confirm", false), ct)).EnsureSuccess();
    }

    private async Task<(string Dn, string Class, string Name)> ResolveAsync(string identity, CancellationToken ct)
    {
        var cmd = identity.Contains('=')
            ? AdCmd("Get-ADObject").With("Identity", identity)
            : AdCmd("Get-ADObject").With("LDAPFilter",
                $"(|(sAMAccountName={DirectoryService.LdapEscape(identity)})(sAMAccountName={DirectoryService.LdapEscape(identity.TrimEnd('$'))}$))");
        var r = await ps.InvokeAsync(cmd.With("Properties", new[] { "objectClass", "sAMAccountName" }), ct);
        if (!r.Success || r.Objects.FirstOrDefault() is not { } o) throw new ArgumentException($"'{identity}' was not found in Active Directory.");
        var cls = (o.Str("ObjectClass") ?? "").ToLowerInvariant();
        cls = cls switch { "msds-groupmanagedserviceaccount" or "msds-managedserviceaccount" => "service", _ => cls };
        if (cls is not ("user" or "computer" or "service")) throw new ArgumentException($"'{identity}' is a {cls}: only users, computers and service accounts can be in a silo.");
        return (o.Req("DistinguishedName"), cls, o.Str("sAMAccountName") ?? NameOf(o.Req("DistinguishedName")));
    }

    /// <summary>Takes everyone out of the silo and deletes the silo and its policy.</summary>
    public async Task DeleteAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            if (await GetSiloAsync(ct) is { } silo)
            {
                foreach (var m in await MembersAsync(silo.Dn, silo.Granted, ct)) await RemoveMemberAsync(m, ct);
                (await ps.InvokeAsync(AdCmd("Set-ADAuthenticationPolicySilo").With("Identity", SiloName).With("ProtectedFromAccidentalDeletion", false), ct)).EnsureSuccess();
                (await ps.InvokeAsync(AdCmd("Remove-ADAuthenticationPolicySilo").With("Identity", SiloName).With("Confirm", false), ct)).EnsureSuccess();
            }
            if ((await ps.InvokeAsync(AdCmd("Get-ADAuthenticationPolicy").With("Filter", $"Name -eq '{PolicyName}'"), ct)) is { Success: true, Objects.Count: > 0 })
            {
                (await ps.InvokeAsync(AdCmd("Set-ADAuthenticationPolicy").With("Identity", PolicyName).With("ProtectedFromAccidentalDeletion", false), ct)).EnsureSuccess();
                (await ps.InvokeAsync(AdCmd("Remove-ADAuthenticationPolicy").With("Identity", PolicyName).With("Confirm", false), ct)).EnsureSuccess();
            }
        }
        finally { _gate.Release(); }
    }
}
