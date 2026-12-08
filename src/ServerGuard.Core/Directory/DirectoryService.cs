using ServerGuard.Core.Execution;
using V = ServerGuard.Core.Directory.DirectoryValidation;

namespace ServerGuard.Core.Directory;

/// <summary>OUs (departments), users, groups and computers through the ActiveDirectory module.</summary>
public sealed class DirectoryService(IPowerShellExecutor ps)
{
    private const string Ad = DomainService.AdModule;

    private static PsCommand Cmd(string name) => PsCommand.Of(name).FromModule(Ad);

    private async Task<PsResult> Run(PsCommand cmd, CancellationToken ct)
    {
        var r = await ps.InvokeAsync(cmd, ct);
        r.EnsureSuccess();
        return r;
    }

    // ---------------- OUs ----------------

    public async Task<IReadOnlyList<OrganizationalUnit>> GetOusAsync(CancellationToken ct = default)
    {
        var r = await Run(Cmd("Get-ADOrganizationalUnit").With("Filter", "*")
            .With("Properties", new[] { "Description", "ProtectedFromAccidentalDeletion" }), ct);
        return r.Objects.Select(o => new OrganizationalUnit(o.Req("Name"), o.Req("DistinguishedName"), o.Str("Description"),
            o.Bool("ProtectedFromAccidentalDeletion"))).OrderBy(o => o.DistinguishedName.Length).ToList();
    }

    public async Task<string> CreateOuAsync(NewOuRequest req, CancellationToken ct = default)
    {
        var parent = req.ParentDn is { Length: > 0 } p ? V.DistinguishedName(p) : await DomainDnAsync(ct);
        var r = await Run(Cmd("New-ADOrganizationalUnit")
            .With("Name", V.ObjectName(req.Name, "OU name"))
            .With("Path", parent)
            .WithIf(V.Optional(req.Description) is not null, "Description", V.Optional(req.Description))
            .With("ProtectedFromAccidentalDeletion", true)
            .Switch("PassThru"), ct);
        return r.Objects.FirstOrDefault()?.Str("DistinguishedName") ?? $"OU={req.Name},{parent}";
    }

    /// <summary>Deletes an EMPTY OU (no -Recursive): removes accidental-deletion protection first, restores it on failure.</summary>
    public async Task DeleteOuAsync(string dn, CancellationToken ct = default)
    {
        dn = V.DistinguishedName(dn);
        if (!dn.StartsWith("OU=", StringComparison.OrdinalIgnoreCase))
            throw new DirectoryValidationException("Only organizational units can be deleted here.");
        await Run(Cmd("Set-ADOrganizationalUnit").With("Identity", dn).With("ProtectedFromAccidentalDeletion", false), ct);
        var r = await ps.InvokeAsync(Cmd("Remove-ADOrganizationalUnit").With("Identity", dn).With("Confirm", false), ct);
        if (!r.Success)
        {
            await ps.InvokeAsync(Cmd("Set-ADOrganizationalUnit").With("Identity", dn).With("ProtectedFromAccidentalDeletion", true), ct);
            throw new PowerShellExecutionException("The OU could not be deleted (it must be empty first). " + string.Join(" ", r.Errors));
        }
    }

    // ---------------- Users ----------------

    private static readonly string[] UserProps =
    [
        "DisplayName", "GivenName", "Surname", "UserPrincipalName", "EmailAddress", "Department", "Title", "Description",
        "OfficePhone", "Enabled", "LockedOut", "PasswordExpired", "PasswordNeverExpires", "LastLogonDate", "PasswordLastSet",
        "whenCreated", "MemberOf",
    ];

    public async Task<IReadOnlyList<AdUser>> GetUsersAsync(string? ouDn = null, CancellationToken ct = default)
    {
        var r = await Run(Cmd("Get-ADUser").With("Filter", "*").With("Properties", UserProps)
            .WithIf(ouDn is { Length: > 0 }, "SearchBase", ouDn is { Length: > 0 } ? V.DistinguishedName(ouDn) : null), ct);
        return r.Objects.Select(MapUser).OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task<AdUser> GetUserAsync(string identity, CancellationToken ct = default)
    {
        var r = await Run(Cmd("Get-ADUser").With("Identity", V.Identity(identity)).With("Properties", UserProps), ct);
        return MapUser(r.Single("Get-ADUser"));
    }

    private static AdUser MapUser(IReadOnlyDictionary<string, object?> o) => new(
        o.Req("SamAccountName"), o.Req("Name"), o.Str("DisplayName"), o.Str("GivenName"), o.Str("Surname"),
        o.Str("UserPrincipalName"), o.Str("EmailAddress"), o.Str("Department"), o.Str("Title"), o.Str("Description"), o.Str("OfficePhone"),
        o.Bool("Enabled"), o.Bool("LockedOut"), o.Bool("PasswordExpired"), o.Bool("PasswordNeverExpires"),
        o.Date("LastLogonDate"), o.Date("PasswordLastSet"), o.Date("whenCreated"),
        o.Req("DistinguishedName"), o.List("MemberOf"));

    public async Task<UserCreated> CreateUserAsync(NewUserRequest req, CancellationToken ct = default)
    {
        var sam = V.Sam(req.SamAccountName);
        var given = V.ObjectName(req.GivenName, "First name");
        var surname = V.Optional(req.Surname, 64);
        var display = V.Optional(req.DisplayName, 64) ?? string.Join(' ', new[] { given, surname }.Where(s => s is not null));
        var generated = string.IsNullOrEmpty(req.Password) ? V.GeneratePassword() : null;
        var password = V.Password(generated ?? req.Password);
        var path = req.OuDn is { Length: > 0 } ou ? V.DistinguishedName(ou) : null;
        var dnsRoot = await DnsRootAsync(ct);

        var cmd = Cmd("New-ADUser")
            .With("Name", display)
            .With("SamAccountName", sam)
            .With("UserPrincipalName", $"{sam}@{dnsRoot}")
            .With("GivenName", given)
            .With("DisplayName", display)
            .With("AccountPassword", Secure.From(password))
            .With("Enabled", req.Enabled)
            .With("ChangePasswordAtLogon", req.ChangePasswordAtLogon)
            .Switch("PassThru");
        Optional(cmd, "Surname", surname);
        Optional(cmd, "Path", path);
        Optional(cmd, "EmailAddress", V.Optional(req.Email, 256));
        Optional(cmd, "Department", V.Optional(req.Department, 64));
        Optional(cmd, "Title", V.Optional(req.Title, 128));
        Optional(cmd, "OfficePhone", V.Optional(req.Phone, 64));
        Optional(cmd, "Description", V.Optional(req.Description, 1024));

        var created = (await Run(cmd, ct)).Single("New-ADUser");
        var dn = created.Req("DistinguishedName");

        var groups = (req.Groups ?? []).Where(g => !string.IsNullOrWhiteSpace(g)).Select(V.Identity).ToArray();
        if (groups.Length > 0)
            await Run(Cmd("Add-ADPrincipalGroupMembership").With("Identity", sam).With("MemberOf", groups), ct);

        return new UserCreated(sam, dn, generated);
    }

    public async Task UpdateUserAsync(string identity, UpdateUserRequest req, CancellationToken ct = default)
    {
        var cmd = Cmd("Set-ADUser").With("Identity", V.Identity(identity));
        // Empty string clears the attribute, null leaves it unchanged.
        void Set(string param, string? value, int max)
        {
            if (value is null) return;
            cmd.With(param, V.Optional(value, max));
        }
        Set("GivenName", req.GivenName, 64);
        Set("Surname", req.Surname, 64);
        Set("DisplayName", req.DisplayName, 64);
        Set("EmailAddress", req.Email, 256);
        Set("Department", req.Department, 64);
        Set("Title", req.Title, 128);
        Set("OfficePhone", req.Phone, 64);
        Set("Description", req.Description, 1024);
        await Run(cmd, ct);
    }

    /// <returns>The generated password when none was supplied.</returns>
    public async Task<string?> ResetPasswordAsync(string identity, ResetPasswordRequest req, CancellationToken ct = default)
    {
        var id = V.Identity(identity);
        var generated = string.IsNullOrEmpty(req.NewPassword) ? V.GeneratePassword() : null;
        var password = V.Password(generated ?? req.NewPassword);
        await Run(Cmd("Set-ADAccountPassword").With("Identity", id).Switch("Reset").With("NewPassword", Secure.From(password)), ct);
        await Run(Cmd("Set-ADUser").With("Identity", id).With("ChangePasswordAtLogon", req.ChangePasswordAtLogon), ct);
        if (req.Unlock) await Run(Cmd("Unlock-ADAccount").With("Identity", id), ct);
        return generated;
    }

    public Task UnlockAsync(string identity, CancellationToken ct = default) =>
        Run(Cmd("Unlock-ADAccount").With("Identity", V.Identity(identity)), ct);

    public async Task SetEnabledAsync(string identity, bool enabled, CancellationToken ct = default)
    {
        var id = V.Identity(identity);
        if (!enabled) await EnsureNotCriticalAsync(id, "disabled", ct);
        await Run(Cmd(enabled ? "Enable-ADAccount" : "Disable-ADAccount").With("Identity", id), ct);
    }

    public Task MoveAsync(string dn, string targetOuDn, CancellationToken ct = default) =>
        Run(Cmd("Move-ADObject").With("Identity", V.DistinguishedName(dn)).With("TargetPath", V.DistinguishedName(targetOuDn)), ct);

    public async Task DeleteUserAsync(string identity, CancellationToken ct = default)
    {
        var id = V.Identity(identity);
        await EnsureNotCriticalAsync(id, "deleted", ct);
        await Run(Cmd("Remove-ADUser").With("Identity", id).With("Confirm", false), ct);
    }

    public async Task<IReadOnlyList<ImportRowResult>> ImportUsersAsync(IReadOnlyList<NewUserRequest> rows, CancellationToken ct = default)
    {
        if (rows.Count > 2000) throw new DirectoryValidationException("At most 2000 users per import.");
        var results = new List<ImportRowResult>(rows.Count);
        for (var i = 0; i < rows.Count; i++)
        {
            try
            {
                var created = await CreateUserAsync(rows[i], ct);
                results.Add(new(i + 1, created.SamAccountName, true, null, created.GeneratedPassword));
            }
            catch (Exception ex) when (ex is DirectoryValidationException or PowerShellExecutionException)
            {
                results.Add(new(i + 1, rows[i].SamAccountName ?? "", false, ex.Message, null));
            }
        }
        return results;
    }

    // ---------------- Groups ----------------

    public async Task<IReadOnlyList<AdGroup>> GetGroupsAsync(CancellationToken ct = default)
    {
        var r = await Run(Cmd("Get-ADGroup").With("Filter", "*").With("Properties", new[] { "Description", "Members", "isCriticalSystemObject" }), ct);
        return r.Objects.Select(o => new AdGroup(o.Req("Name"), o.Req("SamAccountName"), o.Str("Description"), o.Str("GroupScope"),
                o.Str("GroupCategory"), o.List("Members").Count, o.Bool("isCriticalSystemObject"), o.Req("DistinguishedName")))
            .OrderBy(g => g.IsCritical).ThenBy(g => g.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task<string> CreateGroupAsync(NewGroupRequest req, CancellationToken ct = default)
    {
        var name = V.ObjectName(req.Name, "Group name");
        var cmd = Cmd("New-ADGroup")
            .With("Name", name)
            .With("SamAccountName", name.Length <= 64 ? name : name[..64])
            .With("GroupScope", V.OneOf(req.Scope, "Scope", "DomainLocal", "Global", "Universal"))
            .With("GroupCategory", V.OneOf(req.Category, "Category", "Security", "Distribution"))
            .Switch("PassThru");
        Optional(cmd, "Path", req.OuDn is { Length: > 0 } ou ? V.DistinguishedName(ou) : null);
        Optional(cmd, "Description", V.Optional(req.Description, 1024));
        return (await Run(cmd, ct)).Single("New-ADGroup").Req("DistinguishedName");
    }

    public async Task DeleteGroupAsync(string identity, CancellationToken ct = default)
    {
        var id = V.Identity(identity);
        await EnsureNotCriticalAsync(id, "deleted", ct);
        await Run(Cmd("Remove-ADGroup").With("Identity", id).With("Confirm", false), ct);
    }

    public async Task<IReadOnlyList<AdGroupMember>> GetGroupMembersAsync(string identity, CancellationToken ct = default)
    {
        var r = await Run(Cmd("Get-ADGroupMember").With("Identity", V.Identity(identity)), ct);
        return r.Objects.Select(o => new AdGroupMember(o.Req("Name"), o.Str("SamAccountName"), o.Req("objectClass"), o.Req("distinguishedName")))
            .OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public Task AddGroupMembersAsync(string identity, IReadOnlyList<string> members, CancellationToken ct = default) =>
        Run(Cmd("Add-ADGroupMember").With("Identity", V.Identity(identity)).With("Members", Members(members)), ct);

    public Task RemoveGroupMembersAsync(string identity, IReadOnlyList<string> members, CancellationToken ct = default) =>
        Run(Cmd("Remove-ADGroupMember").With("Identity", V.Identity(identity)).With("Members", Members(members)).With("Confirm", false), ct);

    private static string[] Members(IReadOnlyList<string> members)
    {
        var m = members.Where(x => !string.IsNullOrWhiteSpace(x)).Select(V.Identity).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (m.Length == 0) throw new DirectoryValidationException("No members given.");
        return m;
    }

    // ---------------- Computers ----------------

    public async Task<IReadOnlyList<AdComputer>> GetComputersAsync(CancellationToken ct = default)
    {
        var r = await Run(Cmd("Get-ADComputer").With("Filter", "*").With("Properties",
            new[] { "DNSHostName", "OperatingSystem", "OperatingSystemVersion", "IPv4Address", "Description", "Enabled", "LastLogonDate", "whenCreated" }), ct);
        return r.Objects.Select(o => new AdComputer(o.Req("Name"), o.Str("DNSHostName"), o.Str("OperatingSystem"), o.Str("OperatingSystemVersion"),
                o.Str("IPv4Address"), o.Str("Description"), o.Bool("Enabled"), o.Date("LastLogonDate"), o.Date("whenCreated"), o.Req("DistinguishedName")))
            .OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Pre-stages a computer account so the PC lands in the right OU when it joins.</summary>
    public async Task<string> CreateComputerAsync(NewComputerRequest req, CancellationToken ct = default)
    {
        var name = V.ComputerName(req.Name);
        var cmd = Cmd("New-ADComputer").With("Name", name).With("SamAccountName", name + "$").With("Enabled", true).Switch("PassThru");
        Optional(cmd, "Path", req.OuDn is { Length: > 0 } ou ? V.DistinguishedName(ou) : null);
        Optional(cmd, "Description", V.Optional(req.Description, 1024));
        return (await Run(cmd, ct)).Single("New-ADComputer").Req("DistinguishedName");
    }

    public async Task DeleteComputerAsync(string dn, CancellationToken ct = default)
    {
        var id = V.DistinguishedName(dn);
        await EnsureNotCriticalAsync(id, "deleted", ct);
        await Run(Cmd("Remove-ADComputer").With("Identity", id).With("Confirm", false), ct);
    }

    // ---------------- helpers ----------------

    /// <summary>Built-in accounts and groups (Administrator, krbtgt, Domain Admins, DCs...) are never disabled or deleted.</summary>
    private async Task EnsureNotCriticalAsync(string identity, string verb, CancellationToken ct)
    {
        // A DN is looked up directly; a sAMAccountName through an LDAP filter with the value escaped.
        var cmd = identity.Contains('=')
            ? Cmd("Get-ADObject").With("Identity", identity)
            : Cmd("Get-ADObject").With("LDAPFilter", $"(sAMAccountName={LdapEscape(identity)})");
        var r = await Run(cmd.With("Properties", new[] { "isCriticalSystemObject", "objectSid" }), ct);
        var o = r.Objects.FirstOrDefault() ?? throw new PowerShellExecutionException($"'{identity}' was not found.");
        var sid = o.Str("objectSid") ?? "";
        if (o.Bool("isCriticalSystemObject") || sid.EndsWith("-500", StringComparison.Ordinal) || sid.EndsWith("-502", StringComparison.Ordinal))
            throw new DirectoryValidationException($"'{identity}' is a built-in system object and cannot be {verb}.");
    }

    public static string LdapEscape(string value)
    {
        var sb = new System.Text.StringBuilder(value.Length);
        foreach (var c in value)
            sb.Append(c switch
            {
                '\\' => @"\5c", '*' => @"\2a", '(' => @"\28", ')' => @"\29", '\0' => @"\00",
                _ => c.ToString(),
            });
        return sb.ToString();
    }

    private string? _dnsRoot, _domainDn;

    private async Task<string> DnsRootAsync(CancellationToken ct)
    {
        if (_dnsRoot is null) await LoadDomainAsync(ct);
        return _dnsRoot!;
    }

    private async Task<string> DomainDnAsync(CancellationToken ct)
    {
        if (_domainDn is null) await LoadDomainAsync(ct);
        return _domainDn!;
    }

    private async Task LoadDomainAsync(CancellationToken ct)
    {
        var d = (await Run(Cmd("Get-ADDomain"), ct)).Single("Get-ADDomain");
        _dnsRoot = d.Req("DNSRoot");
        _domainDn = d.Req("DistinguishedName");
    }

    private static void Optional(PsCommand cmd, string param, string? value)
    {
        if (value is not null) cmd.With(param, value);
    }
}
