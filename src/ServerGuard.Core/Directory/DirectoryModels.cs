namespace ServerGuard.Core.Directory;

// ---------- Domain / forest status ----------

public sealed record NetworkAdapterInfo(string Alias, bool Dhcp, IReadOnlyList<string> Addresses, IReadOnlyList<string> DnsServers);

public sealed record DomainControllerInfo(string HostName, string? IPv4Address, string? Site, bool IsGlobalCatalog, bool IsReadOnly, string? OperatingSystem);

public sealed record DomainInfo(
    string DnsRoot, string NetBiosName, string DistinguishedName, string? DomainMode, string? ForestMode,
    string? PdcEmulator, string? RidMaster, string? InfrastructureMaster, string? SchemaMaster, string? DomainNamingMaster,
    string? UsersContainer, string? ComputersContainer, IReadOnlyList<DomainControllerInfo> DomainControllers);

public enum CheckState { Ok, Warning, Failed }

public sealed record PrerequisiteCheck(string Key, CheckState State, string? Detail);

public sealed record DomainStatus(
    string ComputerName,
    string? OperatingSystem,
    bool IsServer,
    bool PartOfDomain,
    string? JoinedDomain,
    bool IsDomainController,
    bool? AdRoleInstalled,          // null = could not query (not a Windows Server / ServerManager missing)
    bool AdModuleAvailable,
    bool RebootPending,
    IReadOnlyList<NetworkAdapterInfo> Network,
    IReadOnlyList<PrerequisiteCheck> Checks,
    DomainInfo? Domain,
    string? DomainError);

// ---------- Directory objects ----------

public sealed record OrganizationalUnit(string Name, string DistinguishedName, string? Description, bool Protected);

public sealed record AdUser(
    string SamAccountName, string Name, string? DisplayName, string? GivenName, string? Surname,
    string? UserPrincipalName, string? Email, string? Department, string? Title, string? Description, string? Phone,
    bool Enabled, bool LockedOut, bool PasswordExpired, bool PasswordNeverExpires,
    DateTimeOffset? LastLogon, DateTimeOffset? PasswordLastSet, DateTimeOffset? Created,
    string DistinguishedName, IReadOnlyList<string> MemberOf);

public sealed record AdGroup(
    string Name, string SamAccountName, string? Description, string? Scope, string? Category,
    int MemberCount, bool IsCritical, string DistinguishedName);

public sealed record AdGroupMember(string Name, string? SamAccountName, string ObjectClass, string DistinguishedName);

public sealed record AdComputer(
    string Name, string? DnsHostName, string? OperatingSystem, string? OperatingSystemVersion, string? IPv4Address,
    string? Description, bool Enabled, DateTimeOffset? LastLogon, DateTimeOffset? Created, string DistinguishedName);

// ---------- Requests ----------

public sealed record NewForestRequest(string DomainName, string NetBiosName, string SafeModePassword);

/// <param name="ReadOnly">Read-only DC (RODC) for a branch: no writable copy of AD and no passwords cached by default.</param>
/// <param name="SiteName">AD site (required for an RODC: the branch site created on the Domain page).</param>
public sealed record AdditionalDcRequest(string DomainName, string AdminUser, string AdminPassword, string SafeModePassword, bool ReadOnly = false, string? SiteName = null);

public sealed record NewOuRequest(string Name, string? ParentDn, string? Description);

public sealed record NewUserRequest(
    string GivenName, string? Surname, string SamAccountName, string? Password, string? OuDn,
    string? DisplayName, string? Email, string? Department, string? Title, string? Phone, string? Description,
    bool ChangePasswordAtLogon = true, bool Enabled = true, IReadOnlyList<string>? Groups = null);

public sealed record UpdateUserRequest(
    string? GivenName, string? Surname, string? DisplayName, string? Email, string? Department, string? Title,
    string? Phone, string? Description);

public sealed record ResetPasswordRequest(string? NewPassword, bool ChangePasswordAtLogon = true, bool Unlock = true);

public sealed record NewGroupRequest(string Name, string? OuDn, string? Description, string Scope = "Global", string Category = "Security");

public sealed record NewComputerRequest(string Name, string? OuDn, string? Description);

public sealed record UserCreated(string SamAccountName, string DistinguishedName, string? GeneratedPassword);

public sealed record ImportRowResult(int Row, string SamAccountName, bool Success, string? Error, string? GeneratedPassword);

public sealed class DirectoryValidationException(string message) : Exception(message);
