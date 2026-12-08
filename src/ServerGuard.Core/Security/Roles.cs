namespace ServerGuard.Core.Security;

/// <summary>Application roles. Each is mapped to an AD security group in configuration.</summary>
public static class Roles
{
    public const string SuperAdmin = "SuperAdmin";
    public const string DirectoryOperator = "DirectoryOperator";
    public const string Helpdesk = "Helpdesk";
    public const string SecurityOperator = "SecurityOperator";
    public const string BackupOperator = "BackupOperator";
    public const string Auditor = "Auditor";

    public static readonly IReadOnlyList<string> All =
        [SuperAdmin, DirectoryOperator, Helpdesk, SecurityOperator, BackupOperator, Auditor];
}

/// <summary>Authorization policy names used by API endpoints.</summary>
public static class Policies
{
    public const string ManageDomain = nameof(ManageDomain);
    public const string ManageDirectory = nameof(ManageDirectory);
    public const string ResetPasswords = nameof(ResetPasswords);
    public const string ManageSecurity = nameof(ManageSecurity);
    public const string ManageBackups = nameof(ManageBackups);
    public const string ViewDirectory = nameof(ViewDirectory);
    public const string ViewDashboard = nameof(ViewDashboard);
    public const string ViewAudit = nameof(ViewAudit);
    /// <summary>Employee activity (web, downloads, files): sensitive personal data, SuperAdmin only.</summary>
    public const string ViewActivity = nameof(ViewActivity);

    /// <summary>Which roles satisfy each policy. SuperAdmin satisfies everything.</summary>
    public static readonly IReadOnlyDictionary<string, string[]> Matrix = new Dictionary<string, string[]>
    {
        [ManageDomain] = [Roles.SuperAdmin],
        [ManageDirectory] = [Roles.SuperAdmin, Roles.DirectoryOperator],
        [ResetPasswords] = [Roles.SuperAdmin, Roles.DirectoryOperator, Roles.Helpdesk],
        [ManageSecurity] = [Roles.SuperAdmin, Roles.SecurityOperator],
        [ManageBackups] = [Roles.SuperAdmin, Roles.BackupOperator],
        [ViewDirectory] = [Roles.SuperAdmin, Roles.DirectoryOperator, Roles.Helpdesk, Roles.Auditor, Roles.SecurityOperator],
        [ViewDashboard] = [.. Roles.All],
        [ViewAudit] = [Roles.SuperAdmin, Roles.Auditor, Roles.SecurityOperator],
        [ViewActivity] = [Roles.SuperAdmin],
    };
}
