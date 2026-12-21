using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using ServerGuard.Core.Directory;

namespace ServerGuard.Infrastructure.Files;

/// <summary>NTFS permissions with SIDs (works on any OS language: "Administrators" is not translated by name).</summary>
[SupportedOSPlatform("windows")]
public static class NtfsPermissions
{
    private const InheritanceFlags All = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

    public static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null);
    public static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    public static readonly SecurityIdentifier CreatorOwner = new(WellKnownSidType.CreatorOwnerSid, null);
    public static readonly SecurityIdentifier AuthenticatedUsers = new(WellKnownSidType.AuthenticatedUserSid, null);
    /// <summary>OWNER RIGHTS: replaces the implicit rights an owner has, so owning a file no longer lets you change its permissions.</summary>
    public static readonly SecurityIdentifier OwnerRights = new("S-1-3-4");

    public static FileSystemRights Rights(AccessLevel level) => level switch
    {
        AccessLevel.Read => FileSystemRights.ReadAndExecute,
        AccessLevel.Modify => FileSystemRights.Modify,
        _ => FileSystemRights.FullControl,
    };

    /// <summary>"CONTOSO\Sales-Staff", "Sales-Staff" or "S-1-5-..." → SID; unknown names are a validation error.</summary>
    public static SecurityIdentifier Resolve(string identity)
    {
        var id = (identity ?? "").Trim();
        if (id.Length is 0 or > 256) throw new DirectoryValidationException("Account or group name is required.");
        try
        {
            return id.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)
                ? new SecurityIdentifier(id)
                : (SecurityIdentifier)new NTAccount(id).Translate(typeof(SecurityIdentifier));
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or ArgumentException or SystemException)
        {
            throw new DirectoryValidationException($"Account or group '{id}' was not found.");
        }
    }

    public static string Name(SecurityIdentifier sid)
    {
        try { return sid.Translate(typeof(NTAccount)).Value; }
        catch (IdentityNotMappedException) { return sid.Value; }
    }

    public static FolderAcl Read(string path)
    {
        var sec = new DirectoryInfo(path).GetAccessControl();
        var owner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var entries = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Select(r =>
            {
                var sid = (SecurityIdentifier)r.IdentityReference;
                return new AclEntry(Name(sid), sid.Value, Simplify(r.FileSystemRights), r.AccessControlType.ToString(), r.IsInherited,
                    r.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) ? "children"
                    : r.InheritanceFlags == All ? "all" : "folder", IsPathRule(r));
            }).ToList();
        return new FolderAcl(path, owner is null ? null : Name(owner), !sec.AreAccessRulesProtected, entries);
    }

    private static string Simplify(FileSystemRights r) =>
        r.HasFlag(FileSystemRights.FullControl) ? "FullControl"
        : r.HasFlag(FileSystemRights.Modify) ? "Modify"
        : r.HasFlag(FileSystemRights.ReadAndExecute) ? "Read"
        : r.ToString();

    /// <summary>
    /// Secure baseline for a new share folder: inheritance off, SYSTEM + Administrators full control,
    /// CREATOR OWNER full on what users create, then the requested groups.
    /// </summary>
    public static void ApplyShareBaseline(string path, IEnumerable<SharePermission> grants)
    {
        var resolved = grants.Select(g => (Sid: Resolve(g.Identity), g.Level)).ToList();
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        sec.AddAccessRule(new FileSystemAccessRule(System, FileSystemRights.FullControl, All, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(Administrators, FileSystemRights.FullControl, All, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(CreatorOwner, FileSystemRights.FullControl, All, PropagationFlags.InheritOnly, AccessControlType.Allow));
        foreach (var (sid, level) in resolved)
            sec.AddAccessRule(new FileSystemAccessRule(sid, Rights(level), All, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(sec);
    }

    /// <summary>List this folder + traverse, on this folder only: lets an account reach a folder deeper down without seeing any files here.</summary>
    public const FileSystemRights PathRights = FileSystemRights.ReadData | FileSystemRights.ReadAttributes |
        FileSystemRights.ReadExtendedAttributes | FileSystemRights.Traverse | FileSystemRights.ReadPermissions;

    public static bool IsPathRule(FileSystemAccessRule r) =>
        !r.IsInherited && r.AccessControlType == AccessControlType.Allow && r.InheritanceFlags == InheritanceFlags.None &&
        (r.FileSystemRights & ~FileSystemRights.Synchronize) == PathRights;

    private static List<FileSystemAccessRule> ExplicitRules(DirectorySecurity sec, SecurityIdentifier sid) =>
        sec.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Where(r => sid.Equals(r.IdentityReference)).ToList();

    /// <summary>Replaces the explicit permissions of one account/group with a single allow rule. A path rule is kept.</summary>
    public static void Grant(string path, SharePermission grant)
    {
        var sid = Resolve(grant.Identity);
        var dir = new DirectoryInfo(path);
        var sec = dir.GetAccessControl();
        foreach (var r in ExplicitRules(sec, sid).Where(r => !IsPathRule(r))) sec.RemoveAccessRuleSpecific(r);
        sec.AddAccessRule(new FileSystemAccessRule(sid, Rights(grant.Level), All, PropagationFlags.None, AccessControlType.Allow));
        dir.SetAccessControl(sec);
    }

    /// <summary>Removes one account/group's explicit permissions on a folder. A path rule is kept (see <see cref="RevokePath"/>).</summary>
    public static void Revoke(string path, string identity)
    {
        var sid = Resolve(identity);
        GuardKeepers(sid);
        var dir = new DirectoryInfo(path);
        var sec = dir.GetAccessControl();
        foreach (var r in ExplicitRules(sec, sid).Where(r => !IsPathRule(r))) sec.RemoveAccessRuleSpecific(r);
        dir.SetAccessControl(sec);
    }

    public static void RevokePath(string path, string identity)
    {
        var sid = Resolve(identity);
        var dir = new DirectoryInfo(path);
        var sec = dir.GetAccessControl();
        foreach (var r in ExplicitRules(sec, sid).Where(IsPathRule)) sec.RemoveAccessRuleSpecific(r);
        dir.SetAccessControl(sec);
    }

    private static void GuardKeepers(SecurityIdentifier sid)
    {
        if (sid == System || sid == Administrators)
            throw new DirectoryValidationException("SYSTEM and Administrators keep access so backups and management keep working.");
    }

    /// <summary>Grants on a folder inside a share and adds a path rule on every folder above it that the account cannot list yet.</summary>
    public static void GrantWithPath(string shareRoot, string full, SharePermission grant)
    {
        var sid = Resolve(grant.Identity);
        Grant(full, grant);
        foreach (var anc in FolderPath.Ancestors(shareRoot, full)) AddPathRuleIfNeeded(anc, sid);
    }

    /// <summary>Adds a path rule for <paramref name="sid"/> unless it can already list the folder (explicitly or inherited).</summary>
    private static void AddPathRuleIfNeeded(string path, SecurityIdentifier sid)
    {
        var dir = new DirectoryInfo(path);
        var sec = dir.GetAccessControl();
        var canList = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Any(r =>
            sid.Equals(r.IdentityReference) && r.AccessControlType == AccessControlType.Allow &&
            !r.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) && r.FileSystemRights.HasFlag(FileSystemRights.ReadData));
        if (canList) return;
        sec.AddAccessRule(new FileSystemAccessRule(sid, PathRights, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        dir.SetAccessControl(sec);
    }

    /// <summary>
    /// Off: the folder stops taking permissions from its parent; what it inherited is copied as explicit rules so nobody
    /// loses access in the moment. On: it takes them again (explicit rules are kept). SYSTEM + Administrators are always kept.
    /// </summary>
    public static void SetInheritance(string shareRoot, string full, bool enabled)
    {
        if (Path.GetFullPath(full).TrimEnd('\\').Equals(Path.GetFullPath(shareRoot).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            throw new DirectoryValidationException("The share's own folder never takes permissions from above.");
        var dir = new DirectoryInfo(full);
        var sec = dir.GetAccessControl();
        sec.SetAccessRuleProtection(isProtected: !enabled, preserveInheritance: true);
        dir.SetAccessControl(sec);
        EnsureKeepers(full);
    }

    /// <summary>Adds SYSTEM and Administrators full control (all below) where they are missing.</summary>
    public static void EnsureKeepers(string path)
    {
        var dir = new DirectoryInfo(path);
        var sec = dir.GetAccessControl();
        var rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        var changed = false;
        foreach (var sid in new[] { System, Administrators })
        {
            if (rules.Any(r => sid.Equals(r.IdentityReference) && r.AccessControlType == AccessControlType.Allow &&
                    r.FileSystemRights.HasFlag(FileSystemRights.FullControl) && r.InheritanceFlags == All && r.PropagationFlags == PropagationFlags.None))
                continue;
            sec.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, All, PropagationFlags.None, AccessControlType.Allow));
            changed = true;
        }
        if (changed) dir.SetAccessControl(sec);
    }

    public const int MaxFolders = 500;

    /// <summary>The direct subfolders of <paramref name="full"/> (links, hidden and system folders skipped), by name, at most 500.</summary>
    public static FolderList ListFolders(string shareRoot, string full)
    {
        var dirs = new DirectoryInfo(full).EnumerateDirectories()
            .Where(d => (d.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Hidden | FileAttributes.System)) == 0)
            .OrderBy(d => d.Name, StringComparer.CurrentCultureIgnoreCase)
            .Take(MaxFolders + 1).ToList();
        var nodes = dirs.Take(MaxFolders).Select(d =>
        {
            bool hasChildren, inherit = true, hasExplicit = false;
            try { hasChildren = d.EnumerateDirectories().Any(); } catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { hasChildren = false; }
            try
            {
                var sec = d.GetAccessControl();
                inherit = !sec.AreAccessRulesProtected;
                hasExplicit = sec.GetAccessRules(true, false, typeof(SecurityIdentifier)).Count > 0;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { /* unreadable: show defaults */ }
            return new FolderNode(d.Name, FolderPath.Relative(shareRoot, d.FullName), hasChildren, inherit, hasExplicit);
        }).ToList();
        return new FolderList(nodes, dirs.Count > MaxFolders);
    }

    // ---------------- home folders ----------------

    private static FileSystemAccessRule Allow(SecurityIdentifier sid, FileSystemRights rights, PropagationFlags prop = PropagationFlags.None) =>
        new(sid, rights, All, prop, AccessControlType.Allow);

    private static IEnumerable<FileSystemAccessRule> HomeRules(SecurityIdentifier user) =>
    [
        Allow(System, FileSystemRights.FullControl),
        Allow(Administrators, FileSystemRights.FullControl),
        Allow(user, FileSystemRights.Modify),
        Allow(OwnerRights, FileSystemRights.Modify, PropagationFlags.InheritOnly),
    ];

    private static bool Matches(FileSystemAccessRule have, FileSystemAccessRule want) =>
        want.IdentityReference.Equals(have.IdentityReference) && have.AccessControlType == AccessControlType.Allow &&
        have.InheritanceFlags == want.InheritanceFlags && have.PropagationFlags == want.PropagationFlags &&
        (have.FileSystemRights & want.FileSystemRights) == want.FileSystemRights;

    /// <summary>
    /// A private home folder: inheritance off, SYSTEM + Administrators full, the user Modify (not Full, so they cannot
    /// change permissions) and OWNER RIGHTS Modify on what they create (so owning a file does not let them share it out).
    /// The owner becomes Administrators where the process may set it (always as the ServerGuard service).
    /// </summary>
    public static void ApplyHomeAcl(string path, SecurityIdentifier user)
    {
        var dir = new DirectoryInfo(path);
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var r in HomeRules(user)) sec.AddAccessRule(r);
        dir.SetAccessControl(sec);
        TrySetOwner(dir, Administrators);
    }

    private static void TrySetOwner(DirectoryInfo dir, SecurityIdentifier owner)
    {
        try
        {
            var sec = new DirectorySecurity();
            sec.SetOwner(owner);
            dir.SetAccessControl(sec);
        }
        catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException or PrivilegeNotHeldException)
        {
            // Not elevated: the creator (ServerGuard or the admin, never the user) stays the owner.
        }
    }

    /// <summary>A home folder may only be owned by SYSTEM, Administrators or the account ServerGuard runs as: an owner can change permissions.</summary>
    public static bool IsTrustedOwner(SecurityIdentifier? owner, SecurityIdentifier self) =>
        owner is not null && (owner == System || owner == Administrators || owner == self);

    /// <summary>Ok when inheritance is off and every required rule is there; other accounts with access are listed, not counted against it.</summary>
    public static HomeAclCheck CheckHomeAcl(string path, SecurityIdentifier user)
    {
        var sec = new DirectoryInfo(path).GetAccessControl();
        var rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        var self = WindowsIdentity.GetCurrent().User!;
        var ok = sec.AreAccessRulesProtected && HomeRules(user).All(want => rules.Any(have => Matches(have, want))) &&
            IsTrustedOwner(sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier, self);
        var known = new[] { System, Administrators, user, OwnerRights, CreatorOwner };
        var others = rules.Where(r => r.AccessControlType == AccessControlType.Allow)
            .Select(r => (SecurityIdentifier)r.IdentityReference).Where(sid => !known.Contains(sid))
            .Distinct().Select(Name).ToList();
        return new HomeAclCheck(ok, others);
    }

    /// <summary>
    /// Turns inheritance off (keeping what was inherited) and adds the missing required rules. Never removes access.
    /// Refuses links/junctions, and a folder owned by anyone but SYSTEM, Administrators or ServerGuard (an owner can change permissions).
    /// </summary>
    public static void RepairHomeAcl(string path, SecurityIdentifier user)
    {
        var dir = new DirectoryInfo(path);
        if (dir.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new DirectoryValidationException($"{path} is a link to another folder; remove it first.");
        TrySetOwner(dir, Administrators);
        var owner = dir.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (!IsTrustedOwner(owner, WindowsIdentity.GetCurrent().User!))
            throw new DirectoryValidationException($"{path} is owned by {(owner is null ? "?" : Name(owner))}; take ownership as an administrator first.");
        var sec = dir.GetAccessControl();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: true);
        dir.SetAccessControl(sec);
        sec = dir.GetAccessControl();
        var rules = sec.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        foreach (var want in HomeRules(user).Where(w => !rules.Any(have => Matches(have, w)))) sec.AddAccessRule(want);
        dir.SetAccessControl(sec);
    }

    /// <summary>
    /// The folder that holds every home folder. New: inheritance off, SYSTEM + Administrators full, Authenticated Users
    /// a path rule only (they reach their own folder; ABE hides the rest). Existing: only adds what is missing and
    /// returns the other accounts that can open it as warnings.
    /// </summary>
    public static IReadOnlyList<string> EnsureHomeRoot(string path, bool created)
    {
        var dir = new DirectoryInfo(path);
        if (created)
        {
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            sec.AddAccessRule(Allow(System, FileSystemRights.FullControl));
            sec.AddAccessRule(Allow(Administrators, FileSystemRights.FullControl));
            sec.AddAccessRule(new FileSystemAccessRule(AuthenticatedUsers, PathRights, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
            dir.SetAccessControl(sec);
            return [];
        }
        EnsureKeepers(path);
        AddPathRuleIfNeeded(path, AuthenticatedUsers);
        var known = new[] { System, Administrators, CreatorOwner };
        return dir.GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Where(r => r.AccessControlType == AccessControlType.Allow && !IsPathRule(r) && !known.Contains((SecurityIdentifier)r.IdentityReference))
            .Select(r => Name((SecurityIdentifier)r.IdentityReference)).Distinct()
            .Select(n => $"{n} can open the home folders root.").ToList();
    }
}
