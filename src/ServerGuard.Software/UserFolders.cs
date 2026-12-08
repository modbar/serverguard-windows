using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using ServerGuard.Core.Execution;

namespace ServerGuard.Software;

public sealed record UserFoldersRequest(string Path, string ShareName);

public sealed record UserFoldersResult(string Path, string ShareName, string Unc);

/// <summary>
/// The share that Folder Redirection points at (Desktop / Documents follow the user to every PC). Permissions follow
/// Microsoft's guidance: users may only create their own folder at the root (and see nothing else there); the creator
/// owns it; SYSTEM and Administrators keep full control. Folder Redirection itself is set in Group Policy Management.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class UserFolders(IPowerShellExecutor ps)
{
    [GeneratedRegex(@"^[A-Za-z0-9_.\-]{1,78}\$?$")]
    private static partial Regex ShareRx();

    public static void ApplyAcl(string path)
    {
        Directory.CreateDirectory(path);
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags both = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, both, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, both, PropagationFlags.None, AccessControlType.Allow));
        // CREATOR OWNER: full control of what each user creates (their own folder), never of the root.
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null), FileSystemRights.FullControl, both, PropagationFlags.InheritOnly, AccessControlType.Allow));
        // Authenticated Users: create a folder in the root and traverse it — this folder only (they cannot list other users' folders' contents).
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            FileSystemRights.ReadData | FileSystemRights.AppendData | FileSystemRights.ReadAttributes | FileSystemRights.ExecuteFile | FileSystemRights.Synchronize,
            InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(sec);
    }

    public async Task<UserFoldersResult> PrepareAsync(UserFoldersRequest req, CancellationToken ct)
    {
        var path = (req.Path ?? "").Trim();
        if (!System.IO.Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
            throw new ArgumentException(@"Enter a local folder on this server, e.g. D:\Shares\UserFolders.");
        var share = (req.ShareName ?? "").Trim();
        if (!ShareRx().IsMatch(share)) throw new ArgumentException("Share name: letters, digits, . _ - (a trailing $ hides it), e.g. UserFolders$.");
        ApplyAcl(path);

        var existing = await ps.InvokeAsync(PsCommand.Of("Get-SmbShare").FromModule("SmbShare").With("Name", share), ct);
        if (!existing.Success || existing.Objects.Count == 0)
        {
            // Share permission: Authenticated Users full control — the NTFS permissions above decide; access-based enumeration on.
            (await ps.InvokeAsync(PsCommand.Of("New-SmbShare").FromModule("SmbShare").With("Name", share).With("Path", path)
                .With("FullAccess", new[] { "NT AUTHORITY\\Authenticated Users" }).With("FolderEnumerationMode", "AccessBased")
                .With("Description", "ServerGuard: redirected user folders (Desktop, Documents)"), ct)).EnsureSuccess();
        }
        else if (!string.Equals(existing.Objects[0].GetValueOrDefault("Path")?.ToString()?.TrimEnd('\\'), path.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"A share named {share} already exists for another folder ({existing.Objects[0].GetValueOrDefault("Path")}).");
        }
        string host;
        try { host = System.Net.Dns.GetHostEntry("").HostName; } catch (System.Net.Sockets.SocketException) { host = Environment.MachineName; }
        return new UserFoldersResult(path, share, $"\\\\{host}\\{share}");
    }
}
