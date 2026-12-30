using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace ServerGuard.Agent.Backup;

/// <summary>Writes restored files under C:\Restored-…, never over an existing file, each user's folder for that user only.</summary>
public sealed partial class WindowsRestoreTarget : IRestoreTarget
{
    [GeneratedRegex(@"^S-1-\d+(-\d+)+$")]
    private static partial Regex SidPattern();

    public static string[] SecureArgs(string path, string sid) => SidPattern().IsMatch(sid)
        ? [path, "/inheritance:r", "/grant:r", $"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/L"]
        : throw new ArgumentException($"Not a SID: {sid}");

    public bool Exists(string path) => File.Exists(path) || Directory.Exists(path);

    private static readonly SecurityIdentifier System_ = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    public bool TryCreateRoot(string path)
    {
        if (Exists(path)) return false;
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false); // nothing inherited from C:\ (where any user may create folders)
        foreach (var sid in new[] { System_, Admins })
            acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        var dir = acl.CreateDirectory(path);
        // A user who made it first (between the check and here) owns it, and a junction is a reparse point: neither is ours to fill.
        dir.Refresh();
        if (dir.Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
        var owner = dir.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        return owner is not null && (owner.Equals(System_) || owner.Equals(Admins));
    }

    public async Task CreateAsync(string path, DateTimeOffset mtimeUtc, Func<Stream, CancellationToken, Task> write, CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        // CreateNew throws when the file is there: that file is someone else's and stays. Only a file this call made is removed on failure.
        var f = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20, useAsync: true);
        try
        {
            await using (f) await write(f, ct);
            File.SetLastWriteTimeUtc(path, mtimeUtc.UtcDateTime);
        }
        catch
        {
            try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            throw;
        }
    }

    public string? SidOnThisPc(string sid, string user)
    {
        try
        {
            var known = new SecurityIdentifier(sid);
            known.Translate(typeof(NTAccount));
            return sid;
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or ArgumentException) { }
        catch (SystemException) { return sid; } // the domain can't be asked now: a domain SID stays right
        try { return ((SecurityIdentifier)new NTAccount(user).Translate(typeof(SecurityIdentifier))).Value; }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException) { return null; }
    }

    public async Task SecureUserFolderAsync(string path, string sid, CancellationToken ct)
    {
        Directory.CreateDirectory(path);
        var (ok, output) = await Probes.RunAsync("icacls.exe", SecureArgs(path, sid), TimeSpan.FromMinutes(2), ct);
        if (!ok) throw new IOException($"Could not protect {path}: {output.Trim()}");
    }
}
