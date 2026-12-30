using System.Text.RegularExpressions;

namespace ServerGuard.Agent.Backup;

/// <summary>Writes restored files under C:\Restored-…, never over an existing file, each user's folder for that user only.</summary>
public sealed partial class WindowsRestoreTarget : IRestoreTarget
{
    [GeneratedRegex(@"^S-1-\d+(-\d+)+$")]
    private static partial Regex SidPattern();

    public static string[] SecureArgs(string path, string sid) => SidPattern().IsMatch(sid)
        ? [path, "/inheritance:r", "/grant:r", $"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"]
        : throw new ArgumentException($"Not a SID: {sid}");

    public bool Exists(string path) => File.Exists(path) || Directory.Exists(path);

    public async Task CreateAsync(string path, DateTimeOffset mtimeUtc, Func<Stream, CancellationToken, Task> write, CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        try
        {
            await using (var f = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20, useAsync: true))
                await write(f, ct);
            File.SetLastWriteTimeUtc(path, mtimeUtc.UtcDateTime);
        }
        catch
        {
            try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            throw;
        }
    }

    public async Task SecureUserFolderAsync(string path, string sid, CancellationToken ct)
    {
        Directory.CreateDirectory(path);
        var (ok, output) = await Probes.RunAsync("icacls.exe", SecureArgs(path, sid), TimeSpan.FromMinutes(2), ct);
        if (!ok) throw new IOException($"Could not protect {path}: {output.Trim()}");
    }
}
