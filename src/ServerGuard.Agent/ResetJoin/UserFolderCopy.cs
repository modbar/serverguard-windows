using System.Diagnostics;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace ServerGuard.Agent.ResetJoin;

/// <param name="Folders">"Desktop" / "Documents" / "Downloads" → the real folder path (redirections included).</param>
public sealed record UserProfile(string User, string Sid, IReadOnlyDictionary<string, string> Folders);

public sealed record CopyItem(string User, string Folder, string Source, string Target);

/// <summary>Before a reset: each user's Desktop, Documents and Downloads are copied to &lt;data drive&gt;\Before-Reset\&lt;time&gt;\&lt;user&gt;.</summary>
public static class UserFolderCopy
{
    public static readonly IReadOnlyList<string> FolderNames = ["Desktop", "Documents", "Downloads"];

    private static readonly string[] SystemSids = ["S-1-5-18", "S-1-5-19", "S-1-5-20"];

    public static IReadOnlyList<CopyItem> Plan(IReadOnlyList<UserProfile> profiles, string dataDrive, DateTimeOffset now, string osDrive = "C:")
    {
        var drive = dataDrive.TrimEnd('\\');
        var os = osDrive.TrimEnd('\\') + "\\";
        var stamp = now.ToString("yyyy-MM-dd-HHmm");
        var items = new List<CopyItem>();
        foreach (var p in profiles)
        {
            if (SystemSids.Contains(p.Sid, StringComparer.OrdinalIgnoreCase) || p.User.Equals("Default", StringComparison.OrdinalIgnoreCase)
                || p.User.Equals("Public", StringComparison.OrdinalIgnoreCase) || p.User.StartsWith("defaultuser", StringComparison.OrdinalIgnoreCase))
                continue;
            foreach (var name in FolderNames)
            {
                if (!p.Folders.TryGetValue(name, out var source) || string.IsNullOrWhiteSpace(source)) continue;
                // Only the Windows drive is wiped: a folder on another drive or a share survives the reset, so it is neither copied nor counted.
                if (!source.StartsWith(os, StringComparison.OrdinalIgnoreCase)) continue;
                items.Add(new CopyItem(p.User, name, source, $@"{drive}\Before-Reset\{stamp}\{p.User}\{name}"));
            }
        }
        return items;
    }

    /// <summary>/XA:O skips offline (cloud-only) files; /XJ skips junctions (no loops through "My Music" style links).</summary>
    public static IReadOnlyList<string> RobocopyArgs(CopyItem i) =>
        [i.Source, i.Target, "/E", "/R:1", "/W:1", "/XJ", "/COPY:DATS", "/XA:O", "/NP", "/NFL", "/NDL"];

    public static bool RobocopyOk(int exitCode) => exitCode < 8;

    private static string? BeforeResetRoot(string target)
    {
        var drive = Path.GetPathRoot(target);
        return string.IsNullOrEmpty(drive) ? null : Path.Combine(drive, "Before-Reset");
    }

    /// <summary>Copies every item; stops at the first robocopy failure (exit code 8 or more).</summary>
    [SupportedOSPlatform("windows")]
    public static async Task<(bool Ok, string Summary)> RunAsync(IReadOnlyList<CopyItem> items, CancellationToken ct)
    {
        var done = 0;
        // Before-Reset holds every user's files: only SYSTEM and Administrators may open it (each file keeps its own ACL too).
        foreach (var root in items.Select(i => BeforeResetRoot(i.Target)).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase))
        {
            Directory.CreateDirectory(root);
            var (aclOk, acl) = await Probes.RunAsync("icacls.exe", [root, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
                TimeSpan.FromMinutes(1), ct);
            if (!aclOk) return (false, $"Could not protect {root}: {acl.Trim()}");
        }
        foreach (var i in items)
        {
            if (!Directory.Exists(i.Source)) continue;
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "robocopy.exe"))
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            };
            foreach (var a in RobocopyArgs(i)) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi) ?? throw new InvalidOperationException("robocopy could not be started.");
            var outTask = p.StandardOutput.ReadToEndAsync(ct);
            var errTask = p.StandardError.ReadToEndAsync(ct);
            await p.WaitForExitAsync(ct);
            var output = await outTask + await errTask;
            if (!RobocopyOk(p.ExitCode))
            {
                var tail = output.Length > 600 ? output[^600..] : output;
                return (false, $"Copying {i.Source} to {i.Target} failed (robocopy {p.ExitCode}): {tail.Trim()}");
            }
            done++;
        }
        return (true, $"{done} folder(s) copied to {(items.Count > 0 ? Path.GetDirectoryName(Path.GetDirectoryName(items[0].Target)) : "(nothing to copy)")}.");
    }

    // Registry value names of the three folders under "User Shell Folders".
    private static readonly (string Folder, string Value)[] ShellValues =
        [("Desktop", "Desktop"), ("Documents", "Personal"), ("Downloads", "{374DE290-123F-4565-9164-39C4925E467B}")];

    /// <summary>Every local profile with the real paths of its three folders (signed-out users: their hive is loaded briefly).</summary>
    [SupportedOSPlatform("windows")]
    public static async Task<IReadOnlyList<UserProfile>> ProfilesAsync(CancellationToken ct)
    {
        var result = new List<UserProfile>();
        using var list = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
        if (list is null) return result;
        foreach (var sid in list.GetSubKeyNames())
        {
            using var key = list.OpenSubKey(sid);
            if (key?.GetValue("ProfileImagePath") is not string raw) continue;
            var home = Environment.ExpandEnvironmentVariables(raw);
            if (!Directory.Exists(home)) continue;
            var user = Path.GetFileName(home.TrimEnd('\\'));
            var folders = await ShellFoldersAsync(sid, home, ct);
            result.Add(new UserProfile(user, sid, folders));
        }
        return result;
    }

    [SupportedOSPlatform("windows")]
    private static async Task<IReadOnlyDictionary<string, string>> ShellFoldersAsync(string sid, string home, CancellationToken ct)
    {
        var folders = FolderNames.ToDictionary(f => f, f => Path.Combine(home, f), StringComparer.OrdinalIgnoreCase);
        const string sub = @"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
        string? loaded = null;
        try
        {
            var root = sid;
            if (Registry.Users.OpenSubKey(sid) is null)
            {
                var hive = Path.Combine(home, "NTUSER.DAT");
                if (!File.Exists(hive)) return folders;
                loaded = "SG_RESET_" + Guid.NewGuid().ToString("N")[..8];
                var (ok, _) = await Probes.RunAsync("reg.exe", ["load", @"HKU\" + loaded, hive], TimeSpan.FromSeconds(30), ct);
                if (!ok) { loaded = null; return folders; }
                root = loaded;
            }
            using var key = Registry.Users.OpenSubKey(root + "\\" + sub);
            foreach (var (folder, value) in ShellValues)
                if (key?.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string path && path.Length > 0)
                    folders[folder] = path.Replace("%USERPROFILE%", home, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (loaded is not null)
            {
                GC.Collect(); // release registry handles before unloading the hive
                GC.WaitForPendingFinalizers();
                await Probes.RunAsync("reg.exe", ["unload", @"HKU\" + loaded], TimeSpan.FromSeconds(30), CancellationToken.None);
            }
        }
        return folders;
    }
}
