using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using ServerGuard.Agent.ResetJoin;

namespace ServerGuard.Agent.Backup;

/// <summary>The PC side of the nightly backup on Windows: profiles (Part 1's reader), one shadow copy per volume (deleted when the run
/// ends), file enumeration that skips links and cloud-only files, and the power check.</summary>
public sealed partial class WindowsBackupFiles : IBackupFiles
{
    [GeneratedRegex(@"^(\{[0-9A-Fa-f-]{36}\})\|(\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy\d+)\s*$", RegexOptions.Multiline)]
    private static partial Regex ShadowLine();

    /// <summary>"{id}|\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN" from the create script; null for anything else.</summary>
    public static (string Id, string Device)? ParseShadow(string output) =>
        ShadowLine().Match(output ?? "") is { Success: true } m ? (m.Groups[1].Value, m.Groups[2].Value) : null;

    /// <summary>Live path → the same path in its volume's shadow copy; a volume without one keeps the live path.</summary>
    public static Func<string, string> MapInto(IReadOnlyDictionary<string, string> devices) => path =>
    {
        var root = Path.GetPathRoot(path);
        return root is { Length: > 0 } && devices.TryGetValue(root.ToUpperInvariant(), out var device) ? device + @"\" + path[root.Length..] : path;
    };

    /// <summary>GetSystemPowerStatus: on the charger, no battery, unknown, or a battery at 40 % or more.</summary>
    public static bool PowerOk(byte acLine, byte batteryFlag, byte percent) =>
        acLine == 1 || acLine == 255 || (batteryFlag & 128) != 0 || percent == 255 || percent >= 40;

    private static string CreateScript(string volume) => $$"""
        $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = '{{volume.Replace("'", "''")}}'; Context = 'ClientAccessible' }
        if ($r.ReturnValue -ne 0) { "ERR $($r.ReturnValue)"; exit 1 }
        $s = Get-CimInstance Win32_ShadowCopy -Filter "ID='$($r.ShadowID)'"
        "$($s.ID)|$($s.DeviceObject)"
        """;

    private static string DeleteScript(string id) =>
        $"Get-CimInstance Win32_ShadowCopy -Filter \"ID='{id}'\" | Remove-CimInstance";

    [SupportedOSPlatform("windows")]
    public Task<IReadOnlyList<UserProfile>> ProfilesAsync(CancellationToken ct) => UserFolderCopy.ProfilesAsync(ct);

    [SupportedOSPlatform("windows")]
    public async Task<IBackupShadow> OpenShadowAsync(IReadOnlyList<string> volumes, CancellationToken ct)
    {
        Dictionary<string, string> devices = new(StringComparer.OrdinalIgnoreCase);
        List<string> ids = [];
        foreach (var v in volumes)
        {
            var (ok, output) = await WindowsResetSystem.PowerShellAsync(CreateScript(v), TimeSpan.FromMinutes(5), ct);
            if (ok && ParseShadow(output) is { } s) { devices[v.ToUpperInvariant()] = s.Device; ids.Add(s.Id); }
            else AgentLog.Write($"Branch backup: no shadow copy of {v} ({output.Trim()}); open files there are skipped.");
        }
        return new Shadow(MapInto(devices), ids);
    }

    [SupportedOSPlatform("windows")]
    private sealed class Shadow(Func<string, string> map, IReadOnlyList<string> ids) : IBackupShadow
    {
        public string Map(string path) => map(path);

        public async ValueTask DisposeAsync()
        {
            foreach (var id in ids)
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
                var (ok, output) = await WindowsResetSystem.PowerShellAsync(DeleteScript(id), TimeSpan.FromMinutes(2), cts.Token);
                if (!ok) AgentLog.Write($"Branch backup: shadow copy {id} not deleted: {output.Trim()}");
            }
        }
    }

    private const FileAttributes CloudOnly = FileAttributes.Offline | (FileAttributes)0x00040000 /* RECALL_ON_OPEN */ | (FileAttributes)0x00400000 /* RECALL_ON_DATA_ACCESS */;

    public IEnumerable<(string RelPath, long Size, DateTimeOffset MtimeUtc)> EnumerateFiles(string folder)
    {
        var root = folder.TrimEnd('\\') + @"\";
        var dir = new DirectoryInfo(root);
        if (!dir.Exists) yield break;
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true, IgnoreInaccessible = true, ReturnSpecialDirectories = false,
            AttributesToSkip = FileAttributes.ReparsePoint | CloudOnly, // junctions ("My Music"…) and OneDrive files not on the PC
        };
        foreach (var f in dir.EnumerateFiles("*", options))
            yield return (f.FullName[root.Length..], f.Length, new DateTimeOffset(f.LastWriteTimeUtc, TimeSpan.Zero));
    }

    public Stream OpenRead(string path) =>
        new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20, useAsync: true);

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemPowerStatus
    {
        public byte ACLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte SystemStatusFlag;
        public int BatteryLifeTime;
        public int BatteryFullLifeTime;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemPowerStatus(out SystemPowerStatus status);

    public bool PowerOk() => !OperatingSystem.IsWindows() || !GetSystemPowerStatus(out var s) || PowerOk(s.ACLineStatus, s.BatteryFlag, s.BatteryLifePercent);
}
