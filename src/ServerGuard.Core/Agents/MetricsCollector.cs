using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace ServerGuard.Core.Agents;

/// <summary>Cheap system metrics straight from Windows APIs (no PowerShell, no WMI) — safe to call every few seconds.</summary>
[SupportedOSPlatform("windows")]
public sealed class MetricsCollector
{
    private (ulong Idle, ulong Kernel, ulong User)? _lastCpu;

    /// <summary>CPU usage since the previous call (first call samples for 500 ms).</summary>
    public double CpuPercent()
    {
        if (_lastCpu is null)
        {
            _lastCpu = CpuTimes();
            Thread.Sleep(500);
        }
        var now = CpuTimes();
        var prev = _lastCpu.Value;
        _lastCpu = now;
        var idle = now.Idle - prev.Idle;
        var total = (now.Kernel - prev.Kernel) + (now.User - prev.User); // kernel time includes idle
        return total == 0 ? 0 : Math.Round(Math.Clamp(100.0 * (total - idle) / total, 0, 100), 1);
    }

    public static (long Total, long Used) Memory()
    {
        var m = new MemoryStatusEx { Length = (uint)Marshal.SizeOf<MemoryStatusEx>() };
        if (!GlobalMemoryStatusEx(ref m)) return (0, 0);
        return ((long)m.TotalPhys, (long)(m.TotalPhys - m.AvailPhys));
    }

    public static IReadOnlyList<DiskMetric> Disks() =>
        DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed)
            .Select(d => new DiskMetric(d.Name.TrimEnd('\\'), d.TotalSize, d.AvailableFreeSpace)).ToList();

    public static DateTimeOffset BootTime() => DateTimeOffset.UtcNow.AddMilliseconds(-Environment.TickCount64);

    public static (string Name, string Build) OsInfo()
    {
        using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var name = k?.GetValue("ProductName") as string ?? Environment.OSVersion.VersionString;
        // Windows 11 / Server 2025 still report "Windows 10" in ProductName; fix it from the build number.
        var buildText = k?.GetValue("CurrentBuild") as string ?? "";
        if (int.TryParse(buildText, out var build) && build >= 22000 && name.Contains("Windows 10", StringComparison.Ordinal))
            name = name.Replace("Windows 10", "Windows 11", StringComparison.Ordinal);
        var display = k?.GetValue("DisplayVersion") as string;
        var ubr = k?.GetValue("UBR") is int u ? $".{u}" : "";
        return (name, $"{buildText}{ubr}{(display is null ? "" : $" ({display})")}");
    }

    public static IReadOnlyList<string> IpAddresses() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork)
            .Select(a => a.Address.ToString()).Distinct().ToList();

    public static IReadOnlyList<ProcessMetric> TopProcesses(int count = 5)
    {
        var list = new List<ProcessMetric>();
        foreach (var p in Process.GetProcesses())
        {
            try { list.Add(new ProcessMetric(p.ProcessName, p.Id, p.WorkingSet64)); }
            catch (InvalidOperationException) { }
            finally { p.Dispose(); }
        }
        return list.OrderByDescending(p => p.MemoryBytes).Take(count).ToList();
    }

    public static bool RebootPending()
    {
        using var cbs = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
        using var wu = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
        return cbs is not null || wu is not null;
    }

    /// <summary>Installed programs from the uninstall registry keys (64- and 32-bit views).</summary>
    public static IReadOnlyList<SoftwareItem> Software()
    {
        var items = new Dictionary<string, SoftwareItem>(StringComparer.OrdinalIgnoreCase);
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var root = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
            if (root is null) continue;
            foreach (var sub in root.GetSubKeyNames())
            {
                using var k = root.OpenSubKey(sub);
                if (k?.GetValue("DisplayName") is not string name || string.IsNullOrWhiteSpace(name)) continue;
                if (k.GetValue("SystemComponent") is int sc && sc == 1) continue;
                var version = k.GetValue("DisplayVersion") as string;
                items[$"{name}|{version}"] = new SoftwareItem(name.Trim(), version, k.GetValue("Publisher") as string);
            }
        }
        return items.Values.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Users with an active or disconnected desktop session (console or RDP).</summary>
    public static IReadOnlyList<string> LoggedOnUsers()
    {
        var users = new List<string>();
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var buffer, out var count)) return users;
        try
        {
            var size = Marshal.SizeOf<WtsSessionInfo>();
            for (var i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<WtsSessionInfo>(buffer + i * size);
                var user = Query(info.SessionId, 5);   // WTSUserName
                if (string.IsNullOrEmpty(user)) continue;
                var domain = Query(info.SessionId, 7); // WTSDomainName
                users.Add(string.IsNullOrEmpty(domain) ? user : $@"{domain}\{user}");
            }
        }
        finally { WTSFreeMemory(buffer); }
        return users.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        static string? Query(int session, int infoClass)
        {
            if (!WTSQuerySessionInformation(IntPtr.Zero, session, infoClass, out var p, out _)) return null;
            try { return Marshal.PtrToStringUni(p); }
            finally { WTSFreeMemory(p); }
        }
    }

    private static (ulong Idle, ulong Kernel, ulong User) CpuTimes()
    {
        GetSystemTimes(out var idle, out var kernel, out var user);
        return (idle, kernel, user);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint Length, MemoryLoad;
        public ulong TotalPhys, AvailPhys, TotalPageFile, AvailPageFile, TotalVirtual, AvailVirtual, AvailExtendedVirtual;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WtsSessionInfo
    {
        public int SessionId;
        public IntPtr WinStationName;
        public int State;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetSystemTimes(out ulong idle, out ulong kernel, out ulong user);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatusEx buffer);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr sessions, out int count);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WTSQuerySessionInformation(IntPtr server, int session, int infoClass, out IntPtr buffer, out int bytes);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);
}
