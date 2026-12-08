using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32;

namespace ServerGuard.Core.Agents;

/// <summary>What the computer is, from its firmware (SMBIOS) — the facts an asset register needs.</summary>
/// <param name="Kind">laptop, desktop, server, vm or other (from the chassis type and the maker).</param>
public sealed record HardwareInfo(
    string? Manufacturer, string? Model, string? SerialNumber, string? Uuid, string? Sku, string Kind,
    string? BiosVendor, string? BiosVersion, string? BiosDate, string? Cpu, int LogicalCpus, long MemoryBytes,
    IReadOnlyList<string> MacAddresses);

/// <summary>Reads the SMBIOS tables with GetSystemFirmwareTable (no WMI, no PowerShell; read-only).</summary>
public static class Hardware
{
    public sealed record Smbios(
        string? Manufacturer, string? Model, string? SerialNumber, string? Uuid, string? Sku,
        string? BiosVendor, string? BiosVersion, string? BiosDate, int ChassisType, string? ChassisSerial, string? BoardSerial);

    private static readonly HashSet<string> Placeholders = new(StringComparer.OrdinalIgnoreCase)
    {
        "To be filled by O.E.M.", "To Be Filled By O.E.M.", "Default string", "System Serial Number", "System Product Name",
        "System manufacturer", "Not Specified", "Not Applicable", "None", "N/A", "NA", "0", "00000000", "0000000000", "123456789",
        "Chassis Serial Number", "Base Board Serial Number", "OEM", "O.E.M.", "Type1ProductConfigId", "SKU", "Default",
    };

    /// <summary>A firmware string, or null when the maker left a placeholder in it.</summary>
    public static string? Clean(string? s)
    {
        var t = s?.Trim().Trim('\0').Trim();
        return string.IsNullOrEmpty(t) || Placeholders.Contains(t) || (t.Length > 3 && t.All(c => c is '0' or ' ' or '-' or '.' or 'F' or 'f')) ? null : t;
    }

    /// <summary>Parses the RawSMBIOSData block returned by GetSystemFirmwareTable('RSMB') (pure: unit-tested).</summary>
    public static Smbios Parse(ReadOnlySpan<byte> raw)
    {
        string? maker = null, model = null, serial = null, uuid = null, sku = null, biosVendor = null, biosVersion = null, biosDate = null;
        string? chassisSerial = null, boardSerial = null;
        var chassis = 0;
        if (raw.Length < 8) return new(null, null, null, null, null, null, null, null, 0, null, null);
        var length = (int)Math.Min(BitConverter.ToUInt32(raw[4..8]), (uint)(raw.Length - 8));
        var table = raw.Slice(8, length);
        var pos = 0;
        while (pos + 4 <= table.Length)
        {
            int type = table[pos], len = table[pos + 1];
            if (len < 4 || pos + len > table.Length) break;
            var formatted = table.Slice(pos, len);
            // The string set follows the formatted area and ends with two zero bytes.
            var end = pos + len;
            while (end + 1 < table.Length && !(table[end] == 0 && table[end + 1] == 0)) end++;
            var strings = Strings(table[(pos + len)..Math.Min(end + 1, table.Length)]);

            switch (type)
            {
                case 0:
                    biosVendor ??= Str(formatted, strings, 0x04); biosVersion ??= Str(formatted, strings, 0x05); biosDate ??= Str(formatted, strings, 0x08);
                    break;
                case 1:
                    maker ??= Str(formatted, strings, 0x04); model ??= Str(formatted, strings, 0x05); serial ??= Str(formatted, strings, 0x07);
                    if (len >= 0x19 && uuid is null) uuid = Uuid(formatted.Slice(0x08, 16));
                    if (len >= 0x1A) sku ??= Str(formatted, strings, 0x19);
                    break;
                case 2:
                    boardSerial ??= Str(formatted, strings, 0x07);
                    break;
                case 3:
                    if (len > 0x05 && chassis == 0) chassis = formatted[0x05] & 0x7F;
                    chassisSerial ??= Str(formatted, strings, 0x07);
                    break;
            }
            if (type == 127) break;
            pos = end + 2;
        }
        return new(Clean(maker), Clean(model), Clean(serial), uuid, Clean(sku), Clean(biosVendor), Clean(biosVersion), Clean(biosDate),
            chassis, Clean(chassisSerial), Clean(boardSerial));
    }

    private static string? Str(ReadOnlySpan<byte> formatted, List<string> strings, int offset) =>
        offset < formatted.Length && formatted[offset] is > 0 and var i && i <= strings.Count ? strings[i - 1] : null;

    private static List<string> Strings(ReadOnlySpan<byte> area)
    {
        var list = new List<string>();
        var start = 0;
        for (var i = 0; i < area.Length; i++)
        {
            if (area[i] != 0) continue;
            if (i == start) break; // empty string = end of the set
            list.Add(Encoding.ASCII.GetString(area[start..i]).Trim());
            start = i + 1;
        }
        return list;
    }

    /// <summary>The SMBIOS UUID as Windows shows it (first three fields little-endian); null when unset.</summary>
    private static string? Uuid(ReadOnlySpan<byte> b)
    {
        if (b.IndexOfAnyExcept((byte)0) < 0 || b.IndexOfAnyExcept((byte)0xFF) < 0) return null;
        return new Guid(b).ToString().ToUpperInvariant();
    }

    /// <summary>laptop / desktop / server / vm / other.</summary>
    public static string Kind(int chassisType, string? manufacturer, string? model)
    {
        var m = $"{manufacturer} {model}";
        string[] virtualMakers = ["VMware", "QEMU", "innotek", "VirtualBox", "Xen", "Parallels", "KVM", "Bochs", "Virtual Machine", "HVM domU"];
        if (virtualMakers.Any(v => m.Contains(v, StringComparison.OrdinalIgnoreCase))) return "vm";
        return chassisType switch
        {
            8 or 9 or 10 or 11 or 14 or 30 or 31 or 32 => "laptop",
            17 or 23 or 25 or 28 or 29 => "server",
            3 or 4 or 5 or 6 or 7 or 13 or 15 or 16 or 24 or 34 or 35 or 36 => "desktop",
            _ => "other",
        };
    }

    public static HardwareInfo From(Smbios s, string? cpu, int logicalCpus, long memoryBytes, IReadOnlyList<string> macs) =>
        new(s.Manufacturer, s.Model, s.SerialNumber ?? s.ChassisSerial ?? s.BoardSerial, s.Uuid, s.Sku, Kind(s.ChassisType, s.Manufacturer, s.Model),
            s.BiosVendor, s.BiosVersion, s.BiosDate, cpu, logicalCpus, memoryBytes, macs);

    /// <summary>This computer's hardware (agent side).</summary>
    [SupportedOSPlatform("windows")]
    public static HardwareInfo Read()
    {
        const uint rsmb = 0x52534D42; // 'RSMB'
        Smbios s;
        var size = GetSystemFirmwareTable(rsmb, 0, null, 0);
        if (size == 0) s = Parse([]);
        else
        {
            var buffer = new byte[size];
            s = GetSystemFirmwareTable(rsmb, 0, buffer, size) == size ? Parse(buffer) : Parse([]);
        }
        using var cpuKey = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
        var cpu = (cpuKey?.GetValue("ProcessorNameString") as string)?.Trim();
        var macs = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.GigabitEthernet)
            .Where(n => !n.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase) && !n.Description.Contains("VPN", StringComparison.OrdinalIgnoreCase))
            .Select(n => n.GetPhysicalAddress().ToString())
            .Where(a => a.Length == 12 && a != "000000000000")
            .Select(a => string.Join('-', a.Chunk(2).Select(c => new string(c))))
            .Distinct().Take(8).ToList();
        return From(s, cpu, Environment.ProcessorCount, MetricsCollector.Memory().Total, macs);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetSystemFirmwareTable(uint provider, uint tableId, [Out] byte[]? buffer, uint bufferSize);
}
