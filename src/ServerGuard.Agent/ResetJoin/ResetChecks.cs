using System.Text.RegularExpressions;

namespace ServerGuard.Agent.ResetJoin;

/// <param name="DriveType">"Fixed", "Removable", "CD-ROM", "Network"... (Get-Volume's DriveType).</param>
public sealed record VolumeInfo(string Letter, string DriveType, string FileSystem, bool Locked, long FreeBytes, bool IsOs);

/// <summary>What the agent found before a reset; every rule that fails refuses the reset before anything changes.</summary>
public sealed record ResetFacts(
    bool IsServer, string EditionId, bool WinRe, bool MdmWipeClass, bool ResetConfigExists, string? DataDrive, bool NoDataDriveOk,
    bool HasSecondFixedDrive, IReadOnlyList<string> UnescrowedBitLockerDrives, bool WiredUp, int WifiProfilesWithKey, long CFreeBytes, long KitBytes);

public static partial class ResetChecks
{
    private const long OneGb = 1L << 30;

    /// <summary>
    /// The drive that receives the users' folders: D: when it is a fixed, unlocked NTFS volume with room (what to copy + 1 GB),
    /// otherwise the first other such volume by letter; null when none fits.
    /// </summary>
    public static string? ChooseDataDrive(IReadOnlyList<VolumeInfo> vols, long needBytes)
    {
        bool Fits(VolumeInfo v) => !v.IsOs && v.DriveType.Equals("Fixed", StringComparison.OrdinalIgnoreCase)
            && v.FileSystem.Equals("NTFS", StringComparison.OrdinalIgnoreCase) && !v.Locked && v.FreeBytes >= needBytes + OneGb;
        var fits = vols.Where(Fits).OrderBy(v => v.Letter, StringComparer.OrdinalIgnoreCase).ToList();
        return (fits.FirstOrDefault(v => v.Letter.StartsWith("D", StringComparison.OrdinalIgnoreCase)) ?? fits.FirstOrDefault())?.Letter;
    }

    [GeneratedRegex(@"Windows RE status:\s*(\w+)", RegexOptions.IgnoreCase)]
    private static partial Regex StatusRx();

    [GeneratedRegex(@"Windows RE location:[ \t]*(\S+)", RegexOptions.IgnoreCase)]
    private static partial Regex LocationRx();

    /// <summary>reagentc /info: the English status line when there is one; on localized Windows, a recovery image location.</summary>
    public static bool WinReEnabled(string reagentcOutput)
    {
        if (StatusRx().Match(reagentcOutput) is { Success: true } m) return m.Groups[1].Value.Equals("Enabled", StringComparison.OrdinalIgnoreCase);
        return LocationRx().Match(reagentcOutput) is { Success: true } l && l.Groups[1].Value.StartsWith(@"\\?\", StringComparison.Ordinal);
    }

    public static string? EditionProblem(string editionId) =>
        editionId.StartsWith("Professional", StringComparison.OrdinalIgnoreCase) || editionId.StartsWith("Enterprise", StringComparison.OrdinalIgnoreCase)
        || editionId.StartsWith("Education", StringComparison.OrdinalIgnoreCase)
            ? null
            : $"Windows edition '{editionId}' cannot join a domain (Pro, Enterprise or Education is needed).";

    /// <summary>A ResetConfig.xml left by an earlier, interrupted run of ours (not the PC maker's) is replaced, not refused.</summary>
    public static bool IsOurResetConfig(string xml) => xml.Contains(@"ServerGuard\after-image.cmd", StringComparison.OrdinalIgnoreCase);

    /// <summary>Saved Wi-Fi profiles: one XML file per profile under Wlansvc\Profiles\Interfaces\{adapter} (the same in every Windows language).</summary>
    public static int CountWifiProfiles(string interfacesRoot)
    {
        try { return System.IO.Directory.Exists(interfacesRoot) ? System.IO.Directory.EnumerateFiles(interfacesRoot, "*.xml", SearchOption.AllDirectories).Count() : 0; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    public static IReadOnlyList<string> Problems(ResetFacts f)
    {
        var p = new List<string>();
        if (f.IsServer) p.Add("This is a server: reset and join is for workstations only.");
        if (EditionProblem(f.EditionId) is { } e) p.Add(e);
        if (!f.WinRe) p.Add("Windows RE (the recovery environment) is disabled or missing, so Windows cannot reset itself. Run 'reagentc /enable' or reinstall Windows.");
        if (!f.MdmWipeClass) p.Add("The Windows reset interface (MDM_RemoteWipe) is not available on this PC.");
        if (f.ResetConfigExists) p.Add(@"C:\Recovery\OEM\ResetConfig.xml already exists (set by the PC maker); it is not overwritten.");
        if (f.DataDrive is null)
        {
            if (f.HasSecondFixedDrive) p.Add("No other drive has room for the users' Desktop, Documents and Downloads. Free some space first.");
            else if (!f.NoDataDriveOk) p.Add("This PC has only one drive: the users' files would be lost. Confirm \"no data drive\" in the dialog to reset anyway.");
        }
        foreach (var d in f.UnescrowedBitLockerDrives)
            p.Add($"The BitLocker recovery key of {d} is not saved on the server yet; it would stay locked after the reset.");
        if (!f.WiredUp && f.WifiProfilesWithKey == 0) p.Add("No cable connection and no saved Wi-Fi: the PC would have no network after the reset.");
        if (f.CFreeBytes < f.KitBytes + 2 * OneGb) p.Add("Not enough free space on C: for the reset kit (kit size + 2 GB).");
        return p;
    }
}
