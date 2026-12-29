using ServerGuard.Core.Distribution;

namespace ServerGuard.Core.Join;

// "Install fresh Windows and join" (docs/superpowers/specs/2026-12-29-remote-windows-install-design.md): the server keeps one
// Windows image taken from a Microsoft ISO; the agent puts it on the OS partition through a temporary partition and WinPE.

/// <summary>One file of the server's Windows image: <c>boot.wim</c> (WinPE), <c>boot.sdi</c> or <c>install.wim</c> (one edition).</summary>
public sealed record WindowsImageFile(string Name, string Sha256, long Size, IReadOnlyList<PackageSource>? Sources = null);

/// <summary>What an image job's kit carries besides Part 1's kit. <paramref name="GenericKey"/> picks the edition (Microsoft's
/// published setup key, not a licence); <paramref name="LicenceKey"/> activates it after the join. <paramref name="Waiting"/>: the
/// branch distribution point will have the files soon, ask again later.</summary>
public sealed record WindowsImageKit(IReadOnlyList<WindowsImageFile> Files, string Edition, string Language, string Version, string GenericKey,
    string? LicenceKey, bool Waiting);

public static class WindowsImageFiles
{
    public const string BootWim = "boot.wim";
    public const string BootSdi = "boot.sdi";
    public const string InstallWim = "install.wim";
}

/// <summary>Microsoft's published generic setup keys: they choose the edition during setup and do not activate Windows.</summary>
public static class GenericKeys
{
    // Longest suffix first, so "Pro Education" and "Pro N" are not taken for "Pro".
    private static readonly (string Suffix, string Key)[] Keys =
    [
        ("Pro Education", "8PTT6-RNW4C-6V7J2-C2D3X-MHBPB"),
        ("Enterprise", "NPPR9-FWDCX-D2C8J-H872K-2YT43"),
        ("Education", "NW6C2-QMPVW-D7KKK-3GKT6-VCFB2"),
        ("Pro N", "2B87N-8KFHP-DKV6R-Y2C8J-PKCKT"),
        ("Pro", "VK7JG-NPHTM-C97JM-9MPGT-3V66T"),
        ("Home", "YTMG3-N6DKC-DKB77-7M9GH-8HVX7"),
    ];

    public static string? For(string editionName)
    {
        var name = (editionName ?? "").Trim();
        foreach (var (suffix, key) in Keys)
            if (name.EndsWith(" " + suffix, StringComparison.OrdinalIgnoreCase)) return key;
        return null;
    }
}

public static class ImageRules
{
    public const long OneGb = 1L << 30;
    /// <summary>C: must keep this much free after it is shrunk for the temporary partition.</summary>
    public const long MinFreeAfterShrink = 10L << 30;

    /// <summary>The temporary partition: the image files, the PC's exported drivers and 1 GB to spare.</summary>
    public static long TempPartitionBytes(IEnumerable<long> fileSizes, long driverBytes) => fileSizes.Sum() + driverBytes + OneGb;
}
