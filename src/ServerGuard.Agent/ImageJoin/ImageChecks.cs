using ServerGuard.Core.Join;

namespace ServerGuard.Agent.ImageJoin;

/// <summary>What the PC says about its OS disk and hardware before a fresh Windows is put on C:.</summary>
/// <param name="PartitionStyle">GPT or MBR.</param>
/// <param name="PrimaryCount">Partitions on the disk (MBR: primary partitions).</param>
/// <param name="OsIsActiveSystemPartition">MBR: C: is also the active partition holding the boot files.</param>
/// <param name="Firmware">UEFI or BIOS.</param>
/// <param name="Offset">C:'s offset on the disk, in bytes (WinPE checks it before formatting).</param>
/// <param name="Size">C:'s size in bytes.</param>
/// <param name="DiskId">The disk's ID as diskpart shows it: the GPT disk GUID ("{...}") or the MBR signature (8 hex digits).</param>
/// <param name="ShrinkableBytes">How far Windows can shrink C: (Get-PartitionSupportedSize).</param>
/// <param name="FreeBytes">Free space on C:.</param>
/// <param name="OsEncrypted">BitLocker is on for C:.</param>
/// <param name="ProductType">1 = workstation, 2 = domain controller, 3 = server.</param>
/// <param name="DataKeysEscrowed">Every other BitLocker drive has a recovery password (it loses auto-unlock with the old Windows).</param>
public sealed record DiskFacts(string PartitionStyle, bool Dynamic, int PrimaryCount, bool HasExtended, bool OsIsActiveSystemPartition, string Firmware,
    int DiskNumber, int PartitionNumber, long Offset, long Size, string? DiskId, long ShrinkableBytes, long FreeBytes, bool OsEncrypted, bool Tpm20,
    bool SecureBootCapable, string Architecture, int ProductType, bool DataKeysEscrowed);

/// <summary>The partition WinPE formats, and how it must look there: anything else and WinPE leaves it alone.</summary>
public sealed record ImageTarget(int Disk, int Partition, long Offset, long Size, string? DiskId, string Firmware);

public static class ImageChecks
{
    /// <summary>Reasons the fresh install cannot start on this PC; empty when it can. Nothing has been changed when these are checked.</summary>
    public static IReadOnlyList<string> Problems(DiskFacts f, long needBytes, bool win11, bool unsupportedHardwareOk)
    {
        List<string> p = [];
        var mbr = f.PartitionStyle.Equals("MBR", StringComparison.OrdinalIgnoreCase);
        if (f.ProductType != 1) p.Add("This is a server or a domain controller: only Windows PCs can get a fresh Windows from here.");
        if (!f.Architecture.Equals("AMD64", StringComparison.OrdinalIgnoreCase) && !f.Architecture.Equals("x64", StringComparison.OrdinalIgnoreCase))
            p.Add($"This PC is {f.Architecture}; the server's image is for x64 PCs.");
        if (f.Dynamic) p.Add("C: is on a dynamic disk; this is not supported.");
        if (mbr && f.PrimaryCount + (f.HasExtended ? 1 : 0) >= 4) // the extended partition takes a slot; SGIMAGE needs a new primary
            p.Add("The disk already has four primary partitions (MBR): there is no room for the temporary partition.");
        if (mbr && f.OsIsActiveSystemPartition)
            p.Add("C: also holds the boot files (no separate system partition): formatting it would leave the PC unable to start.");
        if (f.ShrinkableBytes < needBytes)
            p.Add($"Windows can shrink C: by only {Gb(f.ShrinkableBytes)}, and the install needs {Gb(needBytes)}.");
        else if (f.FreeBytes - needBytes < ImageRules.MinFreeAfterShrink)
            p.Add($"C: would keep less than 10 GB free after making room for the install ({Gb(f.FreeBytes)} free, {Gb(needBytes)} needed).");
        if (!f.DataKeysEscrowed) p.Add("A data drive uses BitLocker without a recovery key: back up its recovery key first.");
        if (win11 && !unsupportedHardwareOk)
        {
            if (!f.Tpm20) p.Add("This PC has no TPM 2.0, which Windows 11 needs (confirm to install anyway).");
            if (!f.SecureBootCapable) p.Add("This PC does not support Secure Boot, which Windows 11 needs (confirm to install anyway).");
        }
        return p;
    }

    public static ImageTarget Target(DiskFacts f) => new(f.DiskNumber, f.PartitionNumber, f.Offset, f.Size, f.DiskId, f.Firmware);

    /// <summary>Windows 11 is build 22000 and later.</summary>
    public static bool IsWindows11(string imageVersion) =>
        Version.TryParse(imageVersion, out var v) && v.Major == 10 && v.Build >= 22000;

    private static string Gb(long bytes) => $"{bytes / (double)(1L << 30):0.#} GB";
}
