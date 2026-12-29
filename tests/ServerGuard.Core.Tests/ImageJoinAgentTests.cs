using ServerGuard.Agent.ImageJoin;
using ServerGuard.Core.Join;

namespace ServerGuard.Core.Tests;

/// <summary>"Install fresh Windows and join" on the agent: disk checks, generated scripts and the run with its undo.</summary>
public class ImageJoinAgentTests
{
    private const long Gb = 1L << 30;
    private const long Need = 8 * Gb;

    /// <summary>A good GPT/UEFI laptop: one disk, C: is partition 3, plenty of room.</summary>
    internal static DiskFacts Good() => new("GPT", false, 4, false, false, "UEFI", 0, 3, 600L * 1024 * 1024, 200 * Gb,
        "{11111111-2222-3333-4444-555555555555}", 120 * Gb, 150 * Gb, false, true, true, "AMD64", 1, true);

    [Fact]
    public void ImageChecks_GoodGpt_NoProblems() => Assert.Empty(ImageChecks.Problems(Good(), Need, win11: true, unsupportedHardwareOk: false));

    [Fact]
    public void ImageChecks_Dynamic_Refused() =>
        Assert.Contains(ImageChecks.Problems(Good() with { Dynamic = true }, Need, true, false), p => p.Contains("dynamic", StringComparison.OrdinalIgnoreCase));

    [Fact]
    public void ImageChecks_Mbr4Primaries_Refused()
    {
        var mbr = Good() with { PartitionStyle = "MBR", Firmware = "BIOS", PartitionGuid = null, PrimaryCount = 4 };
        Assert.Contains(ImageChecks.Problems(mbr, Need, false, false), p => p.Contains("four primary", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(ImageChecks.Problems(mbr with { PrimaryCount = 3 }, Need, false, false));
        Assert.Empty(ImageChecks.Problems(mbr with { HasExtended = true }, Need, false, false));
    }

    [Fact]
    public void ImageChecks_MbrActiveOs_Refused()
    {
        var mbr = Good() with { PartitionStyle = "MBR", Firmware = "BIOS", PartitionGuid = null, PrimaryCount = 2, OsIsActiveSystemPartition = true };
        Assert.Contains(ImageChecks.Problems(mbr, Need, false, false), p => p.Contains("boot files", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ImageChecks_CannotShrink_Refused() =>
        Assert.Contains(ImageChecks.Problems(Good() with { ShrinkableBytes = 5 * Gb }, Need, true, false), p => p.Contains("shrink", StringComparison.OrdinalIgnoreCase));

    [Fact]
    public void ImageChecks_FreeUnder10Gb_Refused() =>
        Assert.Contains(ImageChecks.Problems(Good() with { FreeBytes = 17 * Gb }, Need, true, false), p => p.Contains("10 GB", StringComparison.Ordinal));

    [Fact]
    public void ImageChecks_Win11NoTpm_RefusedUnlessConfirmed()
    {
        var old = Good() with { Tpm20 = false };
        Assert.Contains(ImageChecks.Problems(old, Need, win11: true, unsupportedHardwareOk: false), p => p.Contains("TPM", StringComparison.Ordinal));
        Assert.Empty(ImageChecks.Problems(old, Need, win11: true, unsupportedHardwareOk: true));
        Assert.Empty(ImageChecks.Problems(old, Need, win11: false, unsupportedHardwareOk: false));
        Assert.Contains(ImageChecks.Problems(Good() with { SecureBootCapable = false }, Need, true, false), p => p.Contains("Secure Boot", StringComparison.Ordinal));
    }

    [Fact]
    public void ImageChecks_Encrypted_Allowed() => Assert.Empty(ImageChecks.Problems(Good() with { OsEncrypted = true }, Need, true, false));

    [Fact]
    public void ImageChecks_Home_Allowed() => Assert.Empty(ImageChecks.Problems(Good(), Need, true, false)); // the edition is not a check here

    [Fact]
    public void ImageChecks_ServerOrArm_Refused()
    {
        Assert.Contains(ImageChecks.Problems(Good() with { ProductType = 3 }, Need, true, false), p => p.Contains("server", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(ImageChecks.Problems(Good() with { Architecture = "ARM64" }, Need, true, false), p => p.Contains("x64", StringComparison.Ordinal));
    }

    [Fact]
    public void ImageChecks_DataDriveKeyNotBackedUp_Refused() =>
        Assert.Contains(ImageChecks.Problems(Good() with { DataKeysEscrowed = false }, Need, true, false), p => p.Contains("recovery key", StringComparison.Ordinal));

    [Fact]
    public void Target_FromFacts()
    {
        var t = ImageChecks.Target(Good());
        Assert.Equal(new ImageTarget(0, 3, 600L * 1024 * 1024, 200 * Gb, "{11111111-2222-3333-4444-555555555555}", "UEFI"), t);
    }

    [Fact]
    public void Win11_FromImageVersion()
    {
        Assert.True(ImageChecks.IsWindows11("10.0.26100"));
        Assert.True(ImageChecks.IsWindows11("10.0.22000"));
        Assert.False(ImageChecks.IsWindows11("10.0.19045"));
    }
}
