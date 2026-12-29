using ServerGuard.Core.Agents;
using ServerGuard.Core.Distribution;
using ServerGuard.Core.Join;

namespace ServerGuard.Core.Tests;

public class WindowsImageCoreTests
{
    [Fact]
    public void States_Order_ImageStepsBeforeResetting()
    {
        Assert.Equal(
            [ResetJobStates.Requested, ResetJobStates.Checking, ResetJobStates.CopyingFiles, ResetJobStates.PreparingDisk, ResetJobStates.DownloadingImage,
             ResetJobStates.StagingKit, ResetJobStates.Installing, ResetJobStates.Resetting, ResetJobStates.AgentBack, ResetJobStates.Joining,
             ResetJobStates.Completed],
            ResetJobStates.Order);
        Assert.Equal("preparing-disk", ResetJobStates.PreparingDisk);
        Assert.Equal("downloading-image", ResetJobStates.DownloadingImage);
        Assert.Equal("installing", ResetJobStates.Installing);
    }

    [Fact]
    public void ImageAndJoin_NeedsAgent127_AndNotGeneric()
    {
        Assert.Equal("image-and-join", AgentCommandTypes.ImageAndJoin);
        Assert.Contains(AgentCommandTypes.ImageAndJoin, AgentCommandTypes.All);
        Assert.Equal("1.27.0", AgentFeatures.MinimumFor(AgentCommandTypes.ImageAndJoin));
        Assert.False(AgentFeatures.Supports("1.26.0", AgentCommandTypes.ImageAndJoin));
        Assert.True(AgentFeatures.Supports("1.27.0", AgentCommandTypes.ImageAndJoin));
        Assert.False(ResetJoinRules.AllowedOnGenericEndpoint(AgentCommandTypes.ImageAndJoin));
        Assert.Equal("image", DpContentKinds.Image);
    }

    [Fact]
    public void GenericKeys_ProEnterpriseEducation_HomeNull_ForUnknown()
    {
        Assert.Equal("VK7JG-NPHTM-C97JM-9MPGT-3V66T", GenericKeys.For("Windows 11 Pro"));
        Assert.Equal("NPPR9-FWDCX-D2C8J-H872K-2YT43", GenericKeys.For("Windows 10 Enterprise"));
        Assert.Equal("NW6C2-QMPVW-D7KKK-3GKT6-VCFB2", GenericKeys.For("Windows 11 Education"));
        Assert.Equal("8PTT6-RNW4C-6V7J2-C2D3X-MHBPB", GenericKeys.For("Windows 11 Pro Education"));
        Assert.Equal("2B87N-8KFHP-DKV6R-Y2C8J-PKCKT", GenericKeys.For("Windows 11 Pro N"));
        Assert.Equal("YTMG3-N6DKC-DKB77-7M9GH-8HVX7", GenericKeys.For("Windows 11 Home"));
        Assert.Null(GenericKeys.For("Windows 11 IoT Something"));
    }

    [Fact]
    public void TempPartitionBytes_AddsDriversAndOneGb() =>
        Assert.Equal(600L + 5000 + 300 + (1L << 30), ImageRules.TempPartitionBytes([600, 5000], 300));

    [Fact]
    public void Manifest_DefaultsToResetMode()
    {
        var m = new ResetKitManifest(Guid.NewGuid(), "BR1-PC-0001", false, "https://sg.contoso.local", null, "t", "k", null, []);
        Assert.Equal(ResetModes.Reset, m.Mode);
        Assert.Null(m.Image);
    }
}
