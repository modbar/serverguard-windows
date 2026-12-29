using ServerGuard.Core.Distribution;
using ServerGuard.Core.Join;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Software.Distribution;

namespace ServerGuard.Core.Tests;

/// <summary>The Windows image (three files) as branch distribution point content, and where an image job downloads it from.</summary>
[Collection("JsonFile")]
public class DistributionPointImageTests : DistributionPointFixture
{
    private static readonly string Boot = new('1', 64), Sdi = new('2', 64), Install = new('3', 64);
    private AgentRecord _dp = null!;
    private AgentRecord _client = null!;
    private readonly Guid _job = Guid.NewGuid();

    private static readonly IReadOnlyList<WindowsImageFile> Files =
    [
        new(WindowsImageFiles.BootWim, Boot, 2 * Gb), new(WindowsImageFiles.BootSdi, Sdi, 1), new(WindowsImageFiles.InstallWim, Install, 5 * Gb),
    ];

    public DistributionPointImageTests()
    {
        Dp.ImageContent = () => [.. Files.Select(f => new DpContentItem(f.Sha256, f.Size, DpContentKinds.Image, "Windows " + f.Name))];
        Dp.ImageFile = sha => sha.Equals(Install, StringComparison.OrdinalIgnoreCase) ? @"C:\ProgramData\ServerGuard\windows-image\files\install.wim" : null;
    }

    private async Task SetUp(params string[] held)
    {
        var b = await Branch();
        _dp = Pc("BR1-PC-001");
        _client = Pc("BR1-PC-002", lanIp: "192.168.20.12");
        await Dp.SetAsync(b.Id, Req(_dp.Id), "admin", default);
        Dp.ReportState(_dp.Id, new DpStateReport(held, 0, 800 * Gb, Clock.GetUtcNow(), null, "THUMB"));
    }

    private Task<(IReadOnlyList<WindowsImageFile> Files, bool Waiting)> Sources(bool hqNow = false) =>
        Dp.ImageSourcesAsync(_client.Id, Files, hqNow, _job, default);

    [Fact]
    public async Task Wanted_ImageAfterPackages()
    {
        await SetUp();
        var big = await Package("Big", 50); // bigger than boot.sdi, still before every image file
        var wanted = await Dp.WantedAsync(Join.Branches()[0].Id, default);
        Assert.Equal([big.Sha256, Sdi, Boot, Install], wanted.Select(w => w.Sha256));
        Assert.All(wanted.Skip(1), w => Assert.Equal(DpContentKinds.Image, w.Kind));
    }

    [Fact]
    public async Task ImageSources_DpHoldsAll_GivesDp()
    {
        await SetUp(Boot, Sdi, Install);
        var (files, waiting) = await Sources();
        Assert.False(waiting);
        Assert.All(files, f => Assert.Equal($"https://192.168.20.11:8531/sg-dp/content/{f.Sha256.ToLowerInvariant()}", Assert.Single(f.Sources!).Url));
    }

    [Fact]
    public async Task ImageSources_Planned_Waits()
    {
        await SetUp(Boot, Sdi);
        var (files, waiting) = await Sources();
        Assert.True(waiting);
        Assert.Equal(3, files.Count);
    }

    [Fact]
    public async Task ImageSources_HqNow_GivesHq()
    {
        await SetUp(Boot, Sdi);
        var (files, waiting) = await Sources(hqNow: true);
        Assert.False(waiting);
        Assert.Null(files.Single(f => f.Sha256 == Install).Sources);
        Assert.NotNull(files.Single(f => f.Sha256 == Boot).Sources); // held: still from the DP
    }

    [Fact]
    public async Task ImageSources_DoesNotFit_GivesHq()
    {
        await SetUp(Boot, Sdi);
        Report(_dp);
        Dp.ReportState(_dp.Id, new DpStateReport([Boot, Sdi], 2 * Gb, DpRules.FreeFloorBytes + Gb, Clock.GetUtcNow(), null, "THUMB"));
        var (files, waiting) = await Sources();
        Assert.False(waiting);
        Assert.Null(files.Single(f => f.Sha256 == Install).Sources);
    }

    [Fact]
    public async Task ImageSources_DpStale_GivesHq()
    {
        await SetUp(Boot, Sdi, Install);
        Clock.Now = Clock.Now.AddMinutes(31);
        Report(_client, "192.168.20.12");
        var (files, waiting) = await Sources();
        Assert.False(waiting);
        Assert.All(files, f => Assert.Null(f.Sources));
    }

    [Fact]
    public async Task ImageSources_WaitedTooLong_GivesHq()
    {
        await SetUp(Boot, Sdi);
        Assert.True((await Sources()).Waiting);
        await Dp.ApplySourcesAsync(_client.Id, [], default); // a Software Center poll in between must not restart the 36 h
        Clock.Now = Clock.Now + DistributionPointService.MaxWait + TimeSpan.FromMinutes(1);
        Report(_dp);
        Dp.ReportState(_dp.Id, new DpStateReport([Boot, Sdi], 0, 800 * Gb, Clock.GetUtcNow(), null, "THUMB"));
        Report(_client, "192.168.20.12");
        var (files, waiting) = await Sources();
        Assert.False(waiting);
        Assert.Null(files.Single(f => f.Sha256 == Install).Sources);
    }

    [Fact]
    public async Task ImageSources_NoDp_GivesHq()
    {
        await Branch();
        _client = Pc("BR1-PC-002", lanIp: "192.168.20.12");
        var (files, waiting) = await Sources();
        Assert.False(waiting);
        Assert.All(files, f => Assert.Null(f.Sources));
    }

    [Fact]
    public async Task FileOf_FindsImageFile_AndDpMayFetchIt()
    {
        await SetUp();
        Assert.Equal(@"C:\ProgramData\ServerGuard\windows-image\files\install.wim", Dp.FileOf(Install.ToLowerInvariant()));
        Assert.True(await Dp.MayFetchAsync(_dp.Id, Install, default));
    }
}
