using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Join;
using ServerGuard.Infrastructure.Join;

namespace ServerGuard.Core.Tests;

/// <summary>"Install fresh Windows and join": image-mode jobs on the server (Part 1's reset service, mode = image).</summary>
[Collection("JsonFile")]
public sealed class ImageJoinServiceTests : IDisposable
{
    private readonly ResetJoinServiceTests _h = new();
    private readonly WindowsImageService _images;

    public ImageJoinServiceTests()
    {
        _images = new WindowsImageService(new Tools(), _h._secrets, _h._clock, NullLogger<WindowsImageService>.Instance);
        _h.Resets.Images = _images;
    }

    public void Dispose() => _h.Dispose();

    private sealed class Tools : IImageTools
    {
        public Task<IReadOnlyList<ImageEdition>> EditionsAsync(string iso, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<ImageEdition>>([new(1, "Windows 11 Home", "10.0.26100", "ar-SA", "x64"), new(6, "Windows 11 Pro", "10.0.26100", "ar-SA", "x64")]);

        public async Task ExtractAsync(string iso, int index, string outDir, string startnet, CancellationToken ct)
        {
            System.IO.Directory.CreateDirectory(outDir);
            foreach (var n in new[] { WindowsImageFiles.BootWim, WindowsImageFiles.BootSdi, WindowsImageFiles.InstallWim })
                await File.WriteAllTextAsync(Path.Combine(outDir, n), n + index, ct);
        }
    }

    private async Task ImageReady(int index = 6)
    {
        using var iso = new MemoryStream([1, 2, 3]);
        await _images.StoreIsoAsync("win11.iso", iso, "admin", default);
        await _images.ChooseEditionAsync(index, "admin", default);
        await _images.Extraction;
    }

    private async Task<(Infrastructure.Agents.AgentRecord Pc, ResetJobView Job)> Started(bool noData = false, bool hw = false, bool hq = false, string os = "Windows 11 Pro")
    {
        var b = await _h.Branch();
        _h.Kit();
        await ImageReady();
        var pc = _h.Pc(version: "1.27.0", os: os);
        var job = await _h.Resets.StartImageAsync(pc.Id, new ImageStartRequest(b.Id, pc.MachineName, noData, hw, hq), "admin", default);
        return (pc, job);
    }

    [Fact]
    public async Task StartImage_NoImage_Refused()
    {
        var b = await _h.Branch();
        _h.Kit();
        var pc = _h.Pc(version: "1.27.0");
        var e = await Assert.ThrowsAsync<ArgumentException>(() =>
            _h.Resets.StartImageAsync(pc.Id, new ImageStartRequest(b.Id, pc.MachineName, false, false, false), "admin", default));
        Assert.Contains("Upload a Windows ISO first", e.Message);
    }

    [Fact]
    public async Task StartImage_OldAgent_Refused()
    {
        var b = await _h.Branch();
        _h.Kit();
        await ImageReady();
        var pc = _h.Pc(version: "1.26.0");
        var e = await Assert.ThrowsAsync<ArgumentException>(() =>
            _h.Resets.StartImageAsync(pc.Id, new ImageStartRequest(b.Id, pc.MachineName, false, false, false), "admin", default));
        Assert.Contains("1.27.0", e.Message);
    }

    [Fact]
    public async Task StartImage_HomeEdition_Allowed()
    {
        var (_, job) = await Started(os: "Windows 11 Home");
        Assert.Equal(ResetModes.Image, job.Mode);
    }

    [Fact]
    public async Task StartImage_QueuesCommand_WithFlags()
    {
        var (pc, job) = await Started(noData: true, hw: true, hq: true);
        var cmd = Assert.Single(pc.Pending);
        Assert.Equal(AgentCommandTypes.ImageAndJoin, cmd.Type);
        Assert.Equal($"{job.Id:N}|no-data-drive-ok|unsupported-hw-ok|hq-now", cmd.Argument);
    }

    [Fact]
    public async Task StartImage_NoFlags_JobIdOnly()
    {
        var (pc, job) = await Started();
        Assert.Equal(job.Id.ToString("N"), Assert.Single(pc.Pending).Argument);
    }

    [Fact]
    public async Task Kit_ImageMode_HasFilesKeysAndEdition()
    {
        var (pc, job) = await Started();
        _images.SetKey("ABCDE-FGHJK-LMNPQ-RSTVW-XY234", "admin");
        var kit = _h.Resets.Kit(pc.Id, job.Id, "https://10.147.17.5:8443", null);
        Assert.Equal(ResetModes.Image, kit.Mode);
        var img = Assert.IsType<WindowsImageKit>(kit.Image);
        Assert.Equal(3, img.Files.Count);
        Assert.Equal("Windows 11 Pro", img.Edition);
        Assert.Equal("ar-SA", img.Language);
        Assert.Equal("VK7JG-NPHTM-C97JM-9MPGT-3V66T", img.GenericKey);
        Assert.Equal("ABCDE-FGHJK-LMNPQ-RSTVW-XY234", img.LicenceKey);
        Assert.False(img.Waiting);
    }

    [Fact]
    public async Task Kit_ResetMode_HasNoImage()
    {
        var b = await _h.Branch();
        _h.Kit();
        await ImageReady();
        var pc = _h.Pc();
        var job = await _h.Resets.StartAsync(pc.Id, new(b.Id, pc.MachineName, false), "admin", default);
        var kit = _h.Resets.Kit(pc.Id, job.Id, "https://x", null);
        Assert.Equal(ResetModes.Reset, kit.Mode);
        Assert.Null(kit.Image);
    }

    [Fact]
    public async Task Report_Installing_StampsAndQuiets()
    {
        var (pc, job) = await Started();
        foreach (var s in new[] { ResetJobStates.Checking, ResetJobStates.CopyingFiles, ResetJobStates.PreparingDisk, ResetJobStates.DownloadingImage, ResetJobStates.StagingKit })
            Assert.True(_h.Resets.Report(pc.Id, new(job.Id, s, true, null)));
        Assert.True(_h.Resets.Report(pc.Id, new(job.Id, ResetJobStates.Installing, true, "restarting into WinPE")));
        var v = _h.Resets.Jobs(pc.Id).Single();
        Assert.Equal(ResetJobStates.Installing, v.State);
        Assert.NotNull(v.ResettingUtc);
        Assert.True(pc.QuietUntilUtc > _h._clock.Now.AddHours(3));
        Assert.False(_h.Resets.Cancel(job.Id, "admin"));
    }

    [Fact]
    public async Task Installing_RefusedOnceCancelled()
    {
        var (pc, job) = await Started();
        Assert.True(_h.Resets.Cancel(job.Id, "admin"));
        Assert.False(_h.Resets.Report(pc.Id, new(job.Id, ResetJobStates.Installing, true, null)));
    }

    [Fact]
    public async Task ImageJob_RestoreBackup_OrdersRestoreOnCompleted()
    {
        var b = await _h.Branch();
        _h.Kit();
        await ImageReady();
        var pc = _h.Pc(version: "1.27.0");
        var set = Guid.NewGuid();
        List<(Guid, Guid)> ordered = [];
        _h.Resets.CurrentBackupSet = _ => set;
        _h.Resets.OnCompletedRestore = (a, s) => { ordered.Add((a, s)); return Task.CompletedTask; };
        var job = await _h.Resets.StartImageAsync(pc.Id, new ImageStartRequest(b.Id, pc.MachineName, false, false, false, RestoreBackup: true), "admin", default);
        var back = await _h.CompleteAsync(pc, job, ResetJobStates.Installing);
        Assert.Equal([(back.Id, set)], ordered);
    }

    [Fact]
    public async Task Cancel_DuringDownload_Allowed()
    {
        var (pc, job) = await Started();
        _h.Resets.Report(pc.Id, new(job.Id, ResetJobStates.DownloadingImage, true, "waiting for the distribution point"));
        Assert.True(_h.Resets.Cancel(job.Id, "admin"));
        Assert.Equal(ResetJobStates.Cancelled, _h.Resets.Jobs(pc.Id).Single().State);
    }

    [Fact]
    public async Task NotBack_ThreeHoursAfterInstalling_Alerts()
    {
        var (pc, job) = await Started();
        _h.Resets.Report(pc.Id, new(job.Id, ResetJobStates.Installing, true, null));
        var active = new HashSet<string>();
        _h._clock.Now = _h._clock.Now.AddHours(3).AddMinutes(1);
        _h.Resets.Evaluate(active, _h._alerts);
        Assert.Equal([$"reset-not-back:{job.Id}"], active);
    }

    [Fact]
    public async Task Open_BeforeInstalling_FailsAfterSevenDays()
    {
        var (pc, job) = await Started();
        _h.Resets.Report(pc.Id, new(job.Id, ResetJobStates.DownloadingImage, true, "waiting for the distribution point"));
        _h._clock.Now = _h._clock.Now.AddDays(7).AddMinutes(1);
        _h.Resets.Evaluate(new HashSet<string>(), _h._alerts);
        var v = _h.Resets.Jobs(pc.Id).Single();
        Assert.Equal(ResetJobStates.Failed, v.State);
        Assert.Contains("7 days", v.Steps.Last().Detail);
    }

    [Fact]
    public void ResetJob_WithoutMode_ReadsAsReset()
    {
        var j = System.Text.Json.JsonSerializer.Deserialize<ResetJob>("""{"id":"6f9619ff-8b86-d011-b42d-00cf4fc964ff","state":"staging-kit"}""",
            Infrastructure.Storage.JsonFile.Options)!;
        Assert.Equal(ResetModes.Reset, j.Mode);
        Assert.False(j.FromHqNow);
    }

    [Fact]
    public async Task ImageFile_OnlyForOpenJobOfThatAgent()
    {
        var (pc, job) = await Started();
        var other = _h.Pc("DESKTOP-ZZ", version: "1.27.0");
        var sha = _images.Ready()!.Files.Single(f => f.Name == WindowsImageFiles.InstallWim).Sha256;
        Assert.True(File.Exists(_h.Resets.ImageFileFor(pc.Id, job.Id, sha.ToLowerInvariant())));
        Assert.Null(_h.Resets.ImageFileFor(other.Id, job.Id, sha));
        Assert.Null(_h.Resets.ImageFileFor(pc.Id, job.Id, new string('f', 64)));
        _h.Resets.Cancel(job.Id, "admin");
        Assert.Null(_h.Resets.ImageFileFor(pc.Id, job.Id, sha));
    }

    [Fact]
    public async Task ImageFile_NotForResetModeJobs()
    {
        var b = await _h.Branch();
        _h.Kit();
        await ImageReady();
        var pc = _h.Pc();
        var job = await _h.Resets.StartAsync(pc.Id, new(b.Id, pc.MachineName, false), "admin", default);
        Assert.Null(_h.Resets.ImageFileFor(pc.Id, job.Id, _images.Ready()!.Files[0].Sha256));
    }
}
