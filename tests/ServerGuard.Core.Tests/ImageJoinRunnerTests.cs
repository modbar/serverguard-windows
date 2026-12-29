using System.Net;
using ServerGuard.Agent.ImageJoin;
using ServerGuard.Agent.ResetJoin;
using ServerGuard.Core.Join;

namespace ServerGuard.Core.Tests;

/// <summary>The image-and-join run on the PC, through a fake <see cref="IImageSystem"/>: the order of the steps, the server gate before
/// the restart into WinPE, and the undo of everything done when anything stops it.</summary>
public class ImageJoinRunnerTests
{
    private const long Gb = 1L << 30;
    private static readonly Guid Job = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    private static readonly string Arg = Job.ToString("N");

    private sealed class FakeSystem : IImageSystem
    {
        public List<string> Calls { get; } = [];
        public string? FailAt { get; set; }
        public DiskFacts Facts { get; set; } = ImageJoinAgentTests.Good();
        public IReadOnlyList<string> Problems { get; set; } = [];
        public ImageLeftover? Leftover { get; set; }
        /// <summary>A real restart stops the agent: the run's token is cancelled. False = a program blocked the restart.</summary>
        public bool RestartStopsAgent { get; set; } = true;
        public CancellationTokenSource? Agent { get; set; }
        public string? CancelAt { get; set; }

        private void Step(string name)
        {
            Calls.Add(name);
            if (FailAt == name) throw new IOException(name + " broke");
            if (CancelAt == name) { Agent?.Cancel(); throw new OperationCanceledException(); }
        }

        public Task<ImageInspection> InspectAsync(ImageFlags flags, long imageBytes, bool win11, CancellationToken ct)
        {
            Step("inspect");
            return Task.FromResult(new ImageInspection(Problems, [new CopyItem("u", "Desktop", @"C:\Users\u\Desktop", @"D:\Backup\u\Desktop")], Facts,
                imageBytes + Gb, "ok"));
        }

        public Task<(bool Ok, string Summary)> CopyAsync(IReadOnlyList<CopyItem> items, CancellationToken ct) { Step("copy"); return Task.FromResult((true, "1 folder")); }
        public Task<string> PrepareDiskAsync(DiskFacts f, long bytes, Guid jobId, CancellationToken ct) { Step("prepare"); return Task.FromResult("S:"); }
        public Task DownloadAsync(Guid jobId, WindowsImageFile file, string volume, CancellationToken ct) { Step("download " + file.Name); return Task.CompletedTask; }
        public Task StageAsync(ResetKitManifest m, ImageTarget t, string volume, CancellationToken ct) { Step("stage"); return Task.CompletedTask; }
        public Task SuspendBitLockerAsync(CancellationToken ct) { Step("suspend"); return Task.CompletedTask; }
        public Task<(string Device, string Loader)> ArmBootAsync(string volume, DiskFacts f, CancellationToken ct) { Step("arm"); return Task.FromResult(("{d}", "{l}")); }
        public Task RestartAsync(CancellationToken ct) { Step("restart"); if (RestartStopsAgent) Agent?.Cancel(); return Task.CompletedTask; }
        public Task DisarmBootAsync(string device, string loader) { Calls.Add("undo boot"); return Task.CompletedTask; }
        public Task ResumeBitLockerAsync() { Calls.Add("undo bitlocker"); return Task.CompletedTask; }
        public Task RemovePartitionAndGrowAsync(string volume) { Calls.Add("undo partition"); return Task.CompletedTask; }
        public Task<ImageLeftover?> FindLeftoverAsync(CancellationToken ct) => Task.FromResult(Leftover);
        public Task CleanUpLeftoverAsync(ImageLeftover l) { Calls.Add("clean leftover"); return Task.CompletedTask; }
    }

    private static ResetKitManifest Manifest(bool waiting = false) => new(Job, "BR1-PC-001", false, "https://10.147.17.5:8443", null, "sgjt_x", "K", null, [],
        ResetModes.Image, new WindowsImageKit(
            [new(WindowsImageFiles.BootWim, new string('1', 64), Gb), new(WindowsImageFiles.BootSdi, new string('2', 64), 1),
             new(WindowsImageFiles.InstallWim, new string('3', 64), 5 * Gb)],
            "Windows 11 Pro", "en-US", "10.0.26100", "VK7JG-NPHTM-C97JM-9MPGT-3V66T", null, waiting));

    private sealed class Server
    {
        public List<ResetStepReport> Reports { get; } = [];
        public bool RefuseInstalling { get; set; }
        public Queue<Func<ResetKitManifest>> Kits { get; } = [];

        public Task Report(ResetStepReport r)
        {
            Reports.Add(r);
            if (RefuseInstalling && r.State == ResetJobStates.Installing)
                throw new HttpRequestException("409", null, HttpStatusCode.Conflict);
            return Task.CompletedTask;
        }

        public Task<ResetKitManifest> Kit(Guid _) => Task.FromResult(Kits.Count > 0 ? Kits.Dequeue()() : Manifest());
    }

    private static Task<(bool Ok, string Output)> Run(FakeSystem sys, Server server, string? arg = null, CancellationToken ct = default)
    {
        var agent = CancellationTokenSource.CreateLinkedTokenSource(ct);
        sys.Agent = agent;
        return ImageJoinRunner.RunAsync(arg ?? Arg, server.Report, server.Kit, sys, TimeSpan.Zero, agent.Token, askAgainEvery: TimeSpan.Zero,
            restartGrace: TimeSpan.FromMilliseconds(50));
    }

    [Fact]
    public async Task Run_HappyPath_OrderAndRestart()
    {
        var sys = new FakeSystem();
        var server = new Server();
        var (ok, _) = await Run(sys, server);
        Assert.True(ok);
        Assert.Equal(["inspect", "copy", "prepare", "download boot.wim", "download boot.sdi", "download install.wim", "copy", "stage", "arm", "restart"], sys.Calls);
        Assert.Equal(
            [ResetJobStates.Checking, ResetJobStates.CopyingFiles, ResetJobStates.PreparingDisk, ResetJobStates.DownloadingImage, ResetJobStates.StagingKit,
             ResetJobStates.Installing],
            server.Reports.Where(r => r.Ok).Select(r => r.State).Distinct());
        Assert.DoesNotContain(server.Reports, r => !r.Ok);
    }

    [Fact]
    public async Task Run_ChecksFail_NothingChanged()
    {
        var sys = new FakeSystem { Problems = ["C: is on a dynamic disk; this is not supported."] };
        var server = new Server();
        var (ok, output) = await Run(sys, server);
        Assert.False(ok);
        Assert.Contains("dynamic", output);
        Assert.Equal(["inspect"], sys.Calls);
        Assert.Contains(server.Reports, r => r.State == ResetJobStates.Checking && !r.Ok);
    }

    [Theory]
    [InlineData("prepare", new string[0])]
    [InlineData("download install.wim", new[] { "undo partition" })]
    [InlineData("stage", new[] { "undo partition" })]
    [InlineData("arm", new[] { "undo partition" })]
    [InlineData("restart", new[] { "undo boot", "undo partition" })]
    public async Task Run_FailsAt_EachStep_UndoesInReverse(string step, string[] undo)
    {
        var sys = new FakeSystem { FailAt = step };
        var server = new Server();
        var (ok, _) = await Run(sys, server);
        Assert.False(ok);
        Assert.Equal(undo, sys.Calls.Where(c => c.StartsWith("undo", StringComparison.Ordinal)));
        Assert.Contains(server.Reports, r => !r.Ok);
    }

    [Fact]
    public async Task Run_ServerRefusesInstalling_UndoesNoRestart()
    {
        var sys = new FakeSystem();
        var server = new Server { RefuseInstalling = true };
        var (ok, output) = await Run(sys, server);
        Assert.False(ok);
        Assert.DoesNotContain("restart", sys.Calls);
        Assert.Equal(["undo boot", "undo partition"], sys.Calls.Where(c => c.StartsWith("undo", StringComparison.Ordinal)));
        Assert.Contains("nothing was installed", output);
    }

    [Fact]
    public async Task Run_CancelledBeforeInstall_Undoes()
    {
        var sys = new FakeSystem();
        var server = new Server();
        server.Kits.Enqueue(() => Manifest());
        server.Kits.Enqueue(() => Manifest(waiting: true));
        server.Kits.Enqueue(() => throw new HttpRequestException("gone", null, HttpStatusCode.NotFound)); // the job was cancelled on the server
        var (ok, output) = await Run(sys, server);
        Assert.False(ok);
        Assert.Contains("cancelled", output);
        Assert.DoesNotContain("arm", sys.Calls);
        Assert.Equal(["undo partition"], sys.Calls.Where(c => c.StartsWith("undo", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Run_AgentStops_Undoes()
    {
        var sys = new FakeSystem();
        var server = new Server();
        using var cts = new CancellationTokenSource();
        server.Kits.Enqueue(() => Manifest());
        server.Kits.Enqueue(() => { cts.Cancel(); return Manifest(waiting: true); });
        var (ok, _) = await Run(sys, server, ct: cts.Token);
        Assert.False(ok);
        Assert.Equal(["undo partition"], sys.Calls.Where(c => c.StartsWith("undo", StringComparison.Ordinal)));
        Assert.Contains(server.Reports, r => !r.Ok && r.Detail!.Contains("agent stopped"));
    }

    [Fact]
    public async Task Run_Waiting_AsksAgain_ThenDownloads()
    {
        var sys = new FakeSystem();
        var server = new Server();
        server.Kits.Enqueue(() => Manifest());             // the check
        server.Kits.Enqueue(() => Manifest(waiting: true)); // the download: the DP will have it tonight
        server.Kits.Enqueue(() => Manifest(waiting: true));
        server.Kits.Enqueue(() => Manifest());
        var (ok, _) = await Run(sys, server);
        Assert.True(ok);
        Assert.Contains(server.Reports, r => r.State == ResetJobStates.DownloadingImage && r.Detail == "waiting for the distribution point");
        Assert.Contains("download install.wim", sys.Calls);
    }

    [Fact]
    public async Task Run_EncryptedOs_ResumeOnUndo()
    {
        var sys = new FakeSystem { Facts = ImageJoinAgentTests.Good() with { OsEncrypted = true }, FailAt = "arm" };
        var (ok, _) = await Run(sys, new Server());
        Assert.False(ok);
        Assert.True(sys.Calls.IndexOf("suspend") < sys.Calls.IndexOf("arm"));
        Assert.Equal(["undo bitlocker", "undo partition"], sys.Calls.Where(c => c.StartsWith("undo", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Run_NoImageInKit_Fails()
    {
        var server = new Server();
        server.Kits.Enqueue(() => Manifest() with { Image = null });
        var (ok, _) = await Run(new FakeSystem(), server);
        Assert.False(ok);
    }

    [Fact]
    public void Argument_Flags()
    {
        Assert.True(ImageJoinRunner.TryParseArgument($"{Arg}|no-data-drive-ok|hq-now", out var job, out var f));
        Assert.Equal(Job, job);
        Assert.Equal(new ImageFlags(true, false, true), f);
        Assert.False(ImageJoinRunner.TryParseArgument("nope", out _, out _));
    }

    [Fact]
    public async Task Recover_LeftoverAfterWinPeGaveUp_ReportsAndUndoes()
    {
        var sys = new FakeSystem { Leftover = new ImageLeftover(Job, "S:", "... the partition is not the one the agent checked: nothing changed") };
        var server = new Server();
        Assert.True(await ImageJoinRunner.RecoverAsync(sys, server.Report, default));
        var r = Assert.Single(server.Reports);
        Assert.Equal(ResetJobStates.Installing, r.State);
        Assert.False(r.Ok);
        Assert.Contains("nothing changed", r.Detail);
        Assert.Equal(["clean leftover"], sys.Calls);
    }

    [Fact]
    public async Task Recover_NothingLeft_DoesNothing()
    {
        var sys = new FakeSystem();
        var server = new Server();
        Assert.False(await ImageJoinRunner.RecoverAsync(sys, server.Report, default));
        Assert.Empty(server.Reports);
        Assert.Empty(sys.Calls);
    }

    [Fact]
    public async Task Run_CopiesTheUsersFoldersAgain_RightBeforeStaging()
    {
        // The download (and the wait for the distribution point) can take hours: files saved meanwhile must not be lost.
        var sys = new FakeSystem();
        await Run(sys, new Server());
        var lastCopy = sys.Calls.LastIndexOf("copy");
        Assert.True(lastCopy > sys.Calls.IndexOf("download install.wim"));
        Assert.Equal(lastCopy + 1, sys.Calls.IndexOf("stage"));
    }

    [Fact]
    public async Task Run_AgentStopsMidway_UndoesAndReportsFailed()
    {
        var sys = new FakeSystem { CancelAt = "download install.wim" };
        var server = new Server();
        var (ok, _) = await Run(sys, server);
        Assert.False(ok);
        Assert.Contains("undo partition", sys.Calls);
        Assert.Contains(server.Reports, r => !r.Ok && r.State == ResetJobStates.DownloadingImage && r.Detail!.Contains("agent stopped"));
    }

    [Fact]
    public async Task Run_RestartBlocked_DisarmsAndFails()
    {
        var sys = new FakeSystem { RestartStopsAgent = false };
        var server = new Server();
        var (ok, output) = await Run(sys, server);
        Assert.False(ok);
        Assert.Contains("did not restart", output);
        Assert.Equal(["undo boot", "undo partition"], sys.Calls.Where(c => c.StartsWith("undo", StringComparison.Ordinal)));
        Assert.Contains(server.Reports, r => !r.Ok && r.State == ResetJobStates.Installing);
    }
}
