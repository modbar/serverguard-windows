using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Distribution;
using ServerGuard.Core.Join;
using ServerGuard.Infrastructure.Join;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
public sealed class WindowsImageServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-img-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = Infrastructure.Storage.JsonFile.DataDirectory;
    private readonly FakeTools _tools = new();
    private readonly WindowsImageService _svc;

    public WindowsImageServiceTests()
    {
        Infrastructure.Storage.JsonFile.DataDirectory = _dir;
        _svc = new WindowsImageService(_tools, new Infrastructure.Storage.SecretBox(new FakeMachineProtector()),
            new ManualClock(new DateTimeOffset(2026, 12, 29, 9, 0, 0, TimeSpan.Zero)), NullLogger<WindowsImageService>.Instance);
    }

    public void Dispose()
    {
        Infrastructure.Storage.JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private sealed class FakeTools : IImageTools
    {
        public List<ImageEdition> Editions { get; } =
        [
            new(1, "Windows 11 Home", "10.0.26100", "ar-SA", "x64"),
            new(2, "Windows 11 Pro", "10.0.26100", "ar-SA", "x64"),
            new(3, "Windows 11 Pro ARM", "10.0.26100", "ar-SA", "arm64"),
        ];
        public string? Fail { get; set; }
        public string? Startnet { get; private set; }

        public Task<IReadOnlyList<ImageEdition>> EditionsAsync(string iso, CancellationToken ct) => Task.FromResult<IReadOnlyList<ImageEdition>>(Editions);

        public async Task ExtractAsync(string iso, int index, string outDir, string startnet, CancellationToken ct)
        {
            if (Fail is not null) throw new InvalidOperationException(Fail);
            Startnet = startnet;
            System.IO.Directory.CreateDirectory(outDir);
            await File.WriteAllTextAsync(Path.Combine(outDir, WindowsImageFiles.BootWim), "pe", ct);
            await File.WriteAllTextAsync(Path.Combine(outDir, WindowsImageFiles.BootSdi), "sdi", ct);
            await File.WriteAllTextAsync(Path.Combine(outDir, WindowsImageFiles.InstallWim), "windows " + index, ct);
        }
    }

    private async Task Upload()
    {
        using var iso = new MemoryStream("iso bytes"u8.ToArray());
        await _svc.StoreIsoAsync("Win11_Arabic_x64.iso", iso, "admin", default);
    }

    private async Task Ready(int index = 2)
    {
        await Upload();
        await _svc.ChooseEditionAsync(index, "admin", default);
        await _svc.Extraction;
    }

    private static string Sha(string text) => Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text)));

    [Fact]
    public async Task Upload_ListsEditions_StateUploaded()
    {
        await Upload();
        var v = _svc.View();
        Assert.Equal(WindowsImageStates.Uploaded, v.State);
        Assert.Equal("Win11_Arabic_x64.iso", v.IsoName);
        Assert.Equal(3, v.Editions.Count);
        Assert.Null(_svc.Ready());
    }

    [Fact]
    public async Task Choose_Extracts_Ready_WithSha_AndIsoDeleted()
    {
        await Ready();
        var v = _svc.View();
        Assert.Equal(WindowsImageStates.Ready, v.State);
        Assert.Equal("Windows 11 Pro", v.Edition);
        Assert.Equal("ar-SA", v.Language);
        Assert.Equal(3, v.Files.Count);
        Assert.Equal(Sha("windows 2"), v.Files.Single(f => f.Name == WindowsImageFiles.InstallWim).Sha256, ignoreCase: true);
        Assert.False(File.Exists(Path.Combine(_dir, "windows-image", "upload.iso")));
        Assert.NotNull(_svc.Ready());
        Assert.Contains("sg-install.cmd", _tools.Startnet);
    }

    [Fact]
    public async Task Choose_ToolFails_StateFailed_WithError()
    {
        _tools.Fail = "dism: access denied";
        await Upload();
        await _svc.ChooseEditionAsync(2, "admin", default);
        await _svc.Extraction;
        var v = _svc.View();
        Assert.Equal(WindowsImageStates.Failed, v.State);
        Assert.Contains("access denied", v.Error);
        Assert.Null(_svc.Ready());
    }

    [Fact]
    public async Task Choose_NonX64_Refused()
    {
        await Upload();
        await Assert.ThrowsAsync<ArgumentException>(() => _svc.ChooseEditionAsync(3, "admin", default));
        await Assert.ThrowsAsync<ArgumentException>(() => _svc.ChooseEditionAsync(9, "admin", default));
    }

    [Fact]
    public async Task Upload_NoEditions_Refused()
    {
        _tools.Editions.Clear();
        await Assert.ThrowsAsync<ArgumentException>(Upload);
        Assert.Equal(WindowsImageStates.None, _svc.View().State);
    }

    [Fact]
    public async Task Key_Sealed_NotInView_AndBadFormatRefused()
    {
        await Ready();
        Assert.Throws<ArgumentException>(() => _svc.SetKey("not-a-key", "admin"));
        _svc.SetKey("ABCDE-FGHJK-LMNPQ-RSTVW-XY234", "admin");
        Assert.True(_svc.View().HasKey);
        Assert.Equal("ABCDE-FGHJK-LMNPQ-RSTVW-XY234", _svc.KeyFor());
        var raw = File.ReadAllText(Path.Combine(_dir, "windows-image", "windows-image.json"));
        Assert.DoesNotContain("ABCDE-FGHJK", raw);
        _svc.SetKey(null, "admin");
        Assert.False(_svc.View().HasKey);
        Assert.Null(_svc.KeyFor());
    }

    [Fact]
    public async Task Content_ThreeImageItems_WhenReady_EmptyOtherwise()
    {
        Assert.Empty(_svc.Content());
        await Ready();
        var c = _svc.Content();
        Assert.Equal(3, c.Count);
        Assert.All(c, i => Assert.Equal(DpContentKinds.Image, i.Kind));
        var install = _svc.View().Files.Single(f => f.Name == WindowsImageFiles.InstallWim);
        Assert.True(File.Exists(_svc.FilePath(install.Sha256.ToLowerInvariant())));
        Assert.Null(_svc.FilePath(new string('a', 64)));
    }

    [Fact]
    public async Task Delete_RemovesFilesAndRecord()
    {
        await Ready();
        _svc.Delete("admin");
        Assert.Equal(WindowsImageStates.None, _svc.View().State);
        Assert.False(System.IO.Directory.Exists(Path.Combine(_dir, "windows-image", "files")));
        Assert.Empty(_svc.Content());
    }

    [Fact]
    public void Startnet_RebootsWhenNoJob()
    {
        var s = WindowsImageService.StartnetCmd();
        Assert.Contains("wpeinit", s);
        Assert.Contains("sg-job.txt", s);
        Assert.Contains("sg-install.cmd", s);
        Assert.Contains("wpeutil reboot", s);
    }

    [Fact]
    public void Dism_ParsesEditionsAndDetails()
    {
        const string list = """
            Deployment Image Servicing and Management tool
            Version: 10.0.26100.1

            Details for image : D:\sources\install.wim

            Index : 1
            Name : Windows 11 Home
            Description : Windows 11 Home
            Size : 18,725,063,467 bytes

            Index : 6
            Name : Windows 11 Pro
            Description : Windows 11 Pro
            Size : 19,020,411,552 bytes

            The operation completed successfully.
            """;
        Assert.Equal([(1, "Windows 11 Home"), (6, "Windows 11 Pro")], DismImageTools.ParseIndexes(list));
        const string detail = """
            Index : 6
            Name : Windows 11 Pro
            Architecture : x64
            Hal : <undefined>
            Version : 10.0.26100
            ServicePack Build : 1742
            Languages :
                    ar-SA (Default)
            """;
        Assert.Equal(("x64", "10.0.26100", "ar-SA"), DismImageTools.ParseDetail(detail));
    }

    [Fact]
    public async Task Extracting_WhenTheServerRestarted_BecomesFailed()
    {
        await Upload();
        await _svc.ChooseEditionAsync(2, "admin", default);
        await _svc.Extraction;
        var record = Path.Combine(_dir, "windows-image", "windows-image.json");
        File.WriteAllText(record, File.ReadAllText(record).Replace("\"ready\"", "\"extracting\""));
        var restarted = new WindowsImageService(_tools, new Infrastructure.Storage.SecretBox(new FakeMachineProtector()),
            new ManualClock(new DateTimeOffset(2026, 12, 29, 9, 0, 0, TimeSpan.Zero)), NullLogger<WindowsImageService>.Instance);
        var v = restarted.View();
        Assert.Equal(WindowsImageStates.Failed, v.State);
        Assert.Contains("restarted", v.Error);
    }

    [Fact]
    public async Task NewImage_WhileAnOldFileIsBeingServed_StillBecomesReady()
    {
        await Ready(2);
        var old = _svc.FilePath(Sha("windows 2"))!;
        await using (var serving = File.OpenRead(old)) // a branch is still downloading the old install.wim
        {
            await Upload();
            await _svc.ChooseEditionAsync(1, "admin", default);
            await _svc.Extraction;
            Assert.Equal(WindowsImageStates.Ready, _svc.View().State);
            Assert.Equal("Windows 11 Home", _svc.Ready()!.Edition);
            Assert.True(File.Exists(_svc.FilePath(Sha("windows 1"))));
            Assert.True(File.Exists(_svc.FilePath(Sha("pe"))));
        }
    }
}
