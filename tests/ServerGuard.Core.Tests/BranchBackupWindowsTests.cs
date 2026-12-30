using ServerGuard.Agent.Backup;

namespace ServerGuard.Core.Tests;

/// <summary>The parts of the Windows implementation that are plain logic: the shadow copy's output, power, paths, icacls arguments.</summary>
public sealed class BranchBackupWindowsTests
{
    [Fact]
    public void ShadowCopy_ParseDeviceObject()
    {
        var s = WindowsBackupFiles.ParseShadow("{8A1B2C3D-0000-1111-2222-333344445555}|\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy12\r\n");
        Assert.Equal(("{8A1B2C3D-0000-1111-2222-333344445555}", @"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12"), s);
        Assert.Null(WindowsBackupFiles.ParseShadow("ERR 5"));
        Assert.Null(WindowsBackupFiles.ParseShadow("{x}|C:\\Windows"));
        Assert.Null(WindowsBackupFiles.ParseShadow(""));
    }

    [Fact]
    public void ShadowCopy_MapsPathIntoShadow()
    {
        var map = WindowsBackupFiles.MapInto(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            { [@"C:\"] = @"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12" });
        Assert.Equal(@"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12\Users\ali\Documents\a.txt", map(@"C:\Users\ali\Documents\a.txt"));
        Assert.Equal(@"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12\Users\ali\Documents", map(@"c:\Users\ali\Documents"));
        // No shadow for D: (FAT, or VSS refused): the live path, locked files are then skipped.
        Assert.Equal(@"D:\Data\x.txt", map(@"D:\Data\x.txt"));
    }

    [Fact]
    public void Battery_Parse()
    {
        Assert.True(WindowsBackupFiles.PowerOk(acLine: 1, batteryFlag: 8, percent: 10));     // on the charger
        Assert.True(WindowsBackupFiles.PowerOk(acLine: 0, batteryFlag: 128, percent: 255));  // no battery (a desktop)
        Assert.True(WindowsBackupFiles.PowerOk(acLine: 0, batteryFlag: 1, percent: 40));
        Assert.False(WindowsBackupFiles.PowerOk(acLine: 0, batteryFlag: 2, percent: 39));
        Assert.True(WindowsBackupFiles.PowerOk(acLine: 255, batteryFlag: 255, percent: 255)); // unknown: do not block
    }

    [Fact]
    public void Restore_SecureArgs()
    {
        Assert.Equal([@"C:\Restored-2026-12-30\ali", "/inheritance:r", "/grant:r", "*S-1-5-21-1-2-3-1104:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/L"],
            WindowsRestoreTarget.SecureArgs(@"C:\Restored-2026-12-30\ali", "S-1-5-21-1-2-3-1104"));
        Assert.Throws<ArgumentException>(() => WindowsRestoreTarget.SecureArgs(@"C:\x", "S-1-5-21 /grant Everyone:F"));
    }

    [Fact]
    public void Store_StatusMapping()
    {
        Assert.Throws<BackupStoreFullException>(() => HttpBackupStoreClient.Check(System.Net.HttpStatusCode.InsufficientStorage, "x"));
        Assert.Throws<BackupStoreGoneException>(() => HttpBackupStoreClient.Check(System.Net.HttpStatusCode.Forbidden, "x"));
        Assert.Throws<HttpRequestException>(() => HttpBackupStoreClient.Check(System.Net.HttpStatusCode.ServiceUnavailable, "x"));
        HttpBackupStoreClient.Check(System.Net.HttpStatusCode.Created, "x");
        HttpBackupStoreClient.Check(System.Net.HttpStatusCode.Conflict, "x"); // already there: fine (write-once)
    }

    [Fact]
    public async Task Http_SnapshotBody_HasLength()
    {
        // The DP's HttpListener answers 411 to a chunked PUT: the snapshot must go with a Content-Length, and the body must read back.
        var env = new ServerGuard.Core.Backup.SnapshotEnvelope(Guid.NewGuid(), ["ab", "cd"], "cGF5bG9hZA==");
        using var content = HttpBackupStoreClient.SnapshotContent(env);
        var length = content.Headers.ContentLength; // before reading: a read buffers the body and then any content knows its length
        Assert.NotNull(length);
        var bytes = await content.ReadAsByteArrayAsync();
        Assert.Equal(bytes.Length, length);
        Assert.Equal("application/json", content.Headers.ContentType?.MediaType);
        var back = System.Text.Json.JsonSerializer.Deserialize<ServerGuard.Core.Backup.SnapshotEnvelope>(bytes, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))!;
        Assert.Equal(env.Id, back.Id);
        Assert.Equal(env.BlobIds, back.BlobIds);
    }

    [Fact]
    public async Task Restore_CreateOverExisting_KeepsTheFile()
    {
        // Two restores at once (after a reset plus one by hand): the one that loses the race must not delete the other's file.
        var dir = Path.Combine(Path.GetTempPath(), "sg-restore-" + Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "a.txt");
            File.WriteAllText(path, "theirs");
            await Assert.ThrowsAsync<IOException>(() => new WindowsRestoreTarget().CreateAsync(path, DateTimeOffset.UtcNow,
                (s, c) => s.WriteAsync("mine"u8.ToArray(), c).AsTask(), default));
            Assert.Equal("theirs", File.ReadAllText(path));
        }
        finally { System.IO.Directory.Delete(dir, true); }
    }
}
