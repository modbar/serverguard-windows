using System.Security.Cryptography;
using ServerGuard.Core.Backup;

namespace ServerGuard.Core.Tests;

public class ArchiveTests : IDisposable
{
    private static readonly byte[] Key = RandomNumberGenerator.GetBytes(32);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-archive-" + Guid.NewGuid().ToString("N"));

    public ArchiveTests() => System.IO.Directory.CreateDirectory(_dir);

    private static ArchiveHeader Header() =>
        new(1, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "Nightly", "DC01", DateTimeOffset.UtcNow, "test");

    private async Task<(byte[] Archive, Dictionary<string, byte[]> Files)> BuildAsync()
    {
        var files = new Dictionary<string, byte[]>
        {
            ["config/appsettings.json"] = "{\"a\":1}"u8.ToArray(),
            ["files/Finance/big.bin"] = RandomNumberGenerator.GetBytes(SgArchive.ChunkSize * 2 + 12345), // forces several chunks
            ["files/Finance/empty.txt"] = [],
            ["ad/users.json"] = "[]"u8.ToArray(),
        };
        var src = Path.Combine(_dir, "src");
        System.IO.Directory.CreateDirectory(src);
        using var ms = new MemoryStream();
        await using (var w = new ArchiveWriter(ms, Key, Header()))
        {
            foreach (var (path, data) in files)
            {
                if (path.StartsWith("files/"))
                {
                    var p = Path.Combine(src, Path.GetFileName(path));
                    await File.WriteAllBytesAsync(p, data);
                    await w.AddFileAsync(p, path);
                }
                else await w.AddBytesAsync(path, data);
            }
            var manifest = await w.CompleteAsync();
            Assert.Equal(4, manifest.Entries.Count);
            Assert.True(manifest.ChunkCount >= 1);
        }
        return (ms.ToArray(), files);
    }

    [Fact]
    public async Task Roundtrip_restores_identical_files()
    {
        var (archive, files) = await BuildAsync();

        var verify = await SgArchive.VerifyAsync(new MemoryStream(archive), Key);
        Assert.True(verify.Valid, verify.Error);
        Assert.Equal(4, verify.FilesChecked);

        var dest = Path.Combine(_dir, "restore");
        var r = await SgArchive.ExtractAsync(new MemoryStream(archive), Key, dest);
        Assert.Equal(4, r.FilesRestored);
        foreach (var (path, data) in files)
            Assert.Equal(data, await File.ReadAllBytesAsync(Path.Combine(dest, path.Replace('/', Path.DirectorySeparatorChar))));
    }

    [Fact]
    public async Task Header_is_readable_without_key_but_content_is_not()
    {
        var (archive, _) = await BuildAsync();
        Assert.Equal("Nightly", SgArchive.ReadHeader(new MemoryStream(archive)).JobName);
        Assert.DoesNotContain("appsettings", System.Text.Encoding.UTF8.GetString(archive));

        var wrong = await SgArchive.VerifyAsync(new MemoryStream(archive), RandomNumberGenerator.GetBytes(32));
        Assert.False(wrong.Valid);
    }

    [Fact]
    public async Task Any_flipped_byte_is_detected()
    {
        var (archive, _) = await BuildAsync();
        foreach (var pos in new[] { 60, archive.Length / 2, archive.Length - 40 })
        {
            var copy = (byte[])archive.Clone();
            copy[pos] ^= 0x40;
            Assert.False((await SgArchive.VerifyAsync(new MemoryStream(copy), Key)).Valid, $"flip at {pos} not detected");
        }
    }

    [Fact]
    public async Task Edited_header_is_detected()
    {
        var (archive, _) = await BuildAsync();
        var text = System.Text.Encoding.Latin1.GetString(archive);
        var copy = System.Text.Encoding.Latin1.GetBytes(text.Replace("\"host\":\"DC01\"", "\"host\":\"DC02\""));
        var v = await SgArchive.VerifyAsync(new MemoryStream(copy), Key);
        Assert.False(v.Valid);
        Assert.Contains("Header", v.Error);
    }

    [Fact]
    public async Task Truncated_archive_is_detected()
    {
        var (archive, _) = await BuildAsync();
        Assert.False((await SgArchive.VerifyAsync(new MemoryStream(archive[..(archive.Length / 2)]), Key)).Valid);
    }

    [Fact]
    public async Task Removed_middle_chunk_is_detected()
    {
        var (archive, _) = await BuildAsync();
        // Locate the first data chunk and splice it out, keeping the trailer consistent.
        var ms = new MemoryStream(archive);
        SgArchive.ReadHeader(ms);
        var start = ms.Position;
        var len = BitConverter.ToInt32(archive, (int)start);
        var spliced = archive[..(int)start].Concat(archive[((int)start + 4 + len)..]).ToArray();
        var offsetPos = spliced.Length - 16;
        var oldOffset = BitConverter.ToInt64(spliced, offsetPos);
        BitConverter.TryWriteBytes(spliced.AsSpan(offsetPos), oldOffset - 4 - len);
        Assert.False((await SgArchive.VerifyAsync(new MemoryStream(spliced), Key)).Valid);
    }

    [Fact]
    public async Task Restore_filter_and_path_traversal_protection()
    {
        var (archive, _) = await BuildAsync();
        var dest = Path.Combine(_dir, "partial");
        var r = await SgArchive.ExtractAsync(new MemoryStream(archive), Key, dest, "files/Finance/");
        Assert.Equal(2, r.FilesRestored);
        Assert.False(File.Exists(Path.Combine(dest, "config", "appsettings.json")));

        Assert.Throws<ArchiveCorruptException>(() => SgArchive.SafeCombine(dest, "../../Windows/evil.dll"));
        Assert.Throws<ArchiveCorruptException>(() => SgArchive.SafeCombine(dest, "C:/Windows/evil.dll"));
    }

    [Fact]
    public async Task Invalid_archive_paths_are_rejected()
    {
        await using var w = new ArchiveWriter(new MemoryStream(), Key, Header());
        await Assert.ThrowsAsync<ArgumentException>(() => w.AddBytesAsync("../x", [1]));
    }

    public void Dispose()
    {
        try { System.IO.Directory.Delete(_dir, true); } catch { /* best effort */ }
    }
}
