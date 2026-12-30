using System.Security.Cryptography;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Crypto;

namespace ServerGuard.Core.Tests;

/// <summary>Branch backup's file format: each file encrypted in 4 MB chunks bound to its id, opaque blob ids, sealed snapshots.</summary>
public class BranchBackupFormatTests
{
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private static readonly string Id = new('a', 64);

    private static async Task<byte[]> Encrypt(byte[] plain, string id)
    {
        using var output = new MemoryStream();
        await BranchBackupFormat.EncryptAsync(new MemoryStream(plain), output, Key, id, default);
        return output.ToArray();
    }

    private static async Task<byte[]> Decrypt(byte[] cipher, string id)
    {
        using var output = new MemoryStream();
        await BranchBackupFormat.DecryptAsync(new MemoryStream(cipher), output, Key, id, default);
        return output.ToArray();
    }

    [Fact]
    public async Task Format_RoundTrip_MultiChunk()
    {
        var plain = RandomNumberGenerator.GetBytes(9 * 1024 * 1024);
        var cipher = await Encrypt(plain, Id);
        Assert.True(cipher.Length > plain.Length);
        Assert.Equal(plain, await Decrypt(cipher, Id));
    }

    [Fact]
    public async Task Format_Empty_RoundTrip()
    {
        Assert.Empty(await Decrypt(await Encrypt([], Id), Id));
    }

    [Fact]
    public async Task Format_FlippedByte_Throws()
    {
        var cipher = await Encrypt(RandomNumberGenerator.GetBytes(5 * 1024 * 1024), Id);
        cipher[cipher.Length / 2] ^= 1;
        await Assert.ThrowsAsync<BackupTamperedException>(() => Decrypt(cipher, Id));
    }

    [Fact]
    public async Task Format_Truncated_Throws()
    {
        var cipher = await Encrypt(RandomNumberGenerator.GetBytes(5 * 1024 * 1024), Id);
        // Cut at a chunk boundary: the end marker is missing.
        var firstChunk = BitConverter.ToInt32(cipher, 0) + 4;
        await Assert.ThrowsAsync<BackupTamperedException>(() => Decrypt(cipher[..firstChunk], Id));
    }

    [Fact]
    public async Task Format_WrongId_Throws()
    {
        var cipher = await Encrypt([1, 2, 3], Id);
        await Assert.ThrowsAsync<BackupTamperedException>(() => Decrypt(cipher, new string('b', 64)));
    }

    [Fact]
    public void BlobId_DependsOnKey()
    {
        var sha = new string('c', 64);
        var other = Key.Select(b => (byte)(b + 1)).ToArray();
        Assert.Equal(BranchBackupFormat.BlobId(Key, sha), BranchBackupFormat.BlobId(Key, sha));
        Assert.NotEqual(BranchBackupFormat.BlobId(Key, sha), BranchBackupFormat.BlobId(other, sha));
        Assert.NotEqual(sha, BranchBackupFormat.BlobId(Key, sha));
        Assert.True(BranchBackupFormat.IsId(BranchBackupFormat.BlobId(Key, sha)));
        Assert.False(BranchBackupFormat.IsId("..\\x"));
        Assert.False(BranchBackupFormat.IsId(new string('G', 64)));
    }

    [Fact]
    public void Snapshot_SealOpen_RoundTrip()
    {
        var b1 = new string('1', 64);
        var b2 = new string('2', 64);
        var snap = new BackupSnapshot(Guid.NewGuid(), new DateTimeOffset(2026, 12, 30, 23, 0, 0, TimeSpan.Zero), "BR1-PC-001",
        [
            new("ali", "S-1-5-21-1", "Desktop", "a.txt", 3, DateTimeOffset.UnixEpoch, b1),
            new("ali", "S-1-5-21-1", "Documents", @"x\b.docx", 4, DateTimeOffset.UnixEpoch, b2),
            new("mona", "S-1-5-21-2", "Desktop", "a.txt", 3, DateTimeOffset.UnixEpoch, b1),
        ]);
        var env = BranchBackupFormat.SealSnapshot(snap, Key);
        Assert.Equal(snap.Id, env.Id);
        Assert.Equal([b1, b2], env.BlobIds.Order());
        Assert.DoesNotContain("ali", env.Payload);
        var back = BranchBackupFormat.OpenSnapshot(env, Key);
        Assert.Equal(snap.Machine, back.Machine);
        Assert.Equal(snap.Items, back.Items);
        Assert.Throws<BackupTamperedException>(() => BranchBackupFormat.OpenSnapshot(env with { Id = Guid.NewGuid() }, Key));
    }

    [Fact]
    public void RestoreOrder_Argument_RoundTrip()
    {
        var o = new BackupRestoreOrder(Guid.NewGuid(), Guid.NewGuid(), "ali");
        Assert.True(BackupRestoreOrder.TryParse(o.Argument(), out var back));
        Assert.Equal(o, back);
        var all = o with { User = null };
        Assert.True(BackupRestoreOrder.TryParse(all.Argument(), out back));
        Assert.Equal(all, back);
        Assert.False(BackupRestoreOrder.TryParse("nonsense", out _));
    }

    [Fact]
    public void BackupRestore_NeedsAgent127()
    {
        Assert.Contains(AgentCommandTypes.BackupRestore, AgentCommandTypes.All);
        Assert.Equal("1.27.0", AgentFeatures.MinimumFor(AgentCommandTypes.BackupRestore));
        Assert.Equal("1.27.0", AgentFeatures.MinBranchBackup);
        // Only its own endpoint (an order with a set and a snapshot) queues it.
        Assert.False(ServerGuard.Core.Join.ResetJoinRules.AllowedOnGenericEndpoint(AgentCommandTypes.BackupRestore));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4 << 20)]
    [InlineData((4 << 20) + 1)]
    [InlineData(9 << 20)]
    public async Task Format_EncryptedLength_Exact(int size)
    {
        using var output = new MemoryStream();
        await BranchBackupFormat.EncryptAsync(new MemoryStream(new byte[size]), output, Key, Id, default);
        Assert.Equal(output.Length, BranchBackupFormat.EncryptedLength(size));
    }

    [Fact]
    public void Format_LargeSnapshot_Compressed()
    {
        // 50,000 files over three users: the snapshot must stay far under the stores' cap (it is compressed before it is encrypted).
        var items = Enumerable.Range(0, 50_000).Select(i => new BackupItem(i % 3 == 0 ? "ali" : "mona", "S-1-5-21-1-2-3-1104", "Documents",
            $@"Projects\Client {i % 40}\2026\Report {i}.docx", 100_000 + i, DateTimeOffset.UnixEpoch.AddSeconds(i),
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(BitConverter.GetBytes(i))).ToLowerInvariant())).ToList();
        var snap = new BackupSnapshot(Guid.NewGuid(), DateTimeOffset.UnixEpoch, "BR1-PC-002", items);
        var env = BranchBackupFormat.SealSnapshot(snap, Key);
        var size = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(env).Length;
        Assert.True(size < 10 << 20, $"{size:N0} bytes");
        Assert.Equal(50_000, BranchBackupFormat.OpenSnapshot(env, Key).Items.Count);
    }
}
