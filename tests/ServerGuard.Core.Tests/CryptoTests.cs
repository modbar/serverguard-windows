using System.Security.Cryptography;
using ServerGuard.Core.Crypto;

namespace ServerGuard.Core.Tests;

/// <summary>Stand-in for DPAPI so tests run anywhere.</summary>
internal sealed class FakeMachineProtector : IMachineKeyProtector
{
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);

    public byte[] Protect(byte[] data)
    {
        using var aes = new AesGcm(_key, 16);
        var o = new byte[28 + data.Length];
        RandomNumberGenerator.Fill(o.AsSpan(0, 12));
        aes.Encrypt(o.AsSpan(0, 12), data, o.AsSpan(28), o.AsSpan(12, 16));
        return o;
    }

    public byte[] Unprotect(byte[] d)
    {
        using var aes = new AesGcm(_key, 16);
        var p = new byte[d.Length - 28];
        aes.Decrypt(d.AsSpan(0, 12), d.AsSpan(28), d.AsSpan(12, 16), p);
        return p;
    }
}

public class BackupCipherTests
{
    private static readonly byte[] Master = RandomNumberGenerator.GetBytes(32);

    [Fact]
    public void Roundtrip()
    {
        var id = Guid.NewGuid();
        var data = RandomNumberGenerator.GetBytes(4096);
        using var c = new BackupCipher(Master, id);
        Assert.Equal(data, c.DecryptChunk(c.EncryptChunk(data, 7), 7));
    }

    [Fact]
    public void Same_plaintext_produces_different_ciphertext()
    {
        using var c = new BackupCipher(Master, Guid.NewGuid());
        var data = new byte[64];
        Assert.NotEqual(c.EncryptChunk(data, 0), c.EncryptChunk(data, 0));
    }

    [Fact]
    public void Detects_single_bit_flip()
    {
        using var c = new BackupCipher(Master, Guid.NewGuid());
        var chunk = c.EncryptChunk(RandomNumberGenerator.GetBytes(256), 0);
        chunk[^1] ^= 0x01;
        Assert.Throws<BackupTamperedException>(() => c.DecryptChunk(chunk, 0));
    }

    [Fact]
    public void Detects_reordered_chunks()
    {
        using var c = new BackupCipher(Master, Guid.NewGuid());
        var chunk = c.EncryptChunk(RandomNumberGenerator.GetBytes(256), 1);
        Assert.Throws<BackupTamperedException>(() => c.DecryptChunk(chunk, 2));
    }

    [Fact]
    public void Chunk_from_another_backup_is_rejected()
    {
        using var a = new BackupCipher(Master, Guid.NewGuid());
        using var b = new BackupCipher(Master, Guid.NewGuid());
        Assert.Throws<BackupTamperedException>(() => b.DecryptChunk(a.EncryptChunk([1, 2, 3], 0), 0));
    }
}

public class KeyVaultTests
{
    [Fact]
    public void Machine_and_recovery_unlock_yield_same_master_key()
    {
        var protector = new FakeMachineProtector();
        var (envelope, recoveryKey) = KeyVault.Create(protector);

        var viaMachine = KeyVault.UnlockWithMachine(envelope, protector);
        var viaRecovery = KeyVault.UnlockWithRecoveryKey(envelope, recoveryKey);

        Assert.Equal(32, viaMachine.Length);
        Assert.Equal(viaMachine, viaRecovery);
    }

    [Fact]
    public void Recovery_key_is_human_friendly_and_tolerates_lowercase()
    {
        var protector = new FakeMachineProtector();
        var (envelope, recoveryKey) = KeyVault.Create(protector);
        Assert.Matches("^([A-Z2-7]{4}-)+[A-Z2-7]{1,4}$", recoveryKey);
        Assert.Equal(KeyVault.UnlockWithMachine(envelope, protector), KeyVault.UnlockWithRecoveryKey(envelope, recoveryKey.ToLowerInvariant()));
    }

    [Fact]
    public void Wrong_recovery_key_is_rejected()
    {
        var (envelope, _) = KeyVault.Create(new FakeMachineProtector());
        var (_, other) = KeyVault.Create(new FakeMachineProtector());
        Assert.ThrowsAny<CryptographicException>(() => KeyVault.UnlockWithRecoveryKey(envelope, other));
    }

    [Fact]
    public void Disaster_recovery_rebinds_to_new_machine()
    {
        var oldServer = new FakeMachineProtector();
        var (envelope, recoveryKey) = KeyVault.Create(oldServer);
        var master = KeyVault.UnlockWithMachine(envelope, oldServer);

        // Old server is gone. New server + recovery key:
        var newServer = new FakeMachineProtector();
        var recovered = KeyVault.UnlockWithRecoveryKey(envelope, recoveryKey);
        var rebound = KeyVault.RebindToMachine(envelope, recovered, newServer);

        Assert.Equal(master, KeyVault.UnlockWithMachine(rebound, newServer));
        Assert.ThrowsAny<CryptographicException>(() => KeyVault.UnlockWithMachine(rebound, oldServer));

        // Backups encrypted on the old server are readable on the new one.
        var id = Guid.NewGuid();
        using var oldCipher = new BackupCipher(master, id);
        using var newCipher = new BackupCipher(KeyVault.UnlockWithMachine(rebound, newServer), id);
        Assert.Equal([9, 9, 9], newCipher.DecryptChunk(oldCipher.EncryptChunk([9, 9, 9], 0), 0));
    }
}
