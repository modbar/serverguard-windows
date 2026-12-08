using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace ServerGuard.Core.Crypto;

/// <summary>Protects a key-encryption key with a machine/OS secret (DPAPI, TPM...). Implemented in Infrastructure.</summary>
public interface IMachineKeyProtector
{
    byte[] Protect(byte[] data);
    byte[] Unprotect(byte[] data);

    /// <summary>Cheap pre-check before trying <see cref="Unprotect"/> on arbitrary data (e.g. the DPAPI blob header).</summary>
    bool MayBeProtected(ReadOnlySpan<byte> data) => true;
}

/// <summary>
/// The persisted vault file. The master key is never stored in clear text; it is wrapped twice:
///  1) by the machine protector (normal day-to-day operation on the server), and
///  2) by a key derived from the offline Recovery Key (disaster recovery on a brand-new server).
/// </summary>
public sealed record KeyEnvelope
{
    public int Version { get; init; } = 1;
    public Guid VaultId { get; init; }
    public DateTimeOffset CreatedUtc { get; init; }
    public required byte[] MachineWrapped { get; init; }
    public required byte[] RecoveryWrapped { get; init; }
    /// <summary>Short fingerprint so an admin can confirm the right recovery key without revealing it.</summary>
    public required string RecoveryKeyFingerprint { get; init; }

    [JsonIgnore] public bool IsValid => Version == 1 && MachineWrapped.Length > 0 && RecoveryWrapped.Length > 0;
}

public sealed record VaultInitResult(KeyEnvelope Envelope, string RecoveryKey);

public static class KeyVault
{
    private const int KeySize = 32;

    /// <summary>
    /// Creates a new vault. The returned <see cref="VaultInitResult.RecoveryKey"/> must be shown ONCE to the admin
    /// (print / store offline). It is the only way to read backups if the server is lost.
    /// </summary>
    public static VaultInitResult Create(IMachineKeyProtector protector, TimeProvider? clock = null)
    {
        var vaultId = Guid.NewGuid();
        var master = RandomNumberGenerator.GetBytes(KeySize);
        var recovery = RandomNumberGenerator.GetBytes(KeySize);
        try
        {
            var envelope = new KeyEnvelope
            {
                VaultId = vaultId,
                CreatedUtc = (clock ?? TimeProvider.System).GetUtcNow(),
                MachineWrapped = protector.Protect(master),
                RecoveryWrapped = Wrap(master, DeriveRecoveryKek(recovery, vaultId), vaultId),
                RecoveryKeyFingerprint = Fingerprint(recovery),
            };
            return new VaultInitResult(envelope, FormatRecoveryKey(recovery));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(master);
            CryptographicOperations.ZeroMemory(recovery);
        }
    }

    public static byte[] UnlockWithMachine(KeyEnvelope envelope, IMachineKeyProtector protector)
    {
        var key = protector.Unprotect(envelope.MachineWrapped);
        if (key.Length != KeySize) throw new CryptographicException("Machine-wrapped key has invalid length.");
        return key;
    }

    public static byte[] UnlockWithRecoveryKey(KeyEnvelope envelope, string recoveryKey)
    {
        var recovery = ParseRecoveryKey(recoveryKey);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(
                    System.Text.Encoding.ASCII.GetBytes(Fingerprint(recovery)),
                    System.Text.Encoding.ASCII.GetBytes(envelope.RecoveryKeyFingerprint)))
                throw new CryptographicException("Recovery key does not belong to this vault.");
            return Unwrap(envelope.RecoveryWrapped, DeriveRecoveryKek(recovery, envelope.VaultId), envelope.VaultId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(recovery);
        }
    }

    /// <summary>Re-wraps the master key for a new machine after disaster recovery.</summary>
    public static KeyEnvelope RebindToMachine(KeyEnvelope envelope, byte[] masterKey, IMachineKeyProtector newProtector) =>
        envelope with { MachineWrapped = newProtector.Protect(masterKey) };

    // Recovery key: 32 random bytes → base32 → groups of 4 (e.g. ABCD-EFGH-...), easy to print and type.
    public static string FormatRecoveryKey(byte[] key)
    {
        var b32 = Security.Base32.Encode(key);
        return string.Join('-', b32.Chunk(4).Select(c => new string(c)));
    }

    public static byte[] ParseRecoveryKey(string text)
    {
        var bytes = Security.Base32.Decode(text.Trim());
        if (bytes.Length != KeySize) throw new FormatException("Recovery key is malformed.");
        return bytes;
    }

    private static byte[] DeriveRecoveryKek(byte[] recovery, Guid vaultId) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, recovery, KeySize, vaultId.ToByteArray(), "serverguard/vault/recovery-kek/v1"u8.ToArray());

    private static string Fingerprint(byte[] recovery) =>
        Convert.ToHexString(SHA256.HashData([.. "serverguard/recovery-fp"u8, .. recovery]))[..16];

    private static byte[] Wrap(byte[] key, byte[] kek, Guid vaultId)
    {
        using var aes = new AesGcm(kek, 16);
        var output = new byte[12 + 16 + key.Length];
        RandomNumberGenerator.Fill(output.AsSpan(0, 12));
        aes.Encrypt(output.AsSpan(0, 12), key, output.AsSpan(28), output.AsSpan(12, 16), vaultId.ToByteArray());
        CryptographicOperations.ZeroMemory(kek);
        return output;
    }

    private static byte[] Unwrap(byte[] wrapped, byte[] kek, Guid vaultId)
    {
        using var aes = new AesGcm(kek, 16);
        var key = new byte[wrapped.Length - 28];
        try
        {
            aes.Decrypt(wrapped.AsSpan(0, 12), wrapped.AsSpan(28), wrapped.AsSpan(12, 16), key, vaultId.ToByteArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
        return key;
    }
}
