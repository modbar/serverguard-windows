using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace ServerGuard.Core.Crypto;

/// <summary>
/// Authenticated encryption for backup chunks (AES-256-GCM).
/// Chunk layout: [version:1][nonce:12][tag:16][ciphertext:N].
/// The AAD binds each chunk to its backup id and position, so chunks cannot be
/// swapped, reordered or moved between backups without detection.
/// </summary>
public sealed class BackupCipher : IDisposable
{
    public const byte FormatVersion = 1;
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int HeaderSize = 1 + NonceSize + TagSize;

    private readonly AesGcm _aes;
    private readonly Guid _backupId;

    /// <param name="masterKey">32-byte vault master key.</param>
    /// <param name="backupId">Unique id of the backup set — a distinct data key is derived per backup.</param>
    public BackupCipher(ReadOnlySpan<byte> masterKey, Guid backupId)
    {
        if (masterKey.Length != 32) throw new ArgumentException("Master key must be 32 bytes.", nameof(masterKey));
        _backupId = backupId;
        Span<byte> dataKey = stackalloc byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, dataKey, backupId.ToByteArray(), "serverguard/backup/data-key/v1"u8);
        _aes = new AesGcm(dataKey, TagSize);
        CryptographicOperations.ZeroMemory(dataKey);
    }

    public byte[] EncryptChunk(ReadOnlySpan<byte> plaintext, long chunkIndex)
    {
        var output = new byte[HeaderSize + plaintext.Length];
        output[0] = FormatVersion;
        var nonce = output.AsSpan(1, NonceSize);
        var tag = output.AsSpan(1 + NonceSize, TagSize);
        RandomNumberGenerator.Fill(nonce);
        _aes.Encrypt(nonce, plaintext, output.AsSpan(HeaderSize), tag, BuildAad(chunkIndex));
        return output;
    }

    /// <exception cref="BackupTamperedException">Chunk was modified, corrupted, or belongs to another backup/position.</exception>
    public byte[] DecryptChunk(ReadOnlySpan<byte> chunk, long chunkIndex)
    {
        if (chunk.Length < HeaderSize || chunk[0] != FormatVersion)
            throw new BackupTamperedException($"Chunk {chunkIndex}: invalid header.");
        var plaintext = new byte[chunk.Length - HeaderSize];
        try
        {
            _aes.Decrypt(chunk.Slice(1, NonceSize), chunk[HeaderSize..], chunk.Slice(1 + NonceSize, TagSize), plaintext, BuildAad(chunkIndex));
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new BackupTamperedException($"Chunk {chunkIndex}: integrity check failed (tampered, corrupted or wrong key).");
        }
        return plaintext;
    }

    private byte[] BuildAad(long chunkIndex)
    {
        var aad = new byte[16 + 8 + 8];
        _backupId.TryWriteBytes(aad);
        BinaryPrimitives.WriteInt64BigEndian(aad.AsSpan(16), chunkIndex);
        Encoding.ASCII.GetBytes("SGBAK-v1", aad.AsSpan(24));
        return aad;
    }

    public void Dispose() => _aes.Dispose();
}

public sealed class BackupTamperedException(string message) : CryptographicException(message);
