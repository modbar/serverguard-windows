using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ServerGuard.Core.Crypto;

namespace ServerGuard.Core.Backup;

/// <summary>Branch backup's format. A blob is one file: [len:int32 LE][chunk]… in 4 MB plaintext chunks, each AES-256-GCM through
/// <see cref="BackupCipher"/> bound to the blob's id and position, then an encrypted empty chunk as the end marker (a cut file fails).
/// Blob ids are HMAC-SHA256(setKey, sha256(plaintext)), so the store never sees content hashes.</summary>
public static class BranchBackupFormat
{
    public const int ChunkSize = 4 << 20;
    private const int MaxStoredChunk = ChunkSize + BackupCipher.HeaderSize;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>The exact size <see cref="EncryptAsync"/> writes for a plaintext of this size (needed up front for the PUT).</summary>
    public static long EncryptedLength(long plain) => plain + ((plain + ChunkSize - 1) / ChunkSize + 1) * (4L + BackupCipher.HeaderSize);

    public static string BlobId(byte[] key, string sha256Hex) =>
        Convert.ToHexString(HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(sha256Hex.ToLowerInvariant()))).ToLowerInvariant();

    public static bool IsId(string? id) => id is { Length: 64 } && id.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f') or (>= 'A' and <= 'F'));

    private static Guid CipherId(string id) => new(SHA256.HashData(Encoding.ASCII.GetBytes(id.ToLowerInvariant()))[..16]);

    public static async Task EncryptAsync(Stream plain, Stream output, byte[] key, string id, CancellationToken ct)
    {
        using var cipher = new BackupCipher(key, CipherId(id));
        var buffer = new byte[ChunkSize];
        var len = new byte[4];
        for (long index = 0; ; index++)
        {
            var read = await ReadFullAsync(plain, buffer, ct);
            var chunk = cipher.EncryptChunk(buffer.AsSpan(0, read), index);
            BinaryPrimitives.WriteInt32LittleEndian(len, chunk.Length);
            await output.WriteAsync(len, ct);
            await output.WriteAsync(chunk, ct);
            if (read == 0) return; // the end marker
            if (read < ChunkSize)
            {
                BinaryPrimitives.WriteInt32LittleEndian(len, BackupCipher.HeaderSize);
                var end = cipher.EncryptChunk([], index + 1);
                await output.WriteAsync(len, ct);
                await output.WriteAsync(end, ct);
                return;
            }
        }
    }

    /// <exception cref="BackupTamperedException">Changed, cut, or not this id's.</exception>
    public static async Task DecryptAsync(Stream input, Stream output, byte[] key, string id, CancellationToken ct)
    {
        using var cipher = new BackupCipher(key, CipherId(id));
        var len = new byte[4];
        for (long index = 0; ; index++)
        {
            if (await ReadFullAsync(input, len, ct) != 4) throw new BackupTamperedException($"Chunk {index}: the file ends before its end marker.");
            var n = BinaryPrimitives.ReadInt32LittleEndian(len);
            if (n < BackupCipher.HeaderSize || n > MaxStoredChunk) throw new BackupTamperedException($"Chunk {index}: invalid length.");
            var chunk = new byte[n];
            if (await ReadFullAsync(input, chunk, ct) != n) throw new BackupTamperedException($"Chunk {index}: cut short.");
            var plain = cipher.DecryptChunk(chunk, index);
            if (plain.Length == 0)
            {
                if (await ReadFullAsync(input, len, ct) != 0) throw new BackupTamperedException("Data after the end marker.");
                return;
            }
            await output.WriteAsync(plain, ct);
        }
    }

    public static SnapshotEnvelope SealSnapshot(BackupSnapshot snapshot, byte[] key)
    {
        // Compressed before encryption (ciphertext doesn't compress): paths and folders repeat a lot, so the file list shrinks several times.
        using var plain = new MemoryStream();
        using (var z = new System.IO.Compression.BrotliStream(plain, System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
            JsonSerializer.Serialize(z, snapshot, Json);
        plain.Position = 0;
        using var output = new MemoryStream();
        EncryptAsync(plain, output, key, snapshot.Id.ToString("N") + new string('0', 32), CancellationToken.None).GetAwaiter().GetResult();
        return new(snapshot.Id, [.. snapshot.Items.Select(i => i.BlobId.ToLowerInvariant()).Distinct()], Convert.ToBase64String(output.ToArray()));
    }

    /// <exception cref="BackupTamperedException">Changed, or not the envelope's snapshot.</exception>
    public static BackupSnapshot OpenSnapshot(SnapshotEnvelope envelope, byte[] key)
    {
        byte[] cipher;
        try { cipher = Convert.FromBase64String(envelope.Payload); }
        catch (FormatException) { throw new BackupTamperedException("The snapshot is not valid."); }
        using var output = new MemoryStream();
        DecryptAsync(new MemoryStream(cipher), output, key, envelope.Id.ToString("N") + new string('0', 32), CancellationToken.None).GetAwaiter().GetResult();
        output.Position = 0;
        BackupSnapshot snapshot;
        try
        {
            using var z = new System.IO.Compression.BrotliStream(output, System.IO.Compression.CompressionMode.Decompress);
            snapshot = JsonSerializer.Deserialize<BackupSnapshot>(z, Json) ?? throw new BackupTamperedException("The snapshot is empty.");
        }
        catch (Exception ex) when (ex is InvalidDataException or JsonException) { throw new BackupTamperedException("The snapshot is not valid."); }
        if (snapshot.Id != envelope.Id) throw new BackupTamperedException("The snapshot belongs to another id.");
        return snapshot;
    }

    private static async Task<int> ReadFullAsync(Stream s, byte[] buffer, CancellationToken ct)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var n = await s.ReadAsync(buffer.AsMemory(total), ct);
            if (n == 0) break;
            total += n;
        }
        return total;
    }
}
