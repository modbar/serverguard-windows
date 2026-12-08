using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ServerGuard.Core.Crypto;

namespace ServerGuard.Platform.Standby;

/// <summary>
/// Moves the secrets inside the data folder to the standby. They are protected with this machine's key (DPAPI), which
/// the other server cannot read, so before sending every protected value in the JSON files is decrypted and sealed again
/// with a key derived from the shared standby key; the standby seals each one with its own machine key on arrival.
/// Covers notification passwords, cloud and Microsoft 365 tokens, the backup vault key, the agent enrollment key, etc.
/// </summary>
public static class SecretTransfer
{
    public const string Prefix = "sg-transfer:v1:";
    private const int MinBase64Length = 40; // a DPAPI blob is never shorter than this

    private static byte[] Key(string sharedKey) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(sharedKey), 32, info: "ServerGuard.Standby.Secrets.v1"u8.ToArray());

    /// <summary>Primary: machine-protected values → transfer envelopes. Returns the new zip and how many values were moved.</summary>
    public static (byte[] Zip, int Count) Wrap(byte[] zip, IMachineKeyProtector local, string sharedKey)
    {
        var key = Key(sharedKey);
        return Rewrite(zip, s =>
        {
            if (s.Length < MinBase64Length || s.StartsWith(Prefix, StringComparison.Ordinal)) return null;
            var buffer = new byte[s.Length * 3 / 4 + 3];
            if (!Convert.TryFromBase64String(s, buffer, out var n) || !local.MayBeProtected(buffer.AsSpan(0, n))) return null;
            byte[] plain;
            try { plain = local.Unprotect(buffer[..n]); }
            catch (CryptographicException) { return null; } // not ours (another key, or just base64 data)
            try { return Prefix + Convert.ToBase64String(Seal(plain, key)); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        });
    }

    /// <summary>Standby: transfer envelopes → values protected with this machine's key.</summary>
    public static (byte[] Zip, int Count) Unwrap(byte[] zip, IMachineKeyProtector local, string sharedKey)
    {
        var key = Key(sharedKey);
        return Rewrite(zip, s =>
        {
            if (!s.StartsWith(Prefix, StringComparison.Ordinal)) return null;
            var plain = Open(Convert.FromBase64String(s[Prefix.Length..]), key);
            try { return Convert.ToBase64String(local.Protect(plain)); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        });
    }

    /// <summary>Rewrites the string values of every .json entry; entries without a change are copied byte for byte.</summary>
    private static (byte[] Zip, int Count) Rewrite(byte[] zip, Func<string, string?> change)
    {
        var count = 0;
        using var input = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read);
        using var ms = new MemoryStream();
        using (var output = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var e in input.Entries)
            {
                byte[] data;
                using (var s = e.Open())
                using (var buf = new MemoryStream())
                {
                    s.CopyTo(buf);
                    data = buf.ToArray();
                }
                if (e.FullName.EndsWith(".json", StringComparison.OrdinalIgnoreCase) && TryRewriteJson(data, change, out var updated, out var n))
                {
                    data = updated;
                    count += n;
                }
                var o = output.CreateEntry(e.FullName, CompressionLevel.Optimal);
                o.LastWriteTime = e.LastWriteTime;
                using var w = o.Open();
                w.Write(data);
            }
        }
        return (ms.ToArray(), count);
    }

    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public static bool TryRewriteJson(byte[] json, Func<string, string?> change, out byte[] updated, out int count)
    {
        updated = json;
        count = 0;
        JsonNode? root;
        try { root = JsonNode.Parse(json); }
        catch (JsonException) { return false; }
        if (root is null) return false;
        var n = 0;
        var replaced = Walk(root, change, ref n);
        if (replaced is not null) root = replaced;
        if (n == 0) return false;
        updated = JsonSerializer.SerializeToUtf8Bytes(root, Indented);
        count = n;
        return true;
    }

    /// <summary>Returns a replacement for <paramref name="node"/> when it is a changed string value itself.</summary>
    private static JsonNode? Walk(JsonNode node, Func<string, string?> change, ref int count)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var key in obj.Select(p => p.Key).ToList())
                    if (obj[key] is { } child && Walk(child, change, ref count) is { } r) obj[key] = r;
                return null;
            case JsonArray arr:
                for (var i = 0; i < arr.Count; i++)
                    if (arr[i] is { } child && Walk(child, change, ref count) is { } r) arr[i] = r;
                return null;
            case JsonValue v when v.TryGetValue<string>(out var s) && change(s) is { } c:
                count++;
                return JsonValue.Create(c);
            default:
                return null;
        }
    }

    private static byte[] Seal(byte[] plain, byte[] key)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plain.Length];
        using (var aes = new AesGcm(key, 16)) aes.Encrypt(nonce, plain, cipher, tag);
        return [.. nonce, .. tag, .. cipher];
    }

    private static byte[] Open(byte[] sealedValue, byte[] key)
    {
        if (sealedValue.Length < 28) throw new ArgumentException("Damaged secret in the standby package.");
        var plain = new byte[sealedValue.Length - 28];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(sealedValue.AsSpan(0, 12), sealedValue.AsSpan(28), sealedValue.AsSpan(12, 16), plain);
        }
        catch (AuthenticationTagMismatchException) { throw new UnauthorizedAccessException("A secret in the standby package does not match the shared key."); }
        return plain;
    }
}
