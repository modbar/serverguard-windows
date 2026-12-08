using System.Security.Cryptography;

namespace ServerGuard.Core.Security;

/// <summary>RFC 6238 TOTP (SHA1, 6 digits, 30s) — compatible with Microsoft/Google Authenticator.</summary>
public static class Totp
{
    private const int Digits = 6;
    private const int StepSeconds = 30;

    public static byte[] GenerateSecret() => RandomNumberGenerator.GetBytes(20);

    public static string Compute(byte[] secret, DateTimeOffset time)
    {
        var counter = time.ToUnixTimeSeconds() / StepSeconds;
        return ComputeForCounter(secret, counter);
    }

    /// <summary>Verifies a code allowing ±<paramref name="window"/> steps of clock drift. Constant-time compare.</summary>
    public static bool Verify(byte[] secret, string code, DateTimeOffset now, int window = 1)
    {
        if (code is not { Length: Digits } || !code.All(char.IsAsciiDigit))
            return false;

        var counter = now.ToUnixTimeSeconds() / StepSeconds;
        var ok = false;
        for (var i = -window; i <= window; i++)
        {
            var expected = ComputeForCounter(secret, counter + i);
            ok |= CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.ASCII.GetBytes(expected),
                System.Text.Encoding.ASCII.GetBytes(code));
        }
        return ok;
    }

    public static string BuildProvisioningUri(byte[] secret, string account, string issuer = "ServerGuard") =>
        $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}" +
        $"?secret={Base32.Encode(secret)}&issuer={Uri.EscapeDataString(issuer)}&digits={Digits}&period={StepSeconds}";

    private static string ComputeForCounter(byte[] secret, long counter)
    {
        Span<byte> msg = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(msg, counter);
        Span<byte> hash = stackalloc byte[20];
        HMACSHA1.HashData(secret, msg, hash);
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        return (binary % 1_000_000).ToString("D6");
    }
}

public static class Base32
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string Encode(ReadOnlySpan<byte> data)
    {
        var sb = new System.Text.StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                sb.Append(Alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }
        if (bits > 0) sb.Append(Alphabet[(buffer << (5 - bits)) & 31]);
        return sb.ToString();
    }

    public static byte[] Decode(string text)
    {
        var clean = text.Replace("-", "").Replace(" ", "").TrimEnd('=').ToUpperInvariant();
        var output = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bits = 0;
        foreach (var c in clean)
        {
            var v = Alphabet.IndexOf(c);
            if (v < 0) throw new FormatException($"Invalid base32 character '{c}'.");
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8)
            {
                output.Add((byte)((buffer >> (bits - 8)) & 0xFF));
                bits -= 8;
            }
        }
        return [.. output];
    }
}
