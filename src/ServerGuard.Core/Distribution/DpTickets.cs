using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace ServerGuard.Core.Distribution;

/// <summary>Short-lived permission, signed by HQ, to fetch one file from a branch distribution point:
/// base64url("agentId|sha256|expiresUnix") + "." + base64url(HMAC-SHA256(key, payload)).</summary>
public static class DpTickets
{
    public static string NewKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    public static string Issue(string key, Guid agentId, string sha256, DateTimeOffset expires)
    {
        var payload = Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture,
            $"{agentId:N}|{sha256.ToLowerInvariant()}|{expires.ToUnixTimeSeconds()}"));
        return B64(payload) + "." + B64(Sign(key, payload));
    }

    public static bool Verify(string key, string? ticket, string sha256, DateTimeOffset now)
    {
        if (string.IsNullOrEmpty(ticket) || ticket.Split('.') is not [var p, var s]) return false;
        if (Unb64(p) is not { } payload || Unb64(s) is not { } sig) return false;
        byte[] expected;
        try { expected = Sign(key, payload); }
        catch (FormatException) { return false; }
        if (!CryptographicOperations.FixedTimeEquals(expected, sig)) return false;
        if (Encoding.UTF8.GetString(payload).Split('|') is not [_, var sha, var exp]) return false;
        return string.Equals(sha, sha256, StringComparison.OrdinalIgnoreCase)
            && long.TryParse(exp, NumberStyles.None, CultureInfo.InvariantCulture, out var unix) && now.ToUnixTimeSeconds() <= unix;
    }

    private static byte[] Sign(string key, byte[] payload) => HMACSHA256.HashData(Convert.FromBase64String(key), payload);

    private static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[]? Unb64(string s)
    {
        if (s.Length == 0) return null;
        var t = s.Replace('-', '+').Replace('_', '/');
        t = t.PadRight(t.Length + (4 - t.Length % 4) % 4, '=');
        try { return Convert.FromBase64String(t); }
        catch (FormatException) { return null; }
    }
}
