using System.Globalization;
using ServerGuard.Core.Distribution;

namespace ServerGuard.Agent.Distribution;

/// <param name="To">Last byte, inclusive.</param>
public sealed record DpResponse(int Status, string? File = null, long From = 0, long? To = null);

/// <summary>What the distribution point answers to one request: GET /sg-dp/content/{sha256} with the X-SG-Ticket header.</summary>
public static class DpRequestHandler
{
    private const string Prefix = "/sg-dp/content/";

    public static DpResponse Decide(string path, string? ticket, string? range, string ticketKey, DpStore store, DateTimeOffset now)
    {
        if (!path.StartsWith(Prefix, StringComparison.Ordinal) || path[Prefix.Length..] is not { } sha || !DpStore.IsSha(sha)) return new(404);
        if (!DpTickets.Verify(ticketKey, ticket, sha, now)) return new(403);
        var file = store.ContentPath(sha);
        if (!File.Exists(file)) return new(404);
        var length = new FileInfo(file).Length;
        if (string.IsNullOrEmpty(range)) return new(200, file, 0, length - 1);
        if (!range.StartsWith("bytes=", StringComparison.Ordinal) || range[6..].Split('-') is not [var a, var b]) return new(416);
        if (!long.TryParse(a, NumberStyles.None, CultureInfo.InvariantCulture, out var from) || from >= length) return new(416);
        long to = length - 1;
        if (b.Length > 0)
        {
            if (!long.TryParse(b, NumberStyles.None, CultureInfo.InvariantCulture, out var end) || end < from) return new(416);
            to = Math.Min(end, length - 1);
        }
        return new(206, file, from, to);
    }
}
