namespace ServerGuard.Agent.Distribution;

/// <summary>Stream copy under a speed limit (Mbit/s; 0 = no limit): waits whenever it gets ahead of the allowed rate.</summary>
public static class ThrottledCopy
{
    private const int Chunk = 64 * 1024;

    public static async Task CopyAsync(Stream from, Stream to, int mbit, TimeProvider time, Func<TimeSpan, CancellationToken, Task> delay, CancellationToken ct)
    {
        var buffer = new byte[Chunk];
        var bytesPerSecond = mbit * 125_000d;
        var start = time.GetUtcNow();
        long sent = 0;
        int n;
        while ((n = await from.ReadAsync(buffer, ct)) > 0)
        {
            await to.WriteAsync(buffer.AsMemory(0, n), ct);
            sent += n;
            if (mbit <= 0) continue;
            var wait = start + TimeSpan.FromSeconds(sent / bytesPerSecond) - time.GetUtcNow();
            if (wait > TimeSpan.Zero) await delay(wait, ct);
        }
    }
}
