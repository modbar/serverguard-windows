using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using ServerGuard.Core.Backup;

namespace ServerGuard.Agent.Backup;

/// <summary>A set's store over HTTPS: the branch distribution point (its pinned certificate, the ticket header) or HQ (the agent's own
/// connection and credentials). Uploads and downloads keep to the plan's speed (0 = no limit).</summary>
public sealed class HttpBackupStoreClient : IBackupStoreClient, IDisposable
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly HttpClient _http;
    private readonly Func<HttpMethod, string, HttpRequestMessage> _request;
    private readonly int _mbit;

    private HttpBackupStoreClient(HttpClient http, Func<HttpMethod, string, HttpRequestMessage> request, int mbit)
    {
        _http = http;
        _request = request;
        _mbit = mbit;
    }

    public static HttpBackupStoreClient ForDp(BackupStoreRef store, int mbit)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(15),
            SslOptions = { RemoteCertificateValidationCallback = (_, cert, _, _) => Distribution.SourceDownloader.ThumbprintMatches(cert, store.Thumbprint ?? "") },
        };
        var http = new HttpClient(handler) { BaseAddress = new Uri(store.Url), Timeout = Timeout.InfiniteTimeSpan };
        return new(http, (m, path) =>
        {
            var msg = new HttpRequestMessage(m, path);
            msg.Headers.Add("X-SG-Ticket", store.Ticket);
            return msg;
        }, mbit);
    }

    public static HttpBackupStoreClient ForHq(ServerClient client, Guid agentId, string secret, BackupStoreRef store, int mbit)
    {
        var http = client.LongClient(Timeout.InfiniteTimeSpan);
        return new(http, (m, path) => client.AgentMessage(m, store.Url.TrimEnd('/') + "/" + path, agentId, secret), mbit);
    }

    /// <summary>507 → full; 403/404/410 → the store no longer takes this set; 409 is fine (already there, write-once).</summary>
    public static void Check(HttpStatusCode status, string what)
    {
        if ((int)status is >= 200 and < 300 || status == HttpStatusCode.Conflict) return;
        throw status switch
        {
            HttpStatusCode.InsufficientStorage => new BackupStoreFullException($"{what}: the store is out of room."),
            HttpStatusCode.RequestEntityTooLarge => new HttpRequestException($"{what}: too many files for one backup (over 64 MB of file list).", null, status),
            HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.Gone or HttpStatusCode.Unauthorized =>
                new BackupStoreGoneException($"{what}: the store refused this backup ({(int)status}); the server gives a new plan tomorrow."),
            _ => new HttpRequestException($"{what}: {(int)status} {status}", null, status),
        };
    }

    public async Task<bool> HasBlobAsync(string id, CancellationToken ct)
    {
        using var msg = _request(HttpMethod.Head, "blobs/" + id);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == HttpStatusCode.NotFound) return false;
        Check(res.StatusCode, "Checking a file");
        return true;
    }

    public async Task PutBlobAsync(string id, long length, Func<Stream, CancellationToken, Task> write, CancellationToken ct)
    {
        using var msg = _request(HttpMethod.Put, "blobs/" + id);
        msg.Content = new CallbackContent(length, async (s, c) =>
        {
            await using var limited = new ThrottledStream(s, _mbit);
            await write(limited, c);
        });
        using var res = await _http.SendAsync(msg, ct);
        Check(res.StatusCode, "Sending a file");
    }

    public async Task PutSnapshotAsync(SnapshotEnvelope envelope, CancellationToken ct)
    {
        using var msg = _request(HttpMethod.Put, $"snapshots/{envelope.Id:N}");
        msg.Content = SnapshotContent(envelope);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == HttpStatusCode.Conflict) throw new HttpRequestException("The snapshot id is already taken.");
        Check(res.StatusCode, "Sending the snapshot");
    }

    /// <summary>JSON with a Content-Length: JsonContent goes chunked, and the DP's HttpListener refuses a PUT without a length (411).</summary>
    public static HttpContent SnapshotContent(SnapshotEnvelope envelope) => new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(envelope, Json))
    {
        Headers = { ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json") },
    };

    private sealed record Listed(Guid Id, DateTimeOffset Received);

    public async Task<IReadOnlyList<(Guid Id, DateTimeOffset Received)>> ListSnapshotsAsync(CancellationToken ct)
    {
        using var msg = _request(HttpMethod.Get, "snapshots");
        using var res = await _http.SendAsync(msg, ct);
        Check(res.StatusCode, "Listing snapshots");
        var list = await res.Content.ReadFromJsonAsync<List<Listed>>(Json, ct) ?? [];
        return [.. list.Select(l => (l.Id, l.Received))];
    }

    public async Task<SnapshotEnvelope?> GetSnapshotAsync(Guid id, CancellationToken ct)
    {
        using var msg = _request(HttpMethod.Get, $"snapshots/{id:N}");
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == HttpStatusCode.NotFound) return null;
        Check(res.StatusCode, "Reading the snapshot");
        return await res.Content.ReadFromJsonAsync<SnapshotEnvelope>(Json, ct);
    }

    public async Task<Stream> GetBlobAsync(string id, CancellationToken ct)
    {
        var msg = _request(HttpMethod.Get, "blobs/" + id);
        var res = await _http.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct);
        try
        {
            if (res.StatusCode == HttpStatusCode.NotFound) throw new IOException("The file is no longer in the backup.");
            Check(res.StatusCode, "Reading a file");
            return new ThrottledStream(await res.Content.ReadAsStreamAsync(ct), _mbit, () => { res.Dispose(); msg.Dispose(); });
        }
        catch
        {
            res.Dispose();
            msg.Dispose();
            throw;
        }
    }

    public void Dispose() => _http.Dispose();

    /// <summary>A request body written by a callback, with its exact length up front.</summary>
    private sealed class CallbackContent(long length, Func<Stream, CancellationToken, Task> write) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => write(stream, CancellationToken.None);
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken ct) => write(stream, ct);
        protected override bool TryComputeLength(out long l) { l = length; return true; }
    }
}

/// <summary>Reads or writes no faster than the limit (Mbit/s; 0 = no limit).</summary>
public sealed class ThrottledStream(Stream inner, int mbit, Action? onDispose = null) : Stream
{
    private readonly DateTimeOffset _start = DateTimeOffset.UtcNow;
    private long _bytes;

    private async ValueTask PaceAsync(int n, CancellationToken ct)
    {
        _bytes += n;
        if (mbit <= 0) return;
        var wait = _start + TimeSpan.FromSeconds(_bytes / (mbit * 125_000d)) - DateTimeOffset.UtcNow;
        if (wait > TimeSpan.Zero) await Task.Delay(wait, ct);
    }

    public override bool CanRead => inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => inner.CanWrite;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => _bytes; set => throw new NotSupportedException(); }
    public override void Flush() => inner.Flush();
    public override Task FlushAsync(CancellationToken ct) => inner.FlushAsync(ct);
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        var n = await inner.ReadAsync(buffer[..Math.Min(buffer.Length, 64 * 1024)], ct);
        await PaceAsync(n, ct);
        return n;
    }
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
    {
        for (var i = 0; i < buffer.Length; i += 64 * 1024)
        {
            var part = buffer.Slice(i, Math.Min(64 * 1024, buffer.Length - i));
            await inner.WriteAsync(part, ct);
            await PaceAsync(part.Length, ct);
        }
    }
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => WriteAsync(buffer.AsMemory(offset, count), ct).AsTask();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && onDispose is not null) { inner.Dispose(); onDispose(); }
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (onDispose is not null) { await inner.DisposeAsync(); onDispose(); }
        GC.SuppressFinalize(this);
    }
}
