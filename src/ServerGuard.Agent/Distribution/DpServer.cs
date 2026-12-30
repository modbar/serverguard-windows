using System.Globalization;
using System.Net;
using ServerGuard.Core.Distribution;

namespace ServerGuard.Agent.Distribution;

/// <summary>The distribution point's file server (http.sys via HttpListener): at most 4 transfers at once, the rest get 503 so the
/// branch PC asks again later.</summary>
public sealed class DpServer(Func<DpAgentSettings?> settings, DpStore store, TimeProvider clock, Func<Stream, Stream, CancellationToken, Task>? copy = null,
    Func<Core.Backup.BranchBackupStore?>? backup = null) : IDisposable
{
    private readonly SemaphoreSlim _slots = new(DpRules.MaxTransfers, DpRules.MaxTransfers);
    private HttpListener? _listener;
    private CancellationTokenSource? _cts;

    public bool IsRunning => _listener?.IsListening == true;
    public string? Prefix { get; private set; }

    public void Start(string prefix)
    {
        if (IsRunning && Prefix == prefix) return;
        Stop();
        var l = new HttpListener();
        l.Prefixes.Add(prefix);
        l.Start();
        _listener = l;
        Prefix = prefix;
        _cts = new CancellationTokenSource();
        _ = AcceptLoopAsync(l, _cts.Token);
    }

    public void Stop()
    {
        _cts?.Cancel();
        try { _listener?.Close(); } catch (ObjectDisposedException) { }
        _listener = null;
        Prefix = null;
    }

    private async Task AcceptLoopAsync(HttpListener l, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try { ctx = await l.GetContextAsync(); }
            catch (Exception ex) when (ex is HttpListenerException or ObjectDisposedException or InvalidOperationException) { return; }
            _ = HandleAsync(ctx, ct);
        }
    }

    private async Task HandleAsync(HttpListenerContext ctx, CancellationToken ct)
    {
        var res = ctx.Response;
        try
        {
            var path = ctx.Request.Url?.AbsolutePath ?? "";
            var isBackup = path.StartsWith(DpBackupHandler.Prefix, StringComparison.Ordinal);
            if ((ctx.Request.HttpMethod != "GET" && !isBackup) || settings() is not { } s) { res.StatusCode = 404; return; }
            if (!await _slots.WaitAsync(0, ct)) { res.StatusCode = 503; res.Headers["Retry-After"] = "60"; return; }
            try
            {
                if (isBackup)
                {
                    var r = DpBackupHandler.Parse(ctx.Request.HttpMethod, path, ctx.Request.Headers["X-SG-Ticket"], s.TicketKey, clock.GetUtcNow(), s.BackupSets ?? []);
                    if (r.Status != 200 || backup?.Invoke() is not { } bs) { res.StatusCode = r.Status != 200 ? r.Status : 404; return; }
                    if (r.Write && ctx.Request.ContentLength64 < 0) { res.StatusCode = 411; return; }
                    res.StatusCode = 200; // a GET writes its body with 200; any other answer is set before anything is written
                    var status = await DpBackupHandler.ServeAsync(r, ctx.Request.InputStream, ctx.Request.ContentLength64, bs, res.OutputStream, ct);
                    if (status != 200 || r.Method != "GET") res.StatusCode = status;
                    return;
                }
                var d = DpRequestHandler.Decide(ctx.Request.Url?.AbsolutePath ?? "", ctx.Request.Headers["X-SG-Ticket"], ctx.Request.Headers["Range"],
                    s.TicketKey, store, clock.GetUtcNow());
                res.StatusCode = d.Status;
                if (d.File is null) return;
                var length = d.To!.Value - d.From + 1;
                await using var fs = new FileStream(d.File, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20, useAsync: true);
                if (d.Status == 206) res.Headers["Content-Range"] = string.Create(CultureInfo.InvariantCulture, $"bytes {d.From}-{d.To}/{fs.Length}");
                res.ContentType = "application/octet-stream";
                res.ContentLength64 = length;
                fs.Seek(d.From, SeekOrigin.Begin);
                await using var section = new LimitedStream(fs, length);
                await (copy ?? ((f, t, c) => f.CopyToAsync(t, 1 << 20, c)))(section, res.OutputStream, ct);
            }
            finally { _slots.Release(); }
        }
        catch (Exception ex) when (ex is HttpListenerException or IOException or ObjectDisposedException or OperationCanceledException or UnauthorizedAccessException)
        {
            // client went away, file deleted by a sync pass, or server stopping
        }
        finally
        {
            try { res.Close(); } catch (Exception ex) when (ex is HttpListenerException or ObjectDisposedException or InvalidOperationException) { }
        }
    }

    public void Dispose()
    {
        Stop();
        _slots.Dispose();
        _cts?.Dispose();
    }

    /// <summary>Reads at most <c>length</c> bytes of the inner stream.</summary>
    private sealed class LimitedStream(Stream inner, long length) : Stream
    {
        private readonly long _length = length;
        private long _left = length;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _length;
        public override long Position { get => _length - _left; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer)
        {
            if (_left <= 0) return 0;
            var n = inner.Read(buffer[..(int)Math.Min(buffer.Length, _left)]);
            _left -= n;
            return n;
        }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (_left <= 0) return 0;
            var n = await inner.ReadAsync(buffer[..(int)Math.Min(buffer.Length, _left)], ct);
            _left -= n;
            return n;
        }
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
