using System.Text.Json;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Distribution;

namespace ServerGuard.Agent.Distribution;

/// <summary>A decided request to /sg-dp/backup/{set}/…: Status 200 = go ahead (then <see cref="DpBackupHandler.ServeAsync"/>), else the answer.
/// Kind: blob | snapshot | list.</summary>
public sealed record DpBackupRequest(int Status, Guid Set, string Kind, string? Id, bool Write, string Method = "GET");

/// <summary>The distribution point's branch backup store over HTTP. The PC encrypts everything; the DP only checks tickets
/// (backup:{set}:rw for the owner, :ro for a restore) and keeps ids write-once.</summary>
public static class DpBackupHandler
{
    public const string Prefix = "/sg-dp/backup/";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static DpBackupRequest Parse(string method, string path, string? ticket, string ticketKey, DateTimeOffset now, IReadOnlyCollection<Guid>? sets = null)
    {
        static DpBackupRequest No(int status) => new(status, Guid.Empty, "", null, false);
        if (!path.StartsWith(Prefix, StringComparison.Ordinal)) return No(400);
        var parts = path[Prefix.Length..].Split('/');
        if (parts.Length < 2 || !Guid.TryParseExact(parts[0], "N", out var set)) return No(400);
        string kind;
        string? id = null;
        switch (parts)
        {
            case [_, "blobs", var b] when BranchBackupFormat.IsId(b):
                kind = "blob"; id = b.ToLowerInvariant(); break;
            case [_, "snapshots"]:
                kind = "list"; break;
            case [_, "snapshots", var s] when Guid.TryParseExact(s, "N", out _):
                kind = "snapshot"; id = s.ToLowerInvariant(); break;
            default:
                return No(400);
        }
        var allowed = kind switch { "blob" => ["HEAD", "GET", "PUT"], "snapshot" => ["GET", "PUT"], _ => new[] { "GET" } };
        if (!allowed.Contains(method)) return No(405);
        var write = method == "PUT";
        if (sets is not null && !sets.Contains(set)) return No(403);
        var rw = DpTickets.Verify(ticketKey, ticket, BranchBackupRules.Scope(set, write: true), now);
        var ro = !rw && DpTickets.Verify(ticketKey, ticket, BranchBackupRules.Scope(set, write: false), now);
        if (!rw && (!ro || write)) return No(403);
        return new(200, set, kind, id, write, method);
    }

    /// <summary>Does what <paramref name="r"/> says. Writes the body only for a 200 with content (GET); returns the status.</summary>
    public static async Task<int> ServeAsync(DpBackupRequest r, Stream body, long length, BranchBackupStore store, Stream response, CancellationToken ct)
    {
        if (r.Status != 200) return r.Status;
        switch (r.Kind, r.Method)
        {
            case ("blob", "HEAD"):
                return store.HasBlob(r.Set, r.Id!) ? 200 : 404;
            case ("blob", "GET"):
                await using (var s = store.OpenBlob(r.Set, r.Id!))
                {
                    if (s is null) return 404;
                    await s.CopyToAsync(response, 1 << 20, ct);
                    return 200;
                }
            case ("blob", "PUT"):
                return (int)await store.PutBlobAsync(r.Set, r.Id!, body, length, ct);
            case ("list", _):
                await JsonSerializer.SerializeAsync(response, store.Snapshots(r.Set).Select(s => new { s.Id, s.Received, s.Bytes }), Json, ct);
                return 200;
            case ("snapshot", "GET"):
                await using (var s = store.OpenSnapshot(r.Set, Guid.ParseExact(r.Id!, "N")))
                {
                    if (s is null) return 404;
                    await s.CopyToAsync(response, ct);
                    return 200;
                }
            case ("snapshot", "PUT"):
                return (int)await store.PutSnapshotAsync(r.Set, Guid.ParseExact(r.Id!, "N"), new LimitedBody(body, BranchBackupRules.MaxSnapshotBytes + 1L), ct);
            default:
                return 405;
        }
    }

    /// <summary>The store stops at its snapshot cap (413); this keeps a body that lies about its length from going past it.</summary>
    private sealed class LimitedBody(Stream inner, long max) : Stream
    {
        private long _read;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _read; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => Count(inner.Read(buffer, offset, count));
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => Count(await inner.ReadAsync(buffer, ct));
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
        private int Count(int n) => (_read += n) > max ? throw new IOException("The snapshot is too large.") : n;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
