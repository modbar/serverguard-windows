using System.Buffers.Binary;
using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ServerGuard.Core.Crypto;

namespace ServerGuard.Core.Backup;

/// <summary>
/// The .sgbak format. Only ServerGuard (vault master key, or the offline Recovery Key) can read it:
/// <code>
///   "SGBAK\x01\r\n" | int32 headerLen | header JSON (authenticated via manifest)
///   { int32 len | AES-256-GCM chunk #i } ...   (tar -> brotli -> 4 MiB chunks, AAD = backupId + index)
///   int32 len | encrypted manifest (index -1) | int64 manifestOffset | "SGEND\x01\r\n"
/// </code>
/// Any modified, removed, reordered, truncated or foreign chunk fails verification.
/// </summary>
public static class SgArchive
{
    public const int Format = 1;
    public const string Extension = ".sgbak";
    public const int ChunkSize = 4 * 1024 * 1024;
    internal const long ManifestIndex = -1;
    internal static ReadOnlySpan<byte> Magic => "SGBAK\x01\r\n"u8;
    internal static ReadOnlySpan<byte> EndMagic => "SGEND\x01\r\n"u8;
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static ArchiveHeader ReadHeader(Stream s)
    {
        s.Position = 0;
        Span<byte> magic = stackalloc byte[8];
        s.ReadExactly(magic);
        if (!magic.SequenceEqual(Magic)) throw new ArchiveCorruptException("Not a ServerGuard archive.");
        var bytes = ReadHeaderBytes(s);
        try { return JsonSerializer.Deserialize<ArchiveHeader>(bytes, Json) ?? throw new ArchiveCorruptException("Empty header."); }
        catch (JsonException) { throw new ArchiveCorruptException("Archive header is damaged."); }
    }

    private static byte[] ReadHeaderBytes(Stream s)
    {
        Span<byte> len = stackalloc byte[4];
        s.ReadExactly(len);
        var n = BinaryPrimitives.ReadInt32LittleEndian(len);
        if (n is <= 0 or > 64 * 1024) throw new ArchiveCorruptException("Invalid header length.");
        var bytes = new byte[n];
        s.ReadExactly(bytes);
        return bytes;
    }

    /// <summary>Decrypts and authenticates the manifest (fast: does not read the data chunks).</summary>
    public static ArchiveManifest ReadManifest(Stream s, ReadOnlySpan<byte> masterKey) => Open(s, masterKey).Manifest;

    internal sealed record Opened(ArchiveHeader Header, ArchiveManifest Manifest, long DataStart, long ManifestOffset);

    internal static Opened Open(Stream s, ReadOnlySpan<byte> masterKey)
    {
        var header = ReadHeader(s);
        s.Position = 8;
        var headerBytes = ReadHeaderBytes(s);
        var dataStart = s.Position;
        if (header.Format != Format) throw new ArchiveCorruptException($"Unsupported archive format {header.Format}.");
        if (s.Length < dataStart + 16) throw new ArchiveCorruptException("Archive is truncated.");

        Span<byte> trailer = stackalloc byte[16];
        s.Position = s.Length - 16;
        s.ReadExactly(trailer);
        if (!trailer[8..].SequenceEqual(EndMagic)) throw new ArchiveCorruptException("Archive is truncated or incomplete.");
        var manifestOffset = BinaryPrimitives.ReadInt64LittleEndian(trailer);
        if (manifestOffset < dataStart || manifestOffset > s.Length - 20) throw new ArchiveCorruptException("Invalid manifest offset.");

        s.Position = manifestOffset;
        var chunk = ReadChunk(s) ?? throw new ArchiveCorruptException("Manifest missing.");
        using var cipher = new BackupCipher(masterKey, header.BackupId);
        byte[] plain;
        try { plain = cipher.DecryptChunk(chunk, ManifestIndex); }
        catch (BackupTamperedException) { throw new ArchiveCorruptException("Manifest failed authentication (tampered archive, or a different encryption key)."); }
        var manifest = JsonSerializer.Deserialize<ArchiveManifest>(plain, Json) ?? throw new ArchiveCorruptException("Empty manifest.");
        if (manifest.BackupId != header.BackupId || manifest.HeaderSha256 != Convert.ToHexString(SHA256.HashData(headerBytes)))
            throw new ArchiveCorruptException("Header does not match the manifest (tampered archive).");
        return new Opened(header, manifest, dataStart, manifestOffset);
    }

    internal static byte[]? ReadChunk(Stream s)
    {
        Span<byte> len = stackalloc byte[4];
        var read = s.ReadAtLeast(len, 4, throwOnEndOfStream: false);
        if (read == 0) return null;
        if (read < 4) throw new ArchiveCorruptException("Truncated chunk header.");
        var n = BinaryPrimitives.ReadInt32LittleEndian(len);
        if (n < BackupCipher.HeaderSize || n > ChunkSize + 1024 * 1024) throw new ArchiveCorruptException("Invalid chunk length.");
        var buf = new byte[n];
        s.ReadExactly(buf);
        return buf;
    }

    /// <summary>Full verification: decrypts every chunk, decompresses and re-hashes every file.</summary>
    public static async Task<ArchiveVerification> VerifyAsync(Stream s, byte[] masterKey, CancellationToken ct = default)
    {
        try
        {
            var r = await ProcessAsync(s, masterKey, null, ct);
            return new ArchiveVerification(true, r.FilesRestored, r.BytesRestored, null);
        }
        catch (Exception ex) when (ex is ArchiveCorruptException or BackupTamperedException or InvalidDataException or EndOfStreamException
                                       or FormatException or JsonException)
        {
            return new ArchiveVerification(false, 0, 0, ex.Message);
        }
    }

    /// <summary>Restores files (optionally only those whose archive path starts with <paramref name="prefix"/>) under <paramref name="destination"/>.</summary>
    /// <param name="stripPrefix">Write files relative to <paramref name="prefix"/> (e.g. "systemstate/" straight into X:\WindowsImageBackup\HOST).</param>
    public static Task<RestoreResult> ExtractAsync(Stream s, byte[] masterKey, string destination, string? prefix = null, CancellationToken ct = default,
        bool stripPrefix = false) =>
        ExtractUnderAsync(s, masterKey, Path.GetFullPath(destination), prefix, ct, stripPrefix && prefix is { Length: > 0 });

    private static Task<RestoreResult> ExtractUnderAsync(Stream s, byte[] masterKey, string destination, string? prefix, CancellationToken ct, bool stripPrefix) =>
        ProcessAsync(s, masterKey, name => prefix is null || name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? SafeCombine(destination, stripPrefix ? name[prefix!.Length..] : name) : null, ct, throwOnWrite: true);

    /// <summary>
    /// Restores only the archive paths in <paramref name="targets"/>, each to its own full path (used to put files back in
    /// place). A target that cannot be written is listed in the errors and the rest go on; damage to the archive still throws.
    /// </summary>
    public static Task<RestoreResult> ExtractSelectedAsync(Stream s, byte[] masterKey, IReadOnlyDictionary<string, string> targets, CancellationToken ct = default) =>
        ProcessAsync(s, masterKey, name => targets.TryGetValue(name, out var t) ? Path.GetFullPath(t) : null, ct, throwOnWrite: false);

    /// <param name="select">The file to write an archive path to, or null to skip it; no selector = verify only (count every file).</param>
    private static async Task<RestoreResult> ProcessAsync(Stream s, byte[] masterKey, Func<string, string?>? select, CancellationToken ct, bool throwOnWrite = true)
    {
        var opened = Open(s, masterKey);
        var expected = opened.Manifest.Entries.ToDictionary(e => e.Path, StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var errors = new List<string>();
        var files = 0;
        long bytes = 0;

        s.Position = opened.DataStart;
        using var cipher = new BackupCipher(masterKey, opened.Header.BackupId);
        await using var chunks = new ChunkDecryptingStream(s, cipher, opened.ManifestOffset);
        await using var brotli = new BrotliStream(chunks, CompressionMode.Decompress);
        await using var tar = new TarReader(brotli);

        while (await tar.GetNextEntryAsync(copyData: false, ct) is { } entry)
        {
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile)) continue;
            if (!expected.TryGetValue(entry.Name, out var meta) || !seen.Add(entry.Name))
                throw new ArchiveCorruptException($"Unexpected entry '{entry.Name}'.");

            var target = select?.Invoke(entry.Name);
            var wanted = target is not null;
            string? temp = null;
            Stream sink = Stream.Null;
            if (wanted)
            {
                try
                {
                    System.IO.Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                    temp = target + ".sgtmp";
                    sink = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true);
                }
                catch (Exception ex) when (!throwOnWrite && ex is IOException or UnauthorizedAccessException)
                {
                    errors.Add($"{target}: {ex.Message}");
                    (wanted, temp) = (false, null); // still read it through: the archive is checked as a whole
                }
            }

            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long size = 0;
            await using (sink)
            {
                if (entry.DataStream is { } data)
                {
                    var buffer = new byte[1 << 16];
                    int n;
                    while ((n = await data.ReadAsync(buffer, ct)) > 0)
                    {
                        hash.AppendData(buffer, 0, n);
                        await sink.WriteAsync(buffer.AsMemory(0, n), ct);
                        size += n;
                    }
                }
            }
            var sha = Convert.ToHexString(hash.GetHashAndReset());
            if (sha != meta.Sha256 || size != meta.Size)
            {
                if (temp is not null) File.Delete(temp);
                throw new ArchiveCorruptException($"File '{entry.Name}' does not match its recorded hash.");
            }
            if (wanted)
            {
                try
                {
                    File.Move(temp!, target!, overwrite: true);
                    File.SetLastWriteTimeUtc(target!, meta.Modified.UtcDateTime);
                    files++;
                    bytes += size;
                }
                catch (Exception ex) when (!throwOnWrite && ex is IOException or UnauthorizedAccessException)
                {
                    errors.Add($"{target}: {ex.Message}");
                    try { File.Delete(temp!); } catch (IOException) { }
                }
            }
            else if (select is null)
            {
                files++;
                bytes += size;
            }
        }

        if (seen.Count != expected.Count)
            throw new ArchiveCorruptException($"Archive is missing {expected.Count - seen.Count} file(s) listed in the manifest.");
        chunks.EnsureComplete(opened.Manifest.ChunkCount);
        return new RestoreResult(files, bytes, errors);
    }

    /// <summary>Joins an archive path to the restore folder and refuses anything that would escape it ("../", rooted paths).</summary>
    public static string SafeCombine(string root, string archivePath)
    {
        var rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var relative = archivePath.Replace('/', Path.DirectorySeparatorChar).TrimStart(Path.DirectorySeparatorChar);
        if (Path.IsPathRooted(relative) || relative.Contains(':')) throw new ArchiveCorruptException($"Unsafe path '{archivePath}'.");
        var full = Path.GetFullPath(Path.Combine(rootFull, relative));
        if (!full.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase)) throw new ArchiveCorruptException($"Unsafe path '{archivePath}'.");
        return full;
    }
}

/// <summary>Builds an archive. Call <see cref="CompleteAsync"/> to seal it; an unsealed archive is unreadable by design.</summary>
public sealed class ArchiveWriter : IAsyncDisposable
{
    private readonly Stream _output;
    private readonly BackupCipher _cipher;
    private readonly ArchiveHeader _header;
    private readonly string _headerSha;
    private readonly ChunkEncryptingStream _chunks;
    private readonly BrotliStream _brotli;
    private readonly TarWriter _tar;
    private readonly List<ArchiveEntry> _entries = [];
    private readonly List<string> _warnings = [];
    private readonly HashSet<string> _names = new(StringComparer.OrdinalIgnoreCase);
    private bool _completed;

    public ArchiveHeader Header => _header;
    public IReadOnlyList<ArchiveEntry> Entries => _entries;
    public IReadOnlyList<string> Warnings => _warnings;
    public long TotalBytes { get; private set; }

    public ArchiveWriter(Stream output, ReadOnlySpan<byte> masterKey, ArchiveHeader header)
    {
        _output = output;
        _header = header with { Format = SgArchive.Format };
        _cipher = new BackupCipher(masterKey, header.BackupId);
        var headerBytes = JsonSerializer.SerializeToUtf8Bytes(_header, SgArchive.Json);
        _headerSha = Convert.ToHexString(SHA256.HashData(headerBytes));

        output.Write(SgArchive.Magic);
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(len, headerBytes.Length);
        output.Write(len);
        output.Write(headerBytes);

        _chunks = new ChunkEncryptingStream(output, _cipher);
        _brotli = new BrotliStream(_chunks, CompressionLevel.Fastest, leaveOpen: true);
        _tar = new TarWriter(_brotli, TarEntryFormat.Pax, leaveOpen: true);
    }

    public void AddWarning(string warning) => _warnings.Add(warning);

    /// <summary>Adds a file. Reads with sharing so live files can be copied; the size is fixed when the read starts.</summary>
    public async Task AddFileAsync(string sourcePath, string archivePath, CancellationToken ct = default)
    {
        archivePath = Normalize(archivePath);
        await using var fs = new FileStream(sourcePath, new FileStreamOptions
        {
            Mode = FileMode.Open, Access = FileAccess.Read, Share = FileShare.ReadWrite | FileShare.Delete,
            Options = FileOptions.SequentialScan | FileOptions.Asynchronous, BufferSize = 1 << 16,
        });
        await AddStreamAsync(fs, fs.Length, archivePath, File.GetLastWriteTimeUtc(sourcePath), ct);
    }

    public Task AddBytesAsync(string archivePath, byte[] data, CancellationToken ct = default) =>
        AddStreamAsync(new MemoryStream(data, writable: false), data.Length, Normalize(archivePath), DateTime.UtcNow, ct);

    private async Task AddStreamAsync(Stream source, long length, string archivePath, DateTime modifiedUtc, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_completed, this);
        if (!_names.Add(archivePath)) throw new InvalidOperationException($"Duplicate archive path '{archivePath}'.");
        var hashing = new FixedLengthHashingStream(source, length);
        var entry = new PaxTarEntry(TarEntryType.RegularFile, archivePath) { DataStream = hashing, ModificationTime = modifiedUtc };
        await _tar.WriteEntryAsync(entry, ct);
        if (hashing.SourceChanged) _warnings.Add($"{archivePath}: file changed size while being read (copied {length} bytes).");
        _entries.Add(new ArchiveEntry(archivePath, length, hashing.HashHex(), new DateTimeOffset(modifiedUtc, TimeSpan.Zero)));
        TotalBytes += length;
    }

    private static string Normalize(string p)
    {
        p = p.Replace('\\', '/').TrimStart('/');
        if (p.Length == 0 || p.Split('/').Any(seg => seg is "" or "." or ".."))
            throw new ArgumentException($"Invalid archive path '{p}'.");
        return p;
    }

    public async Task<ArchiveManifest> CompleteAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_completed, this);
        _completed = true;
        await _tar.DisposeAsync();
        await _brotli.DisposeAsync();
        await _chunks.FlushFinalAsync(ct);

        var manifest = new ArchiveManifest(_header.BackupId, _headerSha, _chunks.ChunkCount, _chunks.PlainBytes, TotalBytes,
            _entries, _warnings, DateTimeOffset.UtcNow);
        var enc = _cipher.EncryptChunk(JsonSerializer.SerializeToUtf8Bytes(manifest, SgArchive.Json), SgArchive.ManifestIndex);
        var offset = _output.Position;
        var buf = new byte[4 + enc.Length + 16];
        BinaryPrimitives.WriteInt32LittleEndian(buf, enc.Length);
        enc.CopyTo(buf, 4);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(4 + enc.Length), offset);
        SgArchive.EndMagic.CopyTo(buf.AsSpan(4 + enc.Length + 8));
        await _output.WriteAsync(buf, ct);
        await _output.FlushAsync(ct);
        return manifest;
    }

    public async ValueTask DisposeAsync()
    {
        if (!_completed)
        {
            _completed = true;
            await _tar.DisposeAsync();
            await _brotli.DisposeAsync();
        }
        _cipher.Dispose();
    }
}

/// <summary>Buffers plaintext and writes it as length-prefixed encrypted chunks.</summary>
internal sealed class ChunkEncryptingStream(Stream output, BackupCipher cipher) : Stream
{
    private readonly byte[] _buffer = new byte[SgArchive.ChunkSize];
    private int _filled;

    public long ChunkCount { get; private set; }
    public long PlainBytes { get; private set; }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> data)
    {
        while (data.Length > 0)
        {
            var n = Math.Min(data.Length, _buffer.Length - _filled);
            data[..n].CopyTo(_buffer.AsSpan(_filled));
            _filled += n;
            data = data[n..];
            if (_filled == _buffer.Length) EmitChunk();
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
    {
        Write(buffer.AsSpan(offset, count));
        return Task.CompletedTask;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
    {
        Write(data.Span);
        return ValueTask.CompletedTask;
    }

    private void EmitChunk()
    {
        var enc = cipher.EncryptChunk(_buffer.AsSpan(0, _filled), ChunkCount);
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(len, enc.Length);
        output.Write(len);
        output.Write(enc);
        PlainBytes += _filled;
        ChunkCount++;
        _filled = 0;
    }

    public async Task FlushFinalAsync(CancellationToken ct)
    {
        if (_filled > 0) EmitChunk();
        await output.FlushAsync(ct);
    }

    public override void Flush() { }
    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => PlainBytes + _filled; set => throw new NotSupportedException(); }
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>Reads encrypted chunks back in order, failing on any gap, reorder, tamper or truncation.</summary>
internal sealed class ChunkDecryptingStream(Stream input, BackupCipher cipher, long endOffset) : Stream
{
    private byte[] _current = [];
    private int _pos;
    private long _index;

    public void EnsureComplete(long expectedChunks)
    {
        // Drain anything the decompressor did not need (should be nothing), then compare counts.
        while (input.Position < endOffset) _ = NextChunk();
        if (_index != expectedChunks)
            throw new ArchiveCorruptException($"Archive has {_index} data chunks but the manifest lists {expectedChunks}.");
    }

    private bool NextChunk()
    {
        if (input.Position >= endOffset) return false;
        var chunk = SgArchive.ReadChunk(input) ?? throw new ArchiveCorruptException("Unexpected end of data.");
        if (input.Position > endOffset) throw new ArchiveCorruptException("Chunk overlaps the manifest.");
        _current = cipher.DecryptChunk(chunk, _index++);
        _pos = 0;
        return true;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        while (_pos >= _current.Length)
            if (!NextChunk()) return 0;
        var n = Math.Min(buffer.Length, _current.Length - _pos);
        _current.AsSpan(_pos, n).CopyTo(buffer);
        _pos += n;
        return n;
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => ValueTask.FromResult(Read(buffer.Span));

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) =>
        Task.FromResult(Read(buffer.AsSpan(offset, count)));

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>
/// Exposes exactly <c>length</c> bytes of a source (truncating growth, zero-padding shrinkage) so the tar
/// header size always matches, and hashes what was actually stored.
/// </summary>
internal sealed class FixedLengthHashingStream(Stream source, long length) : Stream
{
    private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    private long _read;
    private bool _sourceEnded;

    public bool SourceChanged { get; private set; }

    public string HashHex() => Convert.ToHexString(_hash.GetHashAndReset());

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        var remaining = length - _read;
        if (remaining <= 0)
        {
            if (!_sourceEnded && !SourceChanged)
            {
                Span<byte> probe = stackalloc byte[1];
                if (source.Read(probe) > 0) SourceChanged = true;
                _sourceEnded = true;
            }
            return 0;
        }
        var want = (int)Math.Min(buffer.Length, remaining);
        var n = _sourceEnded ? 0 : source.Read(buffer[..want]);
        if (n == 0)
        {
            _sourceEnded = true;
            SourceChanged = true;
            buffer[..want].Clear();
            n = want;
        }
        _hash.AppendData(buffer[..n]);
        _read += n;
        return n;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        var remaining = length - _read;
        if (remaining <= 0 || _sourceEnded) return Read(buffer.Span);
        var want = (int)Math.Min(buffer.Length, remaining);
        var n = await source.ReadAsync(buffer[..want], ct);
        if (n == 0) return Read(buffer.Span);
        _hash.AppendData(buffer.Span[..n]);
        _read += n;
        return n;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) =>
        ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override bool CanRead => true;
    public override bool CanSeek => true;   // TarWriter needs Length/Position to size the entry
    public override bool CanWrite => false;
    public override long Length => length;
    public override long Position { get => _read; set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) =>
        origin == SeekOrigin.Current && offset == 0 ? _read : throw new NotSupportedException();
    public override void Flush() { }
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing) _hash.Dispose();
        base.Dispose(disposing);
    }
}
