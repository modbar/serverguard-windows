using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text;

namespace ServerGuard.Network.Snmp;

/// <summary>One variable from an SNMP response. Value is long (integers, counters, gauges, time ticks), string, or null.</summary>
public sealed record SnmpVar(string Oid, object? Value)
{
    public long? Long => Value switch { long l => l, BigInteger b when b <= long.MaxValue => (long)b, _ => null };
    public string? Text => Value as string;
}

public sealed class SnmpException(string message) : Exception(message);

/// <summary>
/// Minimal read-only SNMP v1/v2c client (GET and GETNEXT walk) with its own BER encoder, so no third-party package is
/// needed. Read-only by design: ServerGuard never sends SET.
/// </summary>
public static class SnmpClient
{
    private const byte Integer = 0x02, OctetString = 0x04, Null = 0x05, ObjectId = 0x06, Sequence = 0x30;
    private const byte IpAddress = 0x40, Counter32 = 0x41, Gauge32 = 0x42, TimeTicks = 0x43, Opaque = 0x44, Counter64 = 0x46;
    private const byte NoSuchObject = 0x80, NoSuchInstance = 0x81, EndOfMibView = 0x82;
    private const byte GetRequest = 0xA0, GetNextRequest = 0xA1, Response = 0xA2;

    public static async Task<IReadOnlyList<SnmpVar>> GetAsync(string host, string community, IReadOnlyList<string> oids, int version = 2, int port = 161,
        TimeSpan? timeout = null, CancellationToken ct = default)
    {
        if (oids.Count == 0) return [];
        var reply = await SendAsync(host, port, Encode(version, community, GetRequest, oids), timeout ?? TimeSpan.FromSeconds(3), ct);
        return Decode(reply);
    }

    /// <summary>Walks a table column/subtree with GETNEXT (max <paramref name="limit"/> rows).</summary>
    public static async Task<IReadOnlyList<SnmpVar>> WalkAsync(string host, string community, string root, int version = 2, int port = 161,
        int limit = 500, TimeSpan? timeout = null, CancellationToken ct = default)
    {
        var result = new List<SnmpVar>();
        var current = root;
        var prefix = root + ".";
        for (var i = 0; i < limit; i++)
        {
            var reply = await SendAsync(host, port, Encode(version, community, GetNextRequest, [current]), timeout ?? TimeSpan.FromSeconds(3), ct);
            var v = Decode(reply).FirstOrDefault();
            if (v is null || !v.Oid.StartsWith(prefix, StringComparison.Ordinal) || v.Value is SnmpEnd) break;
            result.Add(v);
            current = v.Oid;
        }
        return result;
    }

    /// <summary>Marker for noSuchObject / noSuchInstance / endOfMibView.</summary>
    public sealed class SnmpEnd { public static readonly SnmpEnd Instance = new(); }

    private static async Task<byte[]> SendAsync(string host, int port, byte[] packet, TimeSpan timeout, CancellationToken ct)
    {
        var addresses = IPAddress.TryParse(host, out var ip) ? [ip] : await Dns.GetHostAddressesAsync(host, ct);
        var target = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addresses.FirstOrDefault()
                     ?? throw new SnmpException($"Cannot resolve {host}.");
        using var udp = new UdpClient(target.AddressFamily);
        udp.Connect(target, port);
        for (var attempt = 0; attempt < 2; attempt++)
        {
            await udp.SendAsync(packet, ct);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            try
            {
                var r = await udp.ReceiveAsync(cts.Token);
                return r.Buffer;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            catch (SocketException ex) { throw new SnmpException($"{host}: {ex.Message}"); }
        }
        throw new SnmpException($"{host} did not answer (check the IP, that SNMP is enabled, the community and the firewall).");
    }

    // ---------------- BER encoding ----------------

    public static byte[] Encode(int version, string community, byte pduType, IReadOnlyList<string> oids, int requestId = 0)
    {
        if (requestId == 0) requestId = Random.Shared.Next(1, int.MaxValue);
        var varbinds = oids.Select(o => Tlv(Sequence, [.. Tlv(ObjectId, EncodeOid(o)), .. Tlv(Null, [])])).SelectMany(x => x).ToArray();
        var pdu = Tlv(pduType, [.. Int(requestId), .. Int(0), .. Int(0), .. Tlv(Sequence, varbinds)]);
        return Tlv(Sequence, [.. Int(version == 1 ? 0 : 1), .. Tlv(OctetString, Encoding.ASCII.GetBytes(community)), .. pdu]);
    }

    private static byte[] Int(long v)
    {
        var bytes = new List<byte>();
        do { bytes.Insert(0, (byte)(v & 0xFF)); v >>= 8; } while (v != 0 && v != -1);
        if (v == 0 && (bytes[0] & 0x80) != 0) bytes.Insert(0, 0);
        if (v == -1 && (bytes[0] & 0x80) == 0) bytes.Insert(0, 0xFF);
        return Tlv(Integer, [.. bytes]);
    }

    private static byte[] Tlv(byte tag, byte[] value)
    {
        var len = value.Length;
        byte[] l = len < 0x80 ? [(byte)len] : len < 0x100 ? [0x81, (byte)len] : [0x82, (byte)(len >> 8), (byte)len];
        return [tag, .. l, .. value];
    }

    public static byte[] EncodeOid(string oid)
    {
        var parts = oid.Trim('.').Split('.').Select(p => uint.TryParse(p, out var u) ? u : throw new ArgumentException($"Bad OID: {oid}")).ToArray();
        if (parts.Length < 2) throw new ArgumentException($"Bad OID: {oid}");
        var bytes = new List<byte> { (byte)(parts[0] * 40 + parts[1]) };
        foreach (var p in parts.Skip(2))
        {
            var chunk = new Stack<byte>();
            var v = p;
            chunk.Push((byte)(v & 0x7F));
            while ((v >>= 7) > 0) chunk.Push((byte)(0x80 | (v & 0x7F)));
            bytes.AddRange(chunk);
        }
        return [.. bytes];
    }

    // ---------------- BER decoding ----------------

    public static IReadOnlyList<SnmpVar> Decode(byte[] data)
    {
        var pos = 0;
        Expect(data, ref pos, Sequence);
        ReadTlv(data, ref pos, out _, out _); // version
        ReadTlv(data, ref pos, out _, out _); // community
        var pduStart = pos;
        var pduTag = data[pos];
        if (pduTag != Response) throw new SnmpException("Unexpected SNMP answer.");
        ReadHeader(data, ref pos, out _);
        ReadTlv(data, ref pos, out _, out _); // request id
        var errStatus = ReadTlv(data, ref pos, out _, out var es);
        ReadTlv(data, ref pos, out _, out _); // error index
        var status = ToLong(es);
        if (status != 0) throw new SnmpException(status switch { 2 => "noSuchName (the device does not support this value)", 5 => "genErr", _ => $"SNMP error {status}" });
        _ = errStatus; _ = pduStart;
        Expect(data, ref pos, Sequence);
        var list = new List<SnmpVar>();
        while (pos < data.Length)
        {
            var vbLen = ReadHeader(data, ref pos, out _);
            var end = pos + vbLen;
            ReadTlv(data, ref pos, out _, out var oidBytes);
            var tag = ReadTlv(data, ref pos, out _, out var value);
            list.Add(new SnmpVar(DecodeOid(oidBytes), tag switch
            {
                Integer => ToLong(value),
                Counter32 or Gauge32 or TimeTicks => (long)ToUnsigned(value),
                Counter64 => ToUnsigned(value),
                OctetString or Opaque => Printable(value),
                IpAddress when value.Length == 4 => new IPAddress(value).ToString(),
                ObjectId => DecodeOid(value),
                NoSuchObject or NoSuchInstance or EndOfMibView => SnmpEnd.Instance,
                _ => null,
            }));
            pos = end;
        }
        return list;
    }

    private static void Expect(byte[] d, ref int pos, byte tag)
    {
        if (pos >= d.Length || d[pos] != tag) throw new SnmpException("Malformed SNMP packet.");
        ReadHeader(d, ref pos, out _);
    }

    private static int ReadHeader(byte[] d, ref int pos, out byte tag)
    {
        tag = d[pos++];
        int len = d[pos++];
        if ((len & 0x80) != 0)
        {
            var n = len & 0x7F;
            if (n is 0 or > 3) throw new SnmpException("Malformed SNMP length.");
            len = 0;
            for (var i = 0; i < n; i++) len = (len << 8) | d[pos++];
        }
        if (pos + len > d.Length) throw new SnmpException("Truncated SNMP packet.");
        return len;
    }

    private static byte ReadTlv(byte[] d, ref int pos, out int len, out byte[] value)
    {
        len = ReadHeader(d, ref pos, out var tag);
        value = d[pos..(pos + len)];
        pos += len;
        return tag;
    }

    private static long ToLong(byte[] v)
    {
        if (v.Length == 0) return 0;
        long r = (v[0] & 0x80) != 0 ? -1 : 0;
        foreach (var b in v) r = (r << 8) | (long)(ulong)b;
        return r;
    }

    private static BigInteger ToUnsigned(byte[] v) => new(v, isUnsigned: true, isBigEndian: true);

    public static string DecodeOid(byte[] v)
    {
        if (v.Length == 0) return "";
        var parts = new List<ulong> { (ulong)(v[0] / 40), (ulong)(v[0] % 40) };
        ulong cur = 0;
        for (var i = 1; i < v.Length; i++)
        {
            cur = (cur << 7) | (uint)(v[i] & 0x7F);
            if ((v[i] & 0x80) == 0) { parts.Add(cur); cur = 0; }
        }
        return string.Join('.', parts);
    }

    /// <summary>Text when the bytes are printable, otherwise hex (MAC addresses).</summary>
    private static string Printable(byte[] v)
    {
        var s = Encoding.UTF8.GetString(v).TrimEnd('\0');
        return s.All(c => !char.IsControl(c) || c is '\r' or '\n' or '\t') ? s.Trim() : Convert.ToHexString(v);
    }
}
