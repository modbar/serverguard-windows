using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace ServerGuard.Infrastructure.Cloud;

/// <summary>Minimal AWS Signature V4 signer (S3 dialect: path is not double-encoded).</summary>
public static class SigV4
{
    public const string UnsignedPayload = "UNSIGNED-PAYLOAD";
    public const string EmptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// <summary>Returns the Authorization header value. <paramref name="headers"/> must include host, x-amz-date and x-amz-content-sha256.</summary>
    public static string Authorization(string method, string canonicalPath, IEnumerable<KeyValuePair<string, string>> query,
        IReadOnlyDictionary<string, string> headers, string payloadHash, string accessKey, string secretKey, string region, DateTimeOffset now,
        string service = "s3")
    {
        var date = now.UtcDateTime.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        var canonicalQuery = string.Join('&', query.Select(kv => (Enc(kv.Key), Enc(kv.Value))).OrderBy(p => p.Item1, StringComparer.Ordinal)
            .ThenBy(p => p.Item2, StringComparer.Ordinal).Select(p => $"{p.Item1}={p.Item2}"));
        var sorted = headers.Select(h => (Key: h.Key.ToLowerInvariant(), Value: string.Join(' ', h.Value.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries))))
            .OrderBy(h => h.Key, StringComparer.Ordinal).ToList();
        var canonicalHeaders = string.Concat(sorted.Select(h => $"{h.Key}:{h.Value}\n"));
        var signedHeaders = string.Join(';', sorted.Select(h => h.Key));
        var canonicalRequest = $"{method}\n{canonicalPath}\n{canonicalQuery}\n{canonicalHeaders}\n{signedHeaders}\n{payloadHash}";
        var scope = $"{date}/{region}/{service}/aws4_request";
        var stringToSign = $"AWS4-HMAC-SHA256\n{now.UtcDateTime:yyyyMMdd'T'HHmmss'Z'}\n{scope}\n{Hex(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalRequest)))}";
        var key = Hmac(Hmac(Hmac(Hmac(Encoding.UTF8.GetBytes("AWS4" + secretKey), date), region), service), "aws4_request");
        var signature = Hex(Hmac(key, stringToSign));
        return $"AWS4-HMAC-SHA256 Credential={accessKey}/{scope}, SignedHeaders={signedHeaders}, Signature={signature}";
    }

    /// <summary>RFC 3986 encoding used by SigV4 (unreserved characters kept).</summary>
    public static string Enc(string s, bool keepSlash = false)
    {
        var sb = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(s))
        {
            var c = (char)b;
            if (char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~' || (keepSlash && c == '/')) sb.Append(c);
            else sb.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    public static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
    private static byte[] Hmac(byte[] key, string data) => HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(data));
}

/// <summary>S3-compatible storage with multipart upload and optional Object Lock (WORM) retention.</summary>
public sealed class S3Provider(CloudTarget t, string secretKey, HttpClient http) : ICloudProvider
{
    private const long PartSize = 16 * 1024 * 1024;
    private static readonly XNamespace Ns = "http://s3.amazonaws.com/doc/2006-03-01/";

    private string Prefix => string.IsNullOrWhiteSpace(t.Folder) ? "" : t.Folder.Trim('/') + "/";
    private string Region => string.IsNullOrWhiteSpace(t.Region) ? "us-east-1" : t.Region!;

    private (Uri Uri, string CanonicalPath) Address(string key, IEnumerable<KeyValuePair<string, string>> query)
    {
        var endpoint = new Uri((t.Endpoint ?? $"https://s3.{Region}.amazonaws.com").TrimEnd('/'));
        var encodedKey = key.Length == 0 ? "" : SigV4.Enc(key, keepSlash: true);
        var (host, path) = t.PathStyle
            ? (endpoint.Authority, $"/{t.Bucket}/{encodedKey}")
            : ($"{t.Bucket}.{endpoint.Authority}", $"/{encodedKey}");
        var q = string.Join('&', query.Select(kv => kv.Value.Length == 0 && kv.Key is "uploads" ? kv.Key : $"{SigV4.Enc(kv.Key)}={SigV4.Enc(kv.Value)}"));
        return (new Uri($"{endpoint.Scheme}://{host}{path}{(q.Length > 0 ? "?" + q : "")}"), path);
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string key, Dictionary<string, string>? query = null, HttpContent? content = null,
        Dictionary<string, string>? extraHeaders = null, CancellationToken ct = default)
    {
        query ??= [];
        var (uri, path) = Address(key, query);
        var now = DateTimeOffset.UtcNow;
        var headers = new Dictionary<string, string>
        {
            ["host"] = uri.Authority, ["x-amz-date"] = now.UtcDateTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture),
            ["x-amz-content-sha256"] = SigV4.UnsignedPayload,
        };
        foreach (var (k, v) in extraHeaders ?? []) headers[k.ToLowerInvariant()] = v;
        var auth = SigV4.Authorization(method.Method, path, query, headers, SigV4.UnsignedPayload, t.AccessKey!, secretKey, Region, now);
        var req = new HttpRequestMessage(method, uri) { Content = content };
        req.Headers.TryAddWithoutValidation("Authorization", auth);
        foreach (var (k, v) in headers.Where(h => h.Key != "host"))
            if (k is "content-md5" or "content-type") req.Content!.Headers.TryAddWithoutValidation(k, v);
            else req.Headers.TryAddWithoutValidation(k, v);
        var res = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        return res;
    }

    private static async Task Ensure(HttpResponseMessage res, string what)
    {
        if (res.IsSuccessStatusCode) return;
        var body = await res.Content.ReadAsStringAsync();
        var code = TryXml(body)?.Descendants().FirstOrDefault(e => e.Name.LocalName == "Code")?.Value;
        var msg = TryXml(body)?.Descendants().FirstOrDefault(e => e.Name.LocalName == "Message")?.Value;
        throw new CloudException($"S3 {what} failed: {(int)res.StatusCode} {code} {msg}".Trim());
    }

    private static XDocument? TryXml(string s)
    {
        try { return XDocument.Parse(s); } catch (System.Xml.XmlException) { return null; }
    }

    public async Task TestAsync(CancellationToken ct)
    {
        using var res = await SendAsync(HttpMethod.Get, "", new() { ["list-type"] = "2", ["max-keys"] = "1", ["prefix"] = Prefix }, ct: ct);
        await Ensure(res, "list");
        if (t.ObjectLockDays > 0)
        {
            using var lockRes = await SendAsync(HttpMethod.Get, "", new() { ["object-lock"] = "" }, ct: ct);
            if (!lockRes.IsSuccessStatusCode)
                throw new CloudException("Object Lock is not enabled on this bucket. Create the bucket with Object Lock, or set lock days to 0.");
        }
    }

    private Dictionary<string, string> LockHeaders() => t.ObjectLockDays > 0
        ? new()
        {
            ["x-amz-object-lock-mode"] = t.ObjectLockMode is "GOVERNANCE" ? "GOVERNANCE" : "COMPLIANCE",
            ["x-amz-object-lock-retain-until-date"] = DateTimeOffset.UtcNow.AddDays(t.ObjectLockDays).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
        }
        : [];

    public async Task<RemoteFile> UploadAsync(string localPath, string name, Action<string>? log, CancellationToken ct)
    {
        var key = Prefix + name;
        var size = new FileInfo(localPath).Length;
        await using var fs = File.OpenRead(localPath);
        if (size <= PartSize)
        {
            var body = new byte[size];
            await fs.ReadExactlyAsync(body, ct);
            var headers = LockHeaders();
            headers["content-md5"] = Convert.ToBase64String(MD5.HashData(body));
            headers["content-type"] = "application/octet-stream";
            using var res = await SendAsync(HttpMethod.Put, key, null, new ByteArrayContent(body), headers, ct);
            await Ensure(res, "upload");
            return new RemoteFile(key, name, size, DateTimeOffset.UtcNow);
        }

        var create = LockHeaders();
        create["content-type"] = "application/octet-stream";
        using var createRes = await SendAsync(HttpMethod.Post, key, new() { ["uploads"] = "" }, new ByteArrayContent([]), create, ct);
        await Ensure(createRes, "multipart start");
        var uploadId = XDocument.Parse(await createRes.Content.ReadAsStringAsync(ct)).Descendants().First(e => e.Name.LocalName == "UploadId").Value;
        var etags = new List<(int Part, string ETag)>();
        try
        {
            var buffer = new byte[PartSize];
            for (var part = 1; ; part++)
            {
                var n = await fs.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, ct);
                if (n == 0) break;
                var chunk = buffer.AsMemory(0, n).ToArray();
                for (var attempt = 1; ; attempt++)
                {
                    try
                    {
                        using var res = await SendAsync(HttpMethod.Put, key, new() { ["partNumber"] = part.ToString(CultureInfo.InvariantCulture), ["uploadId"] = uploadId },
                            new ByteArrayContent(chunk), new() { ["content-md5"] = Convert.ToBase64String(MD5.HashData(chunk)) }, ct);
                        await Ensure(res, $"part {part}");
                        etags.Add((part, res.Headers.ETag?.Tag ?? ""));
                        break;
                    }
                    catch (Exception ex) when (attempt < 4 && ex is HttpRequestException or CloudException or TaskCanceledException && !ct.IsCancellationRequested)
                    {
                        await Task.Delay(TimeSpan.FromSeconds(2 * attempt), ct);
                    }
                }
                if (part % 8 == 0) log?.Invoke($"    {fs.Position * 100 / size}% uploaded");
            }
            var xml = new XElement("CompleteMultipartUpload", etags.Select(e => new XElement("Part", new XElement("PartNumber", e.Part), new XElement("ETag", e.ETag))));
            using var done = await SendAsync(HttpMethod.Post, key, new() { ["uploadId"] = uploadId },
                new StringContent(xml.ToString(SaveOptions.DisableFormatting), Encoding.UTF8, "application/xml"), ct: ct);
            await Ensure(done, "multipart complete");
            var text = await done.Content.ReadAsStringAsync(ct);
            if (TryXml(text)?.Root?.Name.LocalName == "Error") throw new CloudException("S3 multipart complete failed: " + text);
        }
        catch
        {
            using var _ = await SendAsync(HttpMethod.Delete, key, new() { ["uploadId"] = uploadId }, ct: CancellationToken.None);
            throw;
        }
        return new RemoteFile(key, name, size, DateTimeOffset.UtcNow);
    }

    public async Task<IReadOnlyList<RemoteFile>> ListAsync(CancellationToken ct)
    {
        var list = new List<RemoteFile>();
        string? token = null;
        do
        {
            var q = new Dictionary<string, string> { ["list-type"] = "2", ["prefix"] = Prefix };
            if (token is not null) q["continuation-token"] = token;
            using var res = await SendAsync(HttpMethod.Get, "", q, ct: ct);
            await Ensure(res, "list");
            var doc = XDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            foreach (var c in doc.Descendants().Where(e => e.Name.LocalName == "Contents"))
            {
                string V(string n) => c.Elements().FirstOrDefault(e => e.Name.LocalName == n)?.Value ?? "";
                var key = V("Key");
                list.Add(new RemoteFile(key, key[Prefix.Length..], long.Parse(V("Size"), CultureInfo.InvariantCulture),
                    DateTimeOffset.TryParse(V("LastModified"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : null));
            }
            token = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "NextContinuationToken")?.Value;
        } while (token is not null);
        return list;
    }

    public async Task DeleteAsync(RemoteFile file, CancellationToken ct)
    {
        using var res = await SendAsync(HttpMethod.Delete, file.Id, ct: ct);
        await Ensure(res, "delete");
    }

    public async Task DownloadAsync(RemoteFile file, string localPath, CancellationToken ct)
    {
        using var res = await SendAsync(HttpMethod.Get, file.Id, ct: ct);
        await Ensure(res, "download");
        await using var fs = File.Create(localPath);
        await res.Content.CopyToAsync(fs, ct);
    }
}
