using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ServerGuard.Infrastructure.Cloud;

/// <summary>Exchanges a refresh token for short-lived access tokens (cached until shortly before expiry).</summary>
public sealed class TokenSource(HttpClient http, string tokenUrl, Func<Dictionary<string, string>> form)
{
    private string? _token;
    private DateTimeOffset _expires;

    public async Task<string> GetAsync(CancellationToken ct)
    {
        if (_token is not null && DateTimeOffset.UtcNow < _expires) return _token;
        using var res = await http.PostAsync(tokenUrl, new FormUrlEncodedContent(form()), ct);
        var body = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode) throw new CloudException($"Sign-in to the cloud provider failed ({(int)res.StatusCode}). Reconnect the account. {Trim(body)}");
        using var doc = JsonDocument.Parse(body);
        _token = doc.RootElement.GetProperty("access_token").GetString();
        _expires = DateTimeOffset.UtcNow.AddSeconds((doc.RootElement.TryGetProperty("expires_in", out var e) ? e.GetInt32() : 3600) - 120);
        return _token!;
    }

    internal static string Trim(string s) => s.Length > 300 ? s[..300] : s;
}

internal static class Http
{
    public static async Task<JsonElement> Json(this HttpResponseMessage res, string what, CancellationToken ct)
    {
        var body = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode) throw new CloudException($"{what} failed ({(int)res.StatusCode}): {TokenSource.Trim(body)}");
        return body.Length == 0 ? default : JsonDocument.Parse(body).RootElement.Clone();
    }

    public static HttpRequestMessage Bearer(this HttpRequestMessage req, string token)
    {
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return req;
    }

    public static async Task<int> FillAsync(Stream s, byte[] buffer, CancellationToken ct) =>
        await s.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, ct);
}

// ------------------------------------------------------------------ Google Drive

public sealed class GoogleDriveProvider(CloudTarget t, string clientSecret, string refreshToken, HttpClient http) : ICloudProvider
{
    public const string Scope = "https://www.googleapis.com/auth/drive.file";
    private const int Chunk = 8 * 1024 * 1024; // multiple of 256 KiB
    private readonly TokenSource _token = new(http, "https://oauth2.googleapis.com/token", () => new()
    {
        ["client_id"] = t.ClientId!, ["client_secret"] = clientSecret, ["refresh_token"] = refreshToken, ["grant_type"] = "refresh_token",
    });
    private string? _folderId;

    private async Task<string> FolderAsync(CancellationToken ct)
    {
        if (_folderId is not null) return _folderId;
        var token = await _token.GetAsync(ct);
        var q = Uri.EscapeDataString($"name='{t.Folder.Replace("'", "\\'")}' and mimeType='application/vnd.google-apps.folder' and trashed=false");
        using var list = await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, $"https://www.googleapis.com/drive/v3/files?q={q}&fields=files(id)").Bearer(token), ct);
        var files = (await list.Json("Drive folder lookup", ct)).GetProperty("files");
        if (files.GetArrayLength() > 0) return _folderId = files[0].GetProperty("id").GetString()!;
        using var create = await http.SendAsync(new HttpRequestMessage(HttpMethod.Post, "https://www.googleapis.com/drive/v3/files?fields=id")
        {
            Content = JsonContent.Create(new { name = t.Folder, mimeType = "application/vnd.google-apps.folder" }),
        }.Bearer(token), ct);
        return _folderId = (await create.Json("Drive folder create", ct)).GetProperty("id").GetString()!;
    }

    public async Task TestAsync(CancellationToken ct) => await FolderAsync(ct);

    public async Task<RemoteFile> UploadAsync(string localPath, string name, Action<string>? log, CancellationToken ct)
    {
        var folder = await FolderAsync(ct);
        var size = new FileInfo(localPath).Length;
        using var start = await http.SendAsync(new HttpRequestMessage(HttpMethod.Post,
            "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id,size,md5Checksum")
        {
            Content = JsonContent.Create(new { name, parents = new[] { folder } }),
        }.Bearer(await _token.GetAsync(ct)), ct);
        await start.Json("Drive upload start", ct);
        var session = start.Headers.Location ?? throw new CloudException("Drive did not return an upload session.");

        await using var fs = File.OpenRead(localPath);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        var buffer = new byte[Chunk];
        long offset = 0;
        JsonElement result = default;
        while (true)
        {
            var n = await Http.FillAsync(fs, buffer, ct);
            md5.AppendData(buffer, 0, n);
            var last = offset + n >= size;
            var content = new ByteArrayContent(buffer, 0, n);
            content.Headers.ContentRange = n == 0 ? new ContentRangeHeaderValue(size) : new ContentRangeHeaderValue(offset, offset + n - 1, size);
            using var res = await http.SendAsync(new HttpRequestMessage(HttpMethod.Put, session) { Content = content }, ct);
            if ((int)res.StatusCode == 308) { offset += n; if (offset % (Chunk * 8L) == 0) log?.Invoke($"    {offset * 100 / size}% uploaded"); continue; }
            result = await res.Json("Drive upload", ct);
            if (last || n == 0) break;
            offset += n;
        }
        var expected = Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant();
        if (result.TryGetProperty("md5Checksum", out var m) && m.GetString() != expected)
            throw new CloudException("Drive checksum mismatch after upload.");
        return new RemoteFile(result.GetProperty("id").GetString()!, name, size, DateTimeOffset.UtcNow);
    }

    public async Task<IReadOnlyList<RemoteFile>> ListAsync(CancellationToken ct)
    {
        var folder = await FolderAsync(ct);
        var q = Uri.EscapeDataString($"'{folder}' in parents and trashed=false");
        using var res = await http.SendAsync(new HttpRequestMessage(HttpMethod.Get,
            $"https://www.googleapis.com/drive/v3/files?q={q}&pageSize=1000&fields=files(id,name,size,createdTime)").Bearer(await _token.GetAsync(ct)), ct);
        return (await res.Json("Drive list", ct)).GetProperty("files").EnumerateArray().Select(f => new RemoteFile(
            f.GetProperty("id").GetString()!, f.GetProperty("name").GetString()!,
            f.TryGetProperty("size", out var s) ? long.Parse(s.GetString()!) : 0,
            f.TryGetProperty("createdTime", out var c) ? c.GetDateTimeOffset() : null)).ToList();
    }

    public async Task DeleteAsync(RemoteFile file, CancellationToken ct)
    {
        using var res = await http.SendAsync(new HttpRequestMessage(HttpMethod.Delete, $"https://www.googleapis.com/drive/v3/files/{file.Id}").Bearer(await _token.GetAsync(ct)), ct);
        await res.Json("Drive delete", ct);
    }

    public async Task DownloadAsync(RemoteFile file, string localPath, CancellationToken ct)
    {
        using var res = await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, $"https://www.googleapis.com/drive/v3/files/{file.Id}?alt=media")
            .Bearer(await _token.GetAsync(ct)), HttpCompletionOption.ResponseHeadersRead, ct);
        if (!res.IsSuccessStatusCode) await res.Json("Drive download", ct);
        await using var fs = File.Create(localPath);
        await res.Content.CopyToAsync(fs, ct);
    }
}

// ------------------------------------------------------------------ Dropbox

public sealed class DropboxProvider(CloudTarget t, string refreshToken, HttpClient http) : ICloudProvider
{
    private const int Chunk = 8 * 1024 * 1024;
    private readonly TokenSource _token = new(http, "https://api.dropboxapi.com/oauth2/token", () => new()
    {
        ["client_id"] = t.ClientId!, ["refresh_token"] = refreshToken, ["grant_type"] = "refresh_token",
    });

    private string Folder => "/" + t.Folder.Trim('/');

    private async Task<HttpResponseMessage> Content(string endpoint, object arg, HttpContent? body, CancellationToken ct)
    {
        var content = body ?? new ByteArrayContent([]);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        var req = new HttpRequestMessage(HttpMethod.Post, "https://content.dropboxapi.com/2/" + endpoint) { Content = content }.Bearer(await _token.GetAsync(ct));
        // Dropbox-API-Arg must be ASCII: escape non-ASCII characters.
        req.Headers.TryAddWithoutValidation("Dropbox-API-Arg", AsciiJson(arg));
        return await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
    }

    private static string AsciiJson(object o)
    {
        var json = JsonSerializer.Serialize(o);
        var sb = new StringBuilder();
        foreach (var c in json) sb.Append(c > 127 ? $"\\u{(int)c:x4}" : c);
        return sb.ToString();
    }

    private async Task<JsonElement> Rpc(string endpoint, object? body, CancellationToken ct)
    {
        using var res = await http.SendAsync(new HttpRequestMessage(HttpMethod.Post, "https://api.dropboxapi.com/2/" + endpoint)
        {
            Content = JsonContent.Create(body),
        }.Bearer(await _token.GetAsync(ct)), ct);
        return await res.Json("Dropbox " + endpoint, ct);
    }

    public async Task TestAsync(CancellationToken ct) => _ = await Rpc("users/get_current_account", null, ct);

    public async Task<RemoteFile> UploadAsync(string localPath, string name, Action<string>? log, CancellationToken ct)
    {
        var size = new FileInfo(localPath).Length;
        await using var fs = File.OpenRead(localPath);
        var buffer = new byte[Chunk];
        var n = await Http.FillAsync(fs, buffer, ct);
        using var start = await Content("files/upload_session/start", new { close = false }, new ByteArrayContent(buffer, 0, n), ct);
        var session = (await start.Json("Dropbox upload start", ct)).GetProperty("session_id").GetString()!;
        long offset = n;
        while (offset < size)
        {
            n = await Http.FillAsync(fs, buffer, ct);
            using var append = await Content("files/upload_session/append_v2", new { cursor = new { session_id = session, offset }, close = false },
                new ByteArrayContent(buffer, 0, n), ct);
            await append.Json("Dropbox upload", ct);
            offset += n;
            if (offset % (Chunk * 8L) == 0) log?.Invoke($"    {offset * 100 / size}% uploaded");
        }
        using var finish = await Content("files/upload_session/finish", new
        {
            cursor = new { session_id = session, offset },
            commit = new { path = $"{Folder}/{name}", mode = "add", autorename = false, mute = true },
        }, null, ct);
        var meta = await finish.Json("Dropbox upload finish", ct);
        if (meta.GetProperty("content_hash").GetString() != await ContentHashAsync(localPath, ct))
            throw new CloudException("Dropbox content hash mismatch after upload.");
        return new RemoteFile(meta.GetProperty("path_lower").GetString()!, name, size, DateTimeOffset.UtcNow);
    }

    /// <summary>Dropbox content_hash: SHA-256 over the concatenated SHA-256 of each 4 MiB block.</summary>
    public static async Task<string> ContentHashAsync(string path, CancellationToken ct)
    {
        await using var fs = File.OpenRead(path);
        using var outer = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var block = new byte[4 * 1024 * 1024];
        int n;
        while ((n = await Http.FillAsync(fs, block, ct)) > 0) outer.AppendData(SHA256.HashData(block.AsSpan(0, n)));
        return Convert.ToHexString(outer.GetHashAndReset()).ToLowerInvariant();
    }

    public async Task<IReadOnlyList<RemoteFile>> ListAsync(CancellationToken ct)
    {
        JsonElement page;
        try { page = await Rpc("files/list_folder", new { path = Folder, limit = 2000 }, ct); }
        catch (CloudException ex) when (ex.Message.Contains("not_found", StringComparison.Ordinal)) { return []; }
        var list = new List<RemoteFile>();
        while (true)
        {
            list.AddRange(page.GetProperty("entries").EnumerateArray().Where(e => e.GetProperty(".tag").GetString() == "file").Select(e => new RemoteFile(
                e.GetProperty("path_lower").GetString()!, e.GetProperty("name").GetString()!, e.GetProperty("size").GetInt64(),
                e.TryGetProperty("server_modified", out var m) ? m.GetDateTimeOffset() : null)));
            if (!page.GetProperty("has_more").GetBoolean()) break;
            page = await Rpc("files/list_folder/continue", new { cursor = page.GetProperty("cursor").GetString() }, ct);
        }
        return list;
    }

    public async Task DeleteAsync(RemoteFile file, CancellationToken ct) => await Rpc("files/delete_v2", new { path = file.Id }, ct);

    public async Task DownloadAsync(RemoteFile file, string localPath, CancellationToken ct)
    {
        using var res = await Content("files/download", new { path = file.Id }, null, ct);
        if (!res.IsSuccessStatusCode) await res.Json("Dropbox download", ct);
        await using var fs = File.Create(localPath);
        await res.Content.CopyToAsync(fs, ct);
    }
}

// ------------------------------------------------------------------ OneDrive (Microsoft Graph)

public sealed class OneDriveProvider(CloudTarget t, string refreshToken, HttpClient http) : ICloudProvider
{
    public const string Scope = "Files.ReadWrite offline_access";
    private const int Chunk = 32 * 320 * 1024; // multiple of 320 KiB (10 MiB)
    private readonly TokenSource _token = new(http, "https://login.microsoftonline.com/common/oauth2/v2.0/token", () => new()
    {
        ["client_id"] = t.ClientId!, ["refresh_token"] = refreshToken, ["grant_type"] = "refresh_token", ["scope"] = Scope,
    });

    private string FolderPath => Uri.EscapeDataString(t.Folder.Trim('/'));

    public async Task TestAsync(CancellationToken ct)
    {
        using var res = await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, "https://graph.microsoft.com/v1.0/me/drive?$select=id")
            .Bearer(await _token.GetAsync(ct)), ct);
        await res.Json("OneDrive", ct);
    }

    public async Task<RemoteFile> UploadAsync(string localPath, string name, Action<string>? log, CancellationToken ct)
    {
        var size = new FileInfo(localPath).Length;
        using var create = await http.SendAsync(new HttpRequestMessage(HttpMethod.Post,
            $"https://graph.microsoft.com/v1.0/me/drive/root:/{FolderPath}/{Uri.EscapeDataString(name)}:/createUploadSession")
        {
            Content = JsonContent.Create(new Dictionary<string, object> { ["item"] = new Dictionary<string, string> { ["@microsoft.graph.conflictBehavior"] = "fail" } }),
        }.Bearer(await _token.GetAsync(ct)), ct);
        var uploadUrl = (await create.Json("OneDrive upload start", ct)).GetProperty("uploadUrl").GetString()!;

        await using var fs = File.OpenRead(localPath);
        var buffer = new byte[Chunk];
        long offset = 0;
        JsonElement result = default;
        while (offset < size)
        {
            var n = await Http.FillAsync(fs, buffer, ct);
            var content = new ByteArrayContent(buffer, 0, n);
            content.Headers.ContentRange = new ContentRangeHeaderValue(offset, offset + n - 1, size);
            using var res = await http.SendAsync(new HttpRequestMessage(HttpMethod.Put, uploadUrl) { Content = content }, ct); // pre-authenticated URL
            result = await res.Json("OneDrive upload", ct);
            offset += n;
            if (offset % (Chunk * 8L) == 0) log?.Invoke($"    {offset * 100 / size}% uploaded");
        }
        if (result.TryGetProperty("size", out var s) && s.GetInt64() != size) throw new CloudException("OneDrive size mismatch after upload.");
        return new RemoteFile(result.GetProperty("id").GetString()!, name, size, DateTimeOffset.UtcNow);
    }

    public async Task<IReadOnlyList<RemoteFile>> ListAsync(CancellationToken ct)
    {
        var list = new List<RemoteFile>();
        string? url = $"https://graph.microsoft.com/v1.0/me/drive/root:/{FolderPath}:/children?$select=id,name,size,createdDateTime&$top=1000";
        while (url is not null)
        {
            using var res = await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, url).Bearer(await _token.GetAsync(ct)), ct);
            if (res.StatusCode == System.Net.HttpStatusCode.NotFound) return list;
            var page = await res.Json("OneDrive list", ct);
            list.AddRange(page.GetProperty("value").EnumerateArray().Select(f => new RemoteFile(f.GetProperty("id").GetString()!,
                f.GetProperty("name").GetString()!, f.GetProperty("size").GetInt64(), f.GetProperty("createdDateTime").GetDateTimeOffset())));
            url = page.TryGetProperty("@odata.nextLink", out var next) ? next.GetString() : null;
        }
        return list;
    }

    public async Task DeleteAsync(RemoteFile file, CancellationToken ct)
    {
        using var res = await http.SendAsync(new HttpRequestMessage(HttpMethod.Delete, $"https://graph.microsoft.com/v1.0/me/drive/items/{file.Id}")
            .Bearer(await _token.GetAsync(ct)), ct);
        await res.Json("OneDrive delete", ct);
    }

    public async Task DownloadAsync(RemoteFile file, string localPath, CancellationToken ct)
    {
        using var res = await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, $"https://graph.microsoft.com/v1.0/me/drive/items/{file.Id}/content")
            .Bearer(await _token.GetAsync(ct)), HttpCompletionOption.ResponseHeadersRead, ct);
        if (!res.IsSuccessStatusCode) await res.Json("OneDrive download", ct);
        await using var fs = File.Create(localPath);
        await res.Content.CopyToAsync(fs, ct);
    }
}
