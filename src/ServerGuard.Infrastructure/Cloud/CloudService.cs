using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Backup;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Cloud;

public sealed record ConnectResult(bool Connected, bool Pending, string? Error);

/// <summary>Cloud destinations: configuration (secrets encrypted), account connection flows, uploads with retention.</summary>
public sealed class CloudService(SecretBox secrets, ILogger<CloudService> logger)
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromMinutes(30) };
    private readonly string _file = JsonFile.PathOf("cloud", "targets.json");
    private readonly Lock _gate = new();
    private readonly ConcurrentDictionary<Guid, (string State, int Interval)> _pending = new();

    private List<CloudTarget> Load() => JsonFile.Load<List<CloudTarget>>(_file) ?? [];

    /// <summary>For the UI: secrets removed, "connected" derived from the presence of credentials.</summary>
    public IReadOnlyList<object> ListMasked() => Load().Select(t => (object)new
    {
        t.Id, t.Name, t.Kind, t.Enabled, t.Endpoint, t.Region, t.Bucket, t.AccessKey, t.ObjectLockDays, t.ObjectLockMode, t.PathStyle,
        t.ClientId, t.AccountName, t.Folder, t.KeepLast,
        hasSecretKey = t.SecretKey is not null, hasClientSecret = t.ClientSecret is not null,
        connected = t.Kind == CloudKind.S3 ? t.SecretKey is not null : t.RefreshToken is not null,
    }).ToList();

    public CloudTarget? Get(Guid id) => Load().FirstOrDefault(t => t.Id == id);

    public CloudTarget Save(CloudTarget incoming)
    {
        lock (_gate)
        {
            var list = Load();
            var existing = list.FirstOrDefault(t => t.Id == incoming.Id);
            var name = (incoming.Name ?? "").Trim();
            if (name.Length is 0 or > 64) throw new CloudException("Name must be 1-64 characters.");
            if (incoming.Kind == CloudKind.S3)
            {
                if (string.IsNullOrWhiteSpace(incoming.Bucket) || string.IsNullOrWhiteSpace(incoming.AccessKey))
                    throw new CloudException("Bucket and access key are required.");
                if (incoming.Endpoint is { Length: > 0 } ep && !ep.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                    throw new CloudException("The endpoint must use https://");
            }
            else if (string.IsNullOrWhiteSpace(incoming.ClientId)) throw new CloudException("The app (client) ID is required.");
            if (incoming.ObjectLockDays is < 0 or > 3650 || incoming.KeepLast is < 1 or > 1000) throw new CloudException("A value is out of range.");
            var folder = string.IsNullOrWhiteSpace(incoming.Folder) ? "ServerGuard Backups" : incoming.Folder.Trim().Trim('/');
            if (folder.Contains("..") || folder.IndexOfAny(['\\', '\'', '"', ':', '*', '?', '<', '>', '|']) >= 0) throw new CloudException("Invalid folder name.");

            // Secrets: a new value replaces, empty keeps the stored one. Changing the app or kind drops the old token.
            var keepToken = existing is not null && existing.Kind == incoming.Kind && existing.ClientId == incoming.ClientId;
            var saved = incoming with
            {
                Name = name, Folder = folder,
                SecretKey = string.IsNullOrEmpty(incoming.SecretKey) ? existing?.SecretKey : secrets.Protect(incoming.SecretKey),
                ClientSecret = string.IsNullOrEmpty(incoming.ClientSecret) ? existing?.ClientSecret : secrets.Protect(incoming.ClientSecret),
                RefreshToken = keepToken ? existing!.RefreshToken : null,
                AccountName = keepToken ? existing!.AccountName : null,
            };
            list.RemoveAll(t => t.Id == saved.Id);
            list.Add(saved);
            JsonFile.Save(_file, list);
            return saved;
        }
    }

    public bool Delete(Guid id)
    {
        lock (_gate)
        {
            var list = Load();
            var removed = list.RemoveAll(t => t.Id == id) > 0;
            JsonFile.Save(_file, list);
            return removed;
        }
    }

    private void Update(Guid id, Func<CloudTarget, CloudTarget> change)
    {
        lock (_gate)
        {
            var list = Load();
            var i = list.FindIndex(t => t.Id == id);
            if (i < 0) throw new CloudException("Target not found.");
            list[i] = change(list[i]);
            JsonFile.Save(_file, list);
        }
    }

    public ICloudProvider Provider(CloudTarget t) => t.Kind switch
    {
        CloudKind.S3 => new S3Provider(t, secrets.Unprotect(t.SecretKey) ?? throw new CloudException("Secret key missing."), Http),
        CloudKind.GoogleDrive => new GoogleDriveProvider(t, secrets.Unprotect(t.ClientSecret) ?? throw new CloudException("Client secret missing."),
            Token(t), Http),
        CloudKind.Dropbox => new DropboxProvider(t, Token(t), Http),
        CloudKind.OneDrive => new OneDriveProvider(t, Token(t), Http),
        _ => throw new CloudException("Unknown provider."),
    };

    private string Token(CloudTarget t) => secrets.Unprotect(t.RefreshToken) ?? throw new CloudException("The account is not connected yet.");

    // ---------------- account connection (OAuth) ----------------

    public async Task<ConnectStart> StartConnectAsync(Guid id, CancellationToken ct)
    {
        var t = Get(id) ?? throw new CloudException("Target not found.");
        switch (t.Kind)
        {
            case CloudKind.GoogleDrive:
            {
                var r = await Post("https://oauth2.googleapis.com/device/code", new() { ["client_id"] = t.ClientId!, ["scope"] = GoogleDriveProvider.Scope }, ct);
                _pending[id] = (r.GetProperty("device_code").GetString()!, r.GetProperty("interval").GetInt32());
                return new ConnectStart(r.GetProperty("verification_url").GetString(), r.GetProperty("user_code").GetString(), null,
                    "Open the link on any device, sign in with the Google account that will hold the backups and enter the code.");
            }
            case CloudKind.OneDrive:
            {
                var r = await Post("https://login.microsoftonline.com/common/oauth2/v2.0/devicecode",
                    new() { ["client_id"] = t.ClientId!, ["scope"] = OneDriveProvider.Scope }, ct);
                _pending[id] = (r.GetProperty("device_code").GetString()!, r.GetProperty("interval").GetInt32());
                return new ConnectStart(r.GetProperty("verification_uri").GetString(), r.GetProperty("user_code").GetString(), null,
                    "Open the link, sign in with the Microsoft account and enter the code.");
            }
            case CloudKind.Dropbox:
            {
                var verifier = Base64Url(RandomNumberGenerator.GetBytes(48));
                var challenge = Base64Url(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(verifier)));
                _pending[id] = (verifier, 0);
                var url = $"https://www.dropbox.com/oauth2/authorize?client_id={Uri.EscapeDataString(t.ClientId!)}&response_type=code" +
                          $"&token_access_type=offline&code_challenge={challenge}&code_challenge_method=S256";
                return new ConnectStart(null, null, url, "Open the link, allow access, then paste the code Dropbox shows you.");
            }
            default:
                throw new CloudException("S3 does not need an account connection; enter the access keys.");
        }
    }

    /// <summary>Device-code providers: call repeatedly until connected. Dropbox: pass the pasted code.</summary>
    public async Task<ConnectResult> CompleteConnectAsync(Guid id, string? code, CancellationToken ct)
    {
        var t = Get(id) ?? throw new CloudException("Target not found.");
        if (!_pending.TryGetValue(id, out var p)) return new ConnectResult(false, false, "Start the connection first.");
        var (url, form) = t.Kind switch
        {
            CloudKind.GoogleDrive => ("https://oauth2.googleapis.com/token", new Dictionary<string, string>
            {
                ["client_id"] = t.ClientId!, ["client_secret"] = secrets.Unprotect(t.ClientSecret) ?? "", ["device_code"] = p.State,
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
            }),
            CloudKind.OneDrive => ("https://login.microsoftonline.com/common/oauth2/v2.0/token", new Dictionary<string, string>
            {
                ["client_id"] = t.ClientId!, ["device_code"] = p.State, ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
            }),
            CloudKind.Dropbox => ("https://api.dropboxapi.com/oauth2/token", new Dictionary<string, string>
            {
                ["client_id"] = t.ClientId!, ["code"] = (code ?? "").Trim(), ["grant_type"] = "authorization_code", ["code_verifier"] = p.State,
            }),
            _ => throw new CloudException("Not an OAuth provider."),
        };
        using var res = await Http.PostAsync(url, new FormUrlEncodedContent(form), ct);
        var body = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct)).RootElement;
        if (!res.IsSuccessStatusCode)
        {
            var err = body.TryGetProperty("error", out var e) ? e.GetString() : res.StatusCode.ToString();
            return err is "authorization_pending" or "slow_down" ? new ConnectResult(false, true, null)
                : new ConnectResult(false, false, $"{err}: {(body.TryGetProperty("error_description", out var d) ? d.GetString() : "")}");
        }
        var refresh = body.TryGetProperty("refresh_token", out var rt) ? rt.GetString() : null;
        if (refresh is null) return new ConnectResult(false, false, "The provider did not return a refresh token (offline access not granted).");
        _pending.TryRemove(id, out _);
        Update(id, x => x with { RefreshToken = secrets.Protect(refresh), AccountName = body.TryGetProperty("account_id", out var a) ? a.GetString() : x.AccountName });
        return new ConnectResult(true, false, null);
    }

    private static async Task<JsonElement> Post(string url, Dictionary<string, string> form, CancellationToken ct)
    {
        using var res = await Http.PostAsync(url, new FormUrlEncodedContent(form), ct);
        var text = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode) throw new CloudException($"The provider refused the request ({(int)res.StatusCode}): {TokenSource.Trim(text)}");
        return JsonDocument.Parse(text).RootElement.Clone();
    }

    private static string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // ---------------- backups ----------------

    /// <summary>Uploads an archive (and the vault envelope once) and keeps the newest N archives of that job.</summary>
    public async Task UploadBackupAsync(Guid targetId, string archivePath, string envelopePath, BackupJob job, Action<string> log, CancellationToken ct)
    {
        var t = Get(targetId) ?? throw new CloudException("Cloud target was deleted.");
        if (!t.Enabled) { log($"Cloud '{t.Name}' is disabled; skipped."); return; }
        var p = Provider(t);
        var existing = await p.ListAsync(ct);
        var envName = Path.GetFileName(envelopePath);
        if (File.Exists(envelopePath) && !existing.Any(f => f.Name == envName))
            await p.UploadAsync(envelopePath, envName, null, ct);

        var name = Path.GetFileName(archivePath);
        log($"Uploading to cloud '{t.Name}' ({t.Kind})...");
        var uploaded = await p.UploadAsync(archivePath, name, log, ct);
        log($"Uploaded {name} to '{t.Name}' ({uploaded.Size / 1048576.0:0.0} MB, verified){(t.ObjectLockDays > 0 ? $", locked for {t.ObjectLockDays} days" : "")}.");

        var prefix = BackupJobValidation.Slug(job.Name) + "_";
        var mine = existing.Append(uploaded).Where(f => f.Name.StartsWith(prefix, StringComparison.Ordinal) && f.Name.EndsWith(SgArchive.Extension, StringComparison.Ordinal))
            .DistinctBy(f => f.Name).OrderByDescending(f => f.Name, StringComparer.Ordinal).ToList(); // names start with a sortable timestamp
        foreach (var old in mine.Skip(t.KeepLast))
        {
            try
            {
                await p.DeleteAsync(old, ct);
                log($"Cloud retention: removed {old.Name}");
            }
            catch (CloudException ex) when (t.ObjectLockDays > 0)
            {
                logger.LogDebug(ex, "Locked object kept");
                break; // still under Object Lock: older ones are locked too
            }
        }
    }
}
