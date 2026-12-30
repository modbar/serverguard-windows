using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ServerGuard.Core.Agents;

namespace ServerGuard.Agent;

/// <summary>HTTPS client to the ServerGuard server with optional certificate pinning (for self-signed server certificates).</summary>
public sealed class ServerClient : IDisposable
{
    private readonly HttpClient _http;
    public string? SeenThumbprint { get; private set; }

    private readonly Func<HttpRequestMessage, X509Certificate2?, X509Chain?, System.Net.Security.SslPolicyErrors, bool> _validate;

    public ServerClient(string serverUrl, string? pinnedThumbprint)
    {
        _validate = (_, cert, _, errors) =>
        {
            if (cert is null) return false;
            SeenThumbprint = cert.Thumbprint;
            if (errors == System.Net.Security.SslPolicyErrors.None) return true;
            if (string.IsNullOrWhiteSpace(pinnedThumbprint)) return false;
            var pin = pinnedThumbprint.Replace(" ", "").Replace(":", "");
            return string.Equals(pin, cert.Thumbprint, StringComparison.OrdinalIgnoreCase)
                   || string.Equals(pin, cert.GetCertHashString(HashAlgorithmName.SHA256), StringComparison.OrdinalIgnoreCase);
        };
        var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = _validate };
        _http = new HttpClient(handler) { BaseAddress = new Uri(serverUrl.TrimEnd('/') + "/"), Timeout = TimeSpan.FromSeconds(60) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd($"ServerGuard-Agent/{AgentInfo.Version}");
    }

    public async Task<EnrollResponse> EnrollAsync(EnrollRequest req, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync("api/agent/enroll", req, ct);
        if (!res.IsSuccessStatusCode) throw new HttpRequestException($"Enrollment refused ({(int)res.StatusCode}): {await res.Content.ReadAsStringAsync(ct)}");
        return (await res.Content.ReadFromJsonAsync<EnrollResponse>(ct))!;
    }

    public async Task<ReportResponse> ReportAsync(Guid agentId, string secret, AgentReport report, CancellationToken ct)
    {
        using var msg = new HttpRequestMessage(HttpMethod.Post, "api/agent/report") { Content = JsonContent.Create(report) };
        msg.Headers.Add("X-Agent-Id", agentId.ToString());
        msg.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == System.Net.HttpStatusCode.Unauthorized) throw new UnauthorizedAccessException("The server no longer knows this agent (removed?). Re-enroll it.");
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<ReportResponse>(ct))!;
    }

    /// <summary>Tells the server the service is stopping and why (best effort: never throws).</summary>
    public async Task GoodbyeAsync(Guid agentId, string secret, string reason, CancellationToken ct)
    {
        try
        {
            using var msg = AgentRequest(HttpMethod.Post, "api/agent/goodbye", agentId, secret);
            msg.Content = JsonContent.Create(new AgentGoodbye(reason));
            using var res = await _http.SendAsync(msg, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or IOException) { }
    }

    /// <summary>Sends command results right away; false = not delivered (older server or network), keep them for the next report.</summary>
    public async Task<bool> SendResultsAsync(Guid agentId, string secret, IReadOnlyList<CommandResult> results, CancellationToken ct)
    {
        try
        {
            using var msg = new HttpRequestMessage(HttpMethod.Post, "api/agent/results") { Content = JsonContent.Create(results) };
            msg.Headers.Add("X-Agent-Id", agentId.ToString());
            msg.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", secret);
            using var res = await _http.SendAsync(msg, ct);
            return res.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            return false;
        }
    }

    /// <summary>Website policy for the users signed in here (module endpoint; an older server returns 404 = no policy).</summary>
    public async Task<ServerGuard.Core.WebFilter.AgentWebPolicy?> GetWebPolicyAsync(Guid agentId, string secret, IEnumerable<string> users, CancellationToken ct)
    {
        var q = Uri.EscapeDataString(string.Join(',', users));
        using var msg = new HttpRequestMessage(HttpMethod.Get, $"api/agent/webpolicy?users={q}");
        msg.Headers.Add("X-Agent-Id", agentId.ToString());
        msg.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<ServerGuard.Core.WebFilter.AgentWebPolicy>(ct);
    }

    /// <summary>A client to this server for long transfers (branch backup at HQ), with the same certificate check.</summary>
    internal HttpClient LongClient(TimeSpan timeout) =>
        new(new HttpClientHandler { ServerCertificateCustomValidationCallback = _validate }) { BaseAddress = _http.BaseAddress, Timeout = timeout };

    internal HttpRequestMessage AgentMessage(HttpMethod method, string path, Guid agentId, string secret) => AgentRequest(method, path, agentId, secret);

    /// <summary>Tonight's branch backup (agent 1.27+); null = none tonight (or an older server).</summary>
    public async Task<ServerGuard.Core.Backup.BackupPlan?> GetBackupPlanAsync(Guid agentId, string secret, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, "api/agent/backup/plan", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode is System.Net.HttpStatusCode.NoContent or System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<ServerGuard.Core.Backup.BackupPlan>(ct);
    }

    public async Task ReportBackupDoneAsync(Guid agentId, string secret, ServerGuard.Core.Backup.BackupDoneReport report, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Post, "api/agent/backup/done", agentId, secret);
        msg.Content = JsonContent.Create(report);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>The key and a read-only store for a restore order; null when the server gives none (no order, or the DP is off).</summary>
    public async Task<ServerGuard.Core.Backup.RestoreAccess?> GetRestoreAccessAsync(Guid agentId, string secret, Guid setId, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, $"api/agent/backup/restore/{setId}", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode is System.Net.HttpStatusCode.Forbidden or System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<ServerGuard.Core.Backup.RestoreAccess>(ct);
    }

    private HttpRequestMessage AgentRequest(HttpMethod method, string path, Guid agentId, string secret)
    {
        var msg = new HttpRequestMessage(method, path);
        msg.Headers.Add("X-Agent-Id", agentId.ToString());
        msg.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", secret);
        return msg;
    }

    /// <summary>Software Center packages this computer must have (module endpoint; an older server returns 404 = none).</summary>
    public async Task<IReadOnlyList<ServerGuard.Core.Software.AgentPackage>?> GetSoftwareAsync(Guid agentId, string secret, IEnumerable<string> users, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, $"api/agent/software?users={Uri.EscapeDataString(string.Join(',', users))}", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<List<ServerGuard.Core.Software.AgentPackage>>(ct);
    }

    public async Task DownloadPackageAsync(Guid agentId, string secret, Guid packageId, string target, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, $"api/agent/software/{packageId}/file", agentId, secret);
        using var dl = new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = _validate }) { BaseAddress = _http.BaseAddress, Timeout = TimeSpan.FromHours(3) };
        using var res = await dl.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct);
        res.EnsureSuccessStatusCode();
        await using var output = File.Create(target);
        await res.Content.CopyToAsync(output, ct);
    }

    /// <summary>Branch distribution point (agent 1.26+): what this PC must do as one; null = it is none (or an older server).</summary>
    public async Task<ServerGuard.Core.Distribution.DpAgentSettings?> GetDpSettingsAsync(Guid agentId, string secret, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, "api/agent/dp", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode is System.Net.HttpStatusCode.NoContent or System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<ServerGuard.Core.Distribution.DpAgentSettings>(ct);
    }

    public async Task<IReadOnlyList<ServerGuard.Core.Distribution.DpContentItem>> GetDpContentsAsync(Guid agentId, string secret, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, "api/agent/dp/contents", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<List<ServerGuard.Core.Distribution.DpContentItem>>(ct) ?? [];
    }

    /// <summary>Appends one distribution point file from HQ to <paramref name="target"/>, from <paramref name="offset"/> (HTTP Range).</summary>
    public async Task DownloadDpContentAsync(Guid agentId, string secret, string sha256, string target, long offset,
        Func<Stream, Stream, CancellationToken, Task> copy, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, $"api/agent/dp/content/{sha256}", agentId, secret);
        if (offset > 0) msg.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(offset, null);
        using var dl = new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = _validate }) { BaseAddress = _http.BaseAddress, Timeout = TimeSpan.FromHours(12) };
        using var res = await dl.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct);
        res.EnsureSuccessStatusCode();
        if (offset > 0 && res.StatusCode != System.Net.HttpStatusCode.PartialContent)
            throw new InvalidOperationException("HQ did not resume the download; starting it again next pass.");
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        await using var output = new FileStream(target, offset > 0 ? FileMode.Append : FileMode.Create, FileAccess.Write);
        await using var input = await res.Content.ReadAsStreamAsync(ct);
        await copy(input, output, ct);
    }

    public async Task ReportDpStateAsync(Guid agentId, string secret, ServerGuard.Core.Distribution.DpStateReport report, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Post, "api/agent/dp/state", agentId, secret);
        msg.Content = JsonContent.Create(report);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
    }

    public async Task ReportDpFallbackAsync(Guid agentId, string secret, ServerGuard.Core.Distribution.DpFallbackReport report, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Post, "api/agent/dp/fallback", agentId, secret);
        msg.Content = JsonContent.Create(report);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>Reset and join: what to stage for the job (agent 1.25+).</summary>
    public async Task<ServerGuard.Core.Join.ResetKitManifest> GetResetKitAsync(Guid agentId, string secret, Guid jobId, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, $"api/agent/reset-kit/{jobId}", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<ServerGuard.Core.Join.ResetKitManifest>(ct) ?? throw new InvalidOperationException("Empty reset kit.");
    }

    /// <summary>A Windows image file of an image job from HQ (agent 1.27+), appended from <paramref name="offset"/> (Range) to resume.</summary>
    public async Task DownloadImageFileAsync(Guid agentId, string secret, Guid jobId, string sha256, string target, long offset, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, $"api/agent/reset-kit/{jobId}/image/{sha256.ToLowerInvariant()}", agentId, secret);
        if (offset > 0) msg.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(offset, null);
        using var dl = new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = _validate }) { BaseAddress = _http.BaseAddress, Timeout = TimeSpan.FromHours(12) };
        using var res = await dl.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct);
        res.EnsureSuccessStatusCode();
        var resumed = offset > 0 && res.StatusCode == System.Net.HttpStatusCode.PartialContent;
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        await using var output = new FileStream(target, resumed ? FileMode.Append : FileMode.Create, FileAccess.Write);
        await res.Content.CopyToAsync(output, ct);
    }

    public async Task ReportResetStepAsync(Guid agentId, string secret, ServerGuard.Core.Join.ResetStepReport report, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Post, "api/agent/reset-step", agentId, secret);
        msg.Content = JsonContent.Create(report);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>A public file of this server (ServerGuard.Join.exe, ServerGuard.Agent.exe), over the same validated connection.</summary>
    public async Task DownloadPublicAsync(string path, string target, CancellationToken ct)
    {
        using var dl = new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = _validate }) { BaseAddress = _http.BaseAddress, Timeout = TimeSpan.FromMinutes(30) };
        using var res = await dl.GetAsync(path.TrimStart('/'), HttpCompletionOption.ResponseHeadersRead, ct);
        res.EnsureSuccessStatusCode();
        await using var output = File.Create(target);
        await res.Content.CopyToAsync(output, ct);
    }

    public async Task ReportSoftwareAsync(Guid agentId, string secret, IReadOnlyList<ServerGuard.Core.Software.PackageStatusReport> reports, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Post, "api/agent/software/status", agentId, secret);
        msg.Content = JsonContent.Create(reports);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>Windows Update orders (Operations module; an older server returns 404 = nothing to do).</summary>
    public async Task<ServerGuard.Core.Operations.AgentUpdateOrders?> GetUpdateOrdersAsync(Guid agentId, string secret, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, "api/agent/updates", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<ServerGuard.Core.Operations.AgentUpdateOrders>(ct);
    }

    public async Task ReportUpdatesAsync(Guid agentId, string secret, ServerGuard.Core.Operations.AgentUpdateReport report, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Post, "api/agent/updates", agentId, secret);
        msg.Content = JsonContent.Create(report);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
    }

    public async Task<ServerGuard.Core.Operations.AgentBitLockerOrders?> GetBitLockerOrdersAsync(Guid agentId, string secret, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, "api/agent/bitlocker", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<ServerGuard.Core.Operations.AgentBitLockerOrders>(ct);
    }

    public async Task ReportBitLockerAsync(Guid agentId, string secret, ServerGuard.Core.Operations.AgentBitLockerReport report, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Post, "api/agent/bitlocker", agentId, secret);
        msg.Content = JsonContent.Create(report);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
    }

    public async Task<ServerGuard.Core.AppControl.AgentAppControlOrders?> GetAppControlOrdersAsync(Guid agentId, string secret, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, "api/agent/appcontrol", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<ServerGuard.Core.AppControl.AgentAppControlOrders>(ct);
    }

    public async Task ReportAppControlAsync(Guid agentId, string secret, ServerGuard.Core.AppControl.AgentAppControlReport report, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Post, "api/agent/appcontrol", agentId, secret);
        msg.Content = JsonContent.Create(report);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
    }

    public async Task<ServerGuard.Core.CredentialProtection.AgentCredentialOrders?> GetCredentialOrdersAsync(Guid agentId, string secret, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, "api/agent/credprotect", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<ServerGuard.Core.CredentialProtection.AgentCredentialOrders>(ct);
    }

    public async Task ReportCredentialAsync(Guid agentId, string secret, ServerGuard.Core.CredentialProtection.AgentCredentialReport report, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Post, "api/agent/credprotect", agentId, secret);
        msg.Content = JsonContent.Create(report);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
    }

    // ---- technician install codes (a failure to reach the server is "unreachable", never an exception)

    private async Task<T?> InstallCallAsync<T>(string path, Guid agentId, string secret, object body, CancellationToken ct) where T : class
    {
        try
        {
            using var msg = AgentRequest(HttpMethod.Post, "api/agent/install-codes/" + path, agentId, secret);
            msg.Content = JsonContent.Create(body);
            using var res = await _http.SendAsync(msg, ct);
            if (!res.IsSuccessStatusCode) return null;
            return typeof(T) == typeof(object) ? (T)new object() : await res.Content.ReadFromJsonAsync<T>(ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException && !ct.IsCancellationRequested) { return null; }
    }

    public async Task<ServerGuard.Core.Software.InstallRedeemResponse> RedeemInstallAsync(Guid agentId, string secret, ServerGuard.Core.Software.InstallRedeemRequest r, CancellationToken ct) =>
        await InstallCallAsync<ServerGuard.Core.Software.InstallRedeemResponse>("redeem", agentId, secret, r, ct)
        ?? new(false, ServerGuard.Core.Software.InstallReasons.Unreachable, null);

    public async Task<ServerGuard.Core.Software.InstallOverrideResponse> RequestOverrideAsync(Guid agentId, string secret, ServerGuard.Core.Software.InstallOverrideRequest r, CancellationToken ct) =>
        await InstallCallAsync<ServerGuard.Core.Software.InstallOverrideResponse>("override", agentId, secret, r, ct)
        ?? new(false, ServerGuard.Core.Software.InstallReasons.Unreachable);

    public Task RevokeInstallAsync(Guid agentId, string secret, ServerGuard.Core.Software.InstallRevokeRequest r, CancellationToken ct) =>
        InstallCallAsync<object>("revoke", agentId, secret, r, ct);

    public Task ReportInstallAsync(Guid agentId, string secret, ServerGuard.Core.Software.InstallResultReport r, CancellationToken ct) =>
        InstallCallAsync<object>("result", agentId, secret, r, ct);

    /// <summary>Sysmon orders (Telemetry module; an older server returns 404 = nothing to do).</summary>
    public async Task<ServerGuard.Core.Telemetry.AgentSysmonOrders?> GetSysmonOrdersAsync(Guid agentId, string secret, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, "api/agent/sysmon", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        if (res.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<ServerGuard.Core.Telemetry.AgentSysmonOrders>(ct);
    }

    public async Task<string> GetSysmonConfigAsync(Guid agentId, string secret, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, "api/agent/sysmon/config", agentId, secret);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadAsStringAsync(ct);
    }

    public async Task DownloadSysmonAsync(Guid agentId, string secret, string target, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Get, "api/agent/sysmon/binary", agentId, secret);
        using var res = await _http.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct);
        res.EnsureSuccessStatusCode();
        await using var output = File.Create(target);
        await res.Content.CopyToAsync(output, ct);
    }

    public async Task ReportSysmonAsync(Guid agentId, string secret, ServerGuard.Core.Telemetry.AgentSysmonReport report, CancellationToken ct)
    {
        using var msg = AgentRequest(HttpMethod.Post, "api/agent/sysmon", agentId, secret);
        msg.Content = JsonContent.Create(report);
        using var res = await _http.SendAsync(msg, ct);
        res.EnsureSuccessStatusCode();
    }

    public void Dispose() => _http.Dispose();
}

public static class AgentInfo
{
    public static string Version { get; } = typeof(AgentInfo).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
}
