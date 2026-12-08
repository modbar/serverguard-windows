using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Directory;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Operations.Lifecycle;

namespace ServerGuard.Platform.Cloud;

/// <param name="Mode">"cloud": ServerGuard creates the Microsoft 365 user. "synced": users come from Entra Connect / Cloud Sync;
/// ServerGuard waits for the synced user and only assigns licences (and on leave removes them and signs the user out).</param>
public sealed record M365Settings(
    bool Enabled = false, string? TenantId = null, string? ClientId = null, string? ClientSecret = null, string Mode = "synced",
    string? Domain = null, string UsageLocation = "EG", IReadOnlyList<string>? Licences = null, bool AutoOnboard = true, bool AutoOffboard = true);

public sealed record M365Sku(string SkuId, string SkuPartNumber, int Enabled, int Consumed);

public sealed record M365TestResult(string Organization, IReadOnlyList<M365Sku> Skus);

public sealed record M365Action(Guid Id, string Kind, string User, string? Upn, string Status, string? Detail, DateTimeOffset At, int Attempts, string? TempPassword = null);

public sealed record M365Overview(M365Settings Settings, IReadOnlyList<M365Action> Actions, DateTimeOffset? LastLifecycleSeen);

public sealed record M365OnboardBody(string SamAccountName);
public sealed record M365OffboardBody(string Upn);

public sealed class GraphException(string message) : Exception(message);

/// <summary>
/// Microsoft 365 / Entra ID through Microsoft Graph with an app registration (client credentials). Joiners: user + licence
/// (cloud mode) or licence for the synced user (synced mode). Leavers: sign-in blocked (cloud users), all sessions revoked,
/// licences removed. Runs by itself after the on-premises joiner/leaver steps, or from the page.
/// App permissions needed (admin consent): User.ReadWrite.All, Directory.Read.All, Organization.Read.All.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class M365Service(SecretBox secrets, DirectoryService directory, LifecycleService lifecycle, AlertService alerts, TimeProvider clock, ILogger<M365Service> logger)
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(60) };
    private const string Graph = "https://graph.microsoft.com/v1.0";

    private readonly string _settingsFile = JsonFile.PathOf("platform", "m365.json");
    private readonly string _actionsFile = JsonFile.PathOf("platform", "m365-actions.json");
    private readonly Lock _gate = new();
    private (string Token, DateTimeOffset Expires)? _token;

    private sealed record ActionLog(List<M365Action> Actions, DateTimeOffset? LastLifecycleSeen);

    private ActionLog LoadLog() => JsonFile.Load<ActionLog>(_actionsFile) ?? new ActionLog([], null);

    public M365Settings Settings()
    {
        var s = JsonFile.Load<M365Settings>(_settingsFile) ?? new M365Settings();
        return s with { ClientSecret = secrets.Unprotect(s.ClientSecret) };
    }

    public M365Overview Overview()
    {
        var s = Settings();
        var log = LoadLog();
        return new M365Overview(s with { ClientSecret = string.IsNullOrEmpty(s.ClientSecret) ? null : "********" },
            log.Actions.OrderByDescending(a => a.At).Take(200).Select(a => a with { TempPassword = null }).ToList(), log.LastLifecycleSeen);
    }

    public M365Settings Save(M365Settings incoming)
    {
        static bool IsGuid(string? v) => Guid.TryParse(v, out _);
        if (incoming.Enabled)
        {
            if (!IsGuid(incoming.TenantId) || !IsGuid(incoming.ClientId)) throw new ArgumentException("Tenant ID and Client ID must be GUIDs from the Entra app registration.");
            if (incoming.Mode == "cloud" && string.IsNullOrWhiteSpace(incoming.Domain)) throw new ArgumentException("Cloud mode needs the email domain (e.g. contoso.com).");
        }
        if (incoming.Mode is not ("cloud" or "synced")) throw new ArgumentException("Mode must be cloud or synced.");
        if (incoming.UsageLocation is not { Length: 2 } || !incoming.UsageLocation.All(char.IsAsciiLetter)) throw new ArgumentException("Usage location is a 2-letter country code, e.g. EG.");
        var licences = (incoming.Licences ?? []).Where(l => Guid.TryParse(l, out _)).Distinct().ToList();
        var current = Settings();
        var secret = string.IsNullOrEmpty(incoming.ClientSecret) || incoming.ClientSecret == "********" ? current.ClientSecret : incoming.ClientSecret.Trim();
        var saved = incoming with
        {
            TenantId = incoming.TenantId?.Trim(), ClientId = incoming.ClientId?.Trim(), Domain = incoming.Domain?.Trim().TrimStart('@').ToLowerInvariant(),
            UsageLocation = incoming.UsageLocation.ToUpperInvariant(), Licences = licences, ClientSecret = secrets.Protect(secret),
        };
        JsonFile.Save(_settingsFile, saved);
        lock (_gate) _token = null;
        // Start watching joiners/leavers from now, not from the beginning of the history.
        if (saved.Enabled && LoadLog().LastLifecycleSeen is null) SaveLog(l => l with { LastLifecycleSeen = clock.GetUtcNow() });
        return saved with { ClientSecret = secret is null ? null : "********" };
    }

    private void SaveLog(Func<ActionLog, ActionLog> change)
    {
        lock (_gate)
        {
            var l = change(LoadLog());
            JsonFile.Save(_actionsFile, l with { Actions = l.Actions.OrderByDescending(a => a.At).Take(1000).ToList() });
        }
    }

    private void Record(M365Action a) => SaveLog(l =>
    {
        var list = l.Actions.Where(x => x.Id != a.Id).ToList();
        list.Add(a);
        return l with { Actions = list };
    });

    // ---------------- Graph plumbing ----------------

    private async Task<string> TokenAsync(M365Settings s, CancellationToken ct)
    {
        lock (_gate)
            if (_token is { } t && t.Expires > clock.GetUtcNow().AddMinutes(5)) return t.Token;
        if (string.IsNullOrEmpty(s.TenantId) || string.IsNullOrEmpty(s.ClientId) || string.IsNullOrEmpty(s.ClientSecret))
            throw new InvalidOperationException("Microsoft 365 is not configured (tenant, client ID, secret).");
        using var res = await Http.PostAsync($"https://login.microsoftonline.com/{Uri.EscapeDataString(s.TenantId)}/oauth2/v2.0/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = s.ClientId, ["client_secret"] = s.ClientSecret, ["grant_type"] = "client_credentials", ["scope"] = "https://graph.microsoft.com/.default",
            }), ct);
        var body = await res.Content.ReadFromJsonAsync<JsonObject>(ct);
        if (!res.IsSuccessStatusCode) throw new GraphException($"Sign-in to Microsoft failed: {body?["error_description"]?.GetValue<string>()?.Split('\n')[0] ?? res.StatusCode.ToString()}");
        var token = body!["access_token"]!.GetValue<string>();
        var expires = clock.GetUtcNow().AddSeconds(body["expires_in"]?.GetValue<int>() ?? 3600);
        lock (_gate) _token = (token, expires);
        return token;
    }

    private async Task<JsonObject?> CallAsync(M365Settings s, HttpMethod method, string path, object? payload, CancellationToken ct, bool allow404 = false)
    {
        using var req = new HttpRequestMessage(method, Graph + path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(s, ct));
        if (payload is not null) req.Content = JsonContent.Create(payload);
        using var res = await Http.SendAsync(req, ct);
        if (allow404 && res.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        var text = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode) throw new GraphException(GraphError(text, (int)res.StatusCode));
        return text.Length == 0 ? null : JsonNode.Parse(text) as JsonObject;
    }

    public static string GraphError(string body, int status)
    {
        try
        {
            var msg = JsonNode.Parse(body)?["error"]?["message"]?.GetValue<string>();
            if (!string.IsNullOrEmpty(msg)) return status == 403 ? $"{msg} (grant the app User.ReadWrite.All and admin consent)" : msg;
        }
        catch (JsonException) { }
        return $"Microsoft Graph returned {status}.";
    }

    // ---------------- operations ----------------

    public async Task<M365TestResult> TestAsync(CancellationToken ct)
    {
        var s = Settings();
        var org = await CallAsync(s, HttpMethod.Get, "/organization?$select=displayName", null, ct);
        var name = org?["value"]?.AsArray().FirstOrDefault()?["displayName"]?.GetValue<string>() ?? "?";
        return new M365TestResult(name, await SkusAsync(s, ct));
    }

    private async Task<IReadOnlyList<M365Sku>> SkusAsync(M365Settings s, CancellationToken ct)
    {
        var skus = await CallAsync(s, HttpMethod.Get, "/subscribedSkus?$select=skuId,skuPartNumber,prepaidUnits,consumedUnits", null, ct);
        return (skus?["value"]?.AsArray() ?? []).OfType<JsonObject>().Select(k => new M365Sku(
            k["skuId"]!.GetValue<string>(), k["skuPartNumber"]?.GetValue<string>() ?? "", k["prepaidUnits"]?["enabled"]?.GetValue<int>() ?? 0,
            k["consumedUnits"]?.GetValue<int>() ?? 0)).OrderBy(k => k.SkuPartNumber).ToList();
    }

    /// <summary>Random temporary password that meets the Entra ID complexity rules.</summary>
    public static string TempPassword()
    {
        const string upper = "ABCDEFGHJKLMNPQRSTUVWXYZ", lower = "abcdefghijkmnopqrstuvwxyz", digits = "23456789", symbols = "!@#$%*-_";
        var chars = new List<char>
        {
            upper[RandomNumberGenerator.GetInt32(upper.Length)], lower[RandomNumberGenerator.GetInt32(lower.Length)],
            digits[RandomNumberGenerator.GetInt32(digits.Length)], symbols[RandomNumberGenerator.GetInt32(symbols.Length)],
        };
        const string all = upper + lower + digits + symbols;
        while (chars.Count < 16) chars.Add(all[RandomNumberGenerator.GetInt32(all.Length)]);
        return new string(chars.OrderBy(_ => RandomNumberGenerator.GetInt32(1000)).ToArray());
    }

    /// <summary>mailNickname: letters, digits and . - _ only.</summary>
    public static string Nickname(string sam) => new(sam.Where(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_').ToArray());

    public async Task<M365Action> OnboardAsync(string sam, CancellationToken ct, Guid? retryId = null, int attempts = 0)
    {
        var s = Settings();
        if (!s.Enabled) throw new InvalidOperationException("Microsoft 365 is turned off.");
        var user = await directory.GetUserAsync(sam, ct);
        var id = retryId ?? Guid.NewGuid();
        string? upn = null, temp = null;
        try
        {
            JsonObject? existing;
            if (s.Mode == "cloud")
            {
                upn = $"{Nickname(user.SamAccountName)}@{s.Domain}";
                existing = await CallAsync(s, HttpMethod.Get, $"/users/{Uri.EscapeDataString(upn)}?$select=id,userPrincipalName", null, ct, allow404: true);
                if (existing is null)
                {
                    temp = TempPassword();
                    existing = await CallAsync(s, HttpMethod.Post, "/users", new Dictionary<string, object?>
                    {
                        ["accountEnabled"] = true,
                        ["displayName"] = user.DisplayName ?? user.Name,
                        ["givenName"] = user.GivenName, ["surname"] = user.Surname,
                        ["mailNickname"] = Nickname(user.SamAccountName),
                        ["userPrincipalName"] = upn,
                        ["usageLocation"] = s.UsageLocation,
                        ["department"] = user.Department, ["jobTitle"] = user.Title,
                        ["passwordProfile"] = new { forceChangePasswordNextSignIn = true, password = temp },
                    }, ct);
                }
            }
            else
            {
                upn = user.UserPrincipalName ?? throw new InvalidOperationException("The AD user has no UPN.");
                existing = await CallAsync(s, HttpMethod.Get, $"/users/{Uri.EscapeDataString(upn)}?$select=id,userPrincipalName", null, ct, allow404: true);
                if (existing is null)
                {
                    // Not synchronised yet (Entra Connect runs every 30 minutes): retry later.
                    var waiting = new M365Action(id, "onboard", sam, upn, "waiting", "Waiting for directory sync to create the user in Microsoft 365.", clock.GetUtcNow(), attempts + 1);
                    Record(waiting);
                    return waiting;
                }
                await CallAsync(s, HttpMethod.Patch, $"/users/{Uri.EscapeDataString(upn)}", new { usageLocation = s.UsageLocation }, ct);
            }
            var licences = s.Licences ?? [];
            if (licences.Count > 0)
                await CallAsync(s, HttpMethod.Post, $"/users/{Uri.EscapeDataString(upn)}/assignLicense",
                    new { addLicenses = licences.Select(l => new { skuId = l, disabledPlans = Array.Empty<string>() }).ToArray(), removeLicenses = Array.Empty<string>() }, ct);
            var done = new M365Action(id, "onboard", sam, upn, "done", licences.Count > 0 ? $"{licences.Count} licence(s) assigned" : "User ready (no licence chosen)",
                clock.GetUtcNow(), attempts + 1, secrets.Protect(temp));
            Record(done);
            done = done with { TempPassword = temp };
            alerts.Resolve($"m365:{sam}");
            return done;
        }
        catch (Exception ex) when (ex is GraphException or HttpRequestException or InvalidOperationException)
        {
            var failed = new M365Action(id, "onboard", sam, upn, "failed", ex.Message, clock.GetUtcNow(), attempts + 1);
            Record(failed);
            alerts.Raise($"m365:{sam}", Severity.Warning, "m365", $"Microsoft 365 setup failed for {sam}", ex.Message, "m365");
            return failed;
        }
    }

    public async Task<M365Action> OffboardAsync(string upnOrSam, CancellationToken ct)
    {
        var s = Settings();
        if (!s.Enabled) throw new InvalidOperationException("Microsoft 365 is turned off.");
        var upn = upnOrSam.Contains('@') ? upnOrSam : await ResolveUpnAsync(s, upnOrSam, ct);
        var steps = new List<string>();
        var id = Guid.NewGuid();
        try
        {
            var u = await CallAsync(s, HttpMethod.Get, $"/users/{Uri.EscapeDataString(upn)}?$select=id,onPremisesSyncEnabled", null, ct, allow404: true)
                    ?? throw new GraphException($"{upn} was not found in Microsoft 365.");
            var synced = u["onPremisesSyncEnabled"]?.GetValue<bool?>() == true;
            if (!synced)
            {
                await CallAsync(s, HttpMethod.Patch, $"/users/{Uri.EscapeDataString(upn)}", new { accountEnabled = false }, ct);
                steps.Add("sign-in blocked");
            }
            else steps.Add("sign-in follows the disabled AD account (synced)");
            await CallAsync(s, HttpMethod.Post, $"/users/{Uri.EscapeDataString(upn)}/revokeSignInSessions", new { }, ct);
            steps.Add("sessions revoked");
            var details = await CallAsync(s, HttpMethod.Get, $"/users/{Uri.EscapeDataString(upn)}/licenseDetails?$select=skuId", null, ct);
            var skus = (details?["value"]?.AsArray() ?? []).Select(x => x?["skuId"]?.GetValue<string>()).OfType<string>().ToArray();
            if (skus.Length > 0)
            {
                await CallAsync(s, HttpMethod.Post, $"/users/{Uri.EscapeDataString(upn)}/assignLicense", new { addLicenses = Array.Empty<object>(), removeLicenses = skus }, ct);
                steps.Add($"{skus.Length} licence(s) removed");
            }
            var done = new M365Action(id, "offboard", upnOrSam, upn, "done", string.Join("; ", steps), clock.GetUtcNow(), 1);
            Record(done);
            return done;
        }
        catch (Exception ex) when (ex is GraphException or HttpRequestException or InvalidOperationException)
        {
            var failed = new M365Action(id, "offboard", upnOrSam, upn, "failed", string.Join("; ", steps.Append(ex.Message)), clock.GetUtcNow(), 1);
            Record(failed);
            alerts.Raise($"m365:{upnOrSam}", Severity.Warning, "m365", $"Microsoft 365 leaver steps failed for {upnOrSam}", ex.Message, "m365");
            return failed;
        }
    }

    private async Task<string> ResolveUpnAsync(M365Settings s, string sam, CancellationToken ct)
    {
        if (s.Mode == "cloud") return $"{Nickname(sam)}@{s.Domain}";
        var u = await directory.GetUserAsync(sam, ct);
        return u.UserPrincipalName ?? throw new InvalidOperationException("The AD user has no UPN.");
    }

    /// <summary>Picks up joiners/leavers recorded by the Lifecycle page since the last run, and retries waiting joiners.</summary>
    public async Task SyncLifecycleAsync(CancellationToken ct)
    {
        var s = Settings();
        if (!s.Enabled) return;
        var log = LoadLog();
        var since = log.LastLifecycleSeen ?? clock.GetUtcNow();
        var fresh = lifecycle.History().Where(r => r.At > since).OrderBy(r => r.At).ToList();
        foreach (var r in fresh)
        {
            if (r.Kind == "onboard" && s.AutoOnboard) await OnboardAsync(r.User, ct);
            else if (r.Kind == "offboard" && s.AutoOffboard) await OffboardAsync(r.User, ct);
            SaveLog(l => l with { LastLifecycleSeen = r.At });
        }
        if (fresh.Count == 0 && log.LastLifecycleSeen is null) SaveLog(l => l with { LastLifecycleSeen = since });
        foreach (var w in LoadLog().Actions.Where(a => a.Kind == "onboard" && a.Status == "waiting").ToList())
        {
            if (w.Attempts >= 48)
            {
                Record(w with { Status = "failed", Detail = "The user never appeared in Microsoft 365 (is directory sync running and the OU in scope?)." });
                alerts.Raise($"m365:{w.User}", Severity.Warning, "m365", $"{w.User} was not synced to Microsoft 365", "Check Entra Connect / Cloud Sync and its OU filter.", "m365");
                continue;
            }
            try { await OnboardAsync(w.User, ct, w.Id, w.Attempts); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogDebug(ex, "M365 retry for {User} failed", w.User); }
        }
    }

    /// <summary>The one-time temporary password of a cloud user just created (shown once, then cleared).</summary>
    public string? TakeTempPassword(Guid id)
    {
        string? temp = null;
        SaveLog(l =>
        {
            var list = l.Actions.Select(a =>
            {
                if (a.Id != id) return a;
                temp = a.TempPassword;
                return a with { TempPassword = null };
            }).ToList();
            return l with { Actions = list };
        });
        return secrets.Unprotect(temp);
    }

    public async Task<IReadOnlyList<M365Sku>> LicencesAsync(CancellationToken ct) => await SkusAsync(Settings(), ct);
}

[SupportedOSPlatform("windows")]
public sealed class M365Worker(M365Service m365, ILogger<M365Worker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(2));
        do
        {
            try
            {
                // New joiners/leavers every 2 minutes; waiting (not yet synced) users are retried in the same call.
                await m365.SyncLifecycleAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Microsoft 365 sync failed"); }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
