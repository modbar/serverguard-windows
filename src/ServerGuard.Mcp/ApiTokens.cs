using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Mcp;

/// <summary>What an AI agent's token may do. Every tool checks its scope; activity data needs its own scope.</summary>
public static class McpScopes
{
    public const string Read = "read";          // dashboards, devices, users, alerts, security, backups (no personal browsing data)
    public const string Manage = "manage";      // actions: acknowledge, unlock/disable user, device commands, block IP, run backup
    public const string Activity = "activity";  // employee activity and website insights (personal data)

    public static readonly IReadOnlySet<string> All = new HashSet<string> { Read, Manage, Activity };
}

public sealed class ApiToken
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    /// <summary>SHA-256 of the secret; the secret itself is shown once and never stored.</summary>
    public string Hash { get; set; } = "";
    public string Prefix { get; set; } = "";
    public List<string> Scopes { get; set; } = [];
    public string CreatedBy { get; set; } = "";
    public DateTimeOffset CreatedUtc { get; set; }
    public DateTimeOffset? ExpiresUtc { get; set; }
    public DateTimeOffset? LastUsedUtc { get; set; }
    public string? LastUsedFrom { get; set; }
}

public sealed record ApiTokenView(Guid Id, string Name, string Prefix, IReadOnlyList<string> Scopes, string CreatedBy, DateTimeOffset CreatedUtc,
    DateTimeOffset? ExpiresUtc, DateTimeOffset? LastUsedUtc, string? LastUsedFrom, bool Expired);

public sealed record NewApiToken(string Name, IReadOnlyList<string> Scopes, int? Days);

public sealed record CreatedApiToken(ApiTokenView Token, string Secret);

public sealed class ApiTokenStore(TimeProvider clock)
{
    public const string SecretPrefix = "sgm_";
    private readonly string _file = JsonFile.PathOf("mcp", "tokens.json");
    private readonly Lock _gate = new();

    private List<ApiToken> Load() => JsonFile.Load<List<ApiToken>>(_file) ?? [];

    public IReadOnlyList<ApiTokenView> List()
    {
        var now = clock.GetUtcNow();
        lock (_gate) return Load().OrderByDescending(t => t.CreatedUtc).Select(t => View(t, now)).ToList();
    }

    private static ApiTokenView View(ApiToken t, DateTimeOffset now) =>
        new(t.Id, t.Name, t.Prefix, t.Scopes, t.CreatedBy, t.CreatedUtc, t.ExpiresUtc, t.LastUsedUtc, t.LastUsedFrom, t.ExpiresUtc is { } e && e <= now);

    public CreatedApiToken Create(NewApiToken req, string createdBy)
    {
        var name = (req.Name ?? "").Trim();
        if (name.Length is 0 or > 64) throw new ArgumentException("Token name is required (max 64 characters).");
        var scopes = (req.Scopes ?? []).Select(s => s.Trim().ToLowerInvariant()).Distinct().ToList();
        if (scopes.Count == 0 || scopes.Any(s => !McpScopes.All.Contains(s))) throw new ArgumentException("Choose at least one valid scope (read, manage, activity).");
        if (req.Days is < 1 or > 3650) throw new ArgumentException("Validity must be 1-3650 days.");
        var secret = SecretPrefix + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var now = clock.GetUtcNow();
        var token = new ApiToken
        {
            Name = name, Hash = Hash(secret), Prefix = secret[..(SecretPrefix.Length + 6)], Scopes = scopes, CreatedBy = createdBy, CreatedUtc = now,
            ExpiresUtc = req.Days is { } d ? now.AddDays(d) : null,
        };
        lock (_gate)
        {
            var list = Load();
            if (list.Any(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase))) throw new ArgumentException($"A token named '{name}' already exists.");
            list.Add(token);
            JsonFile.Save(_file, list);
        }
        return new CreatedApiToken(View(token, now), secret);
    }

    public bool Revoke(Guid id)
    {
        lock (_gate)
        {
            var list = Load();
            var removed = list.RemoveAll(t => t.Id == id) > 0;
            if (removed) JsonFile.Save(_file, list);
            return removed;
        }
    }

    /// <summary>The valid, unexpired token for this secret (constant-time compare), recording when and where it was used.</summary>
    public ApiToken? Validate(string? secret, string? remoteIp)
    {
        if (secret is null || !secret.StartsWith(SecretPrefix, StringComparison.Ordinal) || secret.Length > 200) return null;
        var hash = Encoding.ASCII.GetBytes(Hash(secret));
        var now = clock.GetUtcNow();
        lock (_gate)
        {
            var list = Load();
            ApiToken? found = null;
            foreach (var t in list)
                if (CryptographicOperations.FixedTimeEquals(hash, Encoding.ASCII.GetBytes(t.Hash))) found = t;
            if (found is null || found.ExpiresUtc is { } e && e <= now) return null;
            // Persist "last used" at most once a minute (agents call often).
            if (found.LastUsedUtc is null || now - found.LastUsedUtc > TimeSpan.FromMinutes(1) || found.LastUsedFrom != remoteIp)
            {
                found.LastUsedUtc = now;
                found.LastUsedFrom = remoteIp;
                JsonFile.Save(_file, list);
            }
            return found;
        }
    }

    private static string Hash(string secret) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
}

/// <summary>"Authorization: Bearer sgm_..." for the MCP endpoint only (the dashboard keeps Windows sign-in + MFA).</summary>
public sealed class ApiTokenAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder, ApiTokenStore tokens)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "ServerGuardApiToken";
    public const string ScopeClaim = "sg_scope";
    public const string TokenIdClaim = "sg_token";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var header = Request.Headers.Authorization.ToString();
        if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return Task.FromResult(AuthenticateResult.NoResult());
        var token = tokens.Validate(header[7..].Trim(), Context.Connection.RemoteIpAddress?.ToString());
        if (token is null) return Task.FromResult(AuthenticateResult.Fail("Invalid or expired API token."));
        var claims = new List<Claim> { new(ClaimTypes.Name, $"mcp:{token.Name}"), new(TokenIdClaim, token.Id.ToString()) };
        claims.AddRange(token.Scopes.Select(s => new Claim(ScopeClaim, s)));
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, SchemeName));
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, SchemeName)));
    }
}
