using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using QRCoder;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Operations.SelfService;

public sealed class ResetEnrollment
{
    public string User { get; set; } = "";
    /// <summary>The authenticator secret, DPAPI-protected.</summary>
    public string Secret { get; set; } = "";
    public DateTimeOffset EnrolledUtc { get; set; }
    public string By { get; set; } = "";
    public bool Confirmed { get; set; }
    public DateTimeOffset? LastResetUtc { get; set; }
}

public sealed record EnrollmentInfo(string User, DateTimeOffset EnrolledUtc, string By, bool Confirmed, DateTimeOffset? LastResetUtc);

public sealed record ResetOverview(bool Enabled, IReadOnlyList<EnrollmentInfo> Enrollments);

public sealed record EnrollStart(string User, string OtpauthUri, string QrPng, string Secret);

public sealed record SelfResetRequest(string User, string Code, string NewPassword);

/// <summary>Raised for a refused reset; the message is safe to show (it never tells whether the account exists).</summary>
public sealed class ResetRefusedException(string message) : Exception(message);

/// <summary>
/// Self-service password reset: an employee who forgot the password (or is locked out) opens https://SERVER/reset,
/// enters the user name, the 6-digit code from the authenticator app on the phone, and a new password. The phone is
/// registered once — by IT (Users / Joiners) or by the employee on a domain PC at /reset/enroll. Privileged accounts
/// (adminCount = 1: Domain Admins and other protected groups) are never reset this way. Attempts are rate-limited.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class PasswordResetService(DirectoryService directory, IPowerShellExecutor ps, SecretBox secrets, TimeProvider clock)
{
    private const int MaxUserFailures = 5;
    private const int MaxIpAttempts = 20;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

    private sealed class Doc
    {
        public bool Enabled { get; set; }
        public List<ResetEnrollment> Enrollments { get; set; } = [];
    }

    private readonly string _file = JsonFile.PathOf("operations", "password-reset.json");
    private readonly Lock _gate = new();
    private readonly ConcurrentDictionary<string, (int Count, DateTimeOffset Since)> _userFailures = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (int Count, DateTimeOffset Since)> _ipAttempts = new();
    private readonly ConcurrentDictionary<string, string> _usedCodes = new(StringComparer.OrdinalIgnoreCase);

    private Doc Load() => JsonFile.Load<Doc>(_file) ?? new Doc();

    [GeneratedRegex(@"^[A-Za-z0-9._\-]{1,20}$")]
    private static partial Regex SamRx();

    /// <summary>"CONTOSO\sara", "sara@contoso.com" or "sara" → "sara" (pure, unit-tested). Null when it cannot be a user name.</summary>
    public static string? NormalizeUser(string? input)
    {
        var u = (input ?? "").Trim();
        if (u.Contains('\\')) u = u[(u.LastIndexOf('\\') + 1)..];
        if (u.Contains('@')) u = u[..u.IndexOf('@')];
        return SamRx().IsMatch(u) ? u.ToLowerInvariant() : null;
    }

    public ResetOverview Overview()
    {
        var d = Load();
        return new ResetOverview(d.Enabled, d.Enrollments.OrderBy(e => e.User)
            .Select(e => new EnrollmentInfo(e.User, e.EnrolledUtc, e.By, e.Confirmed, e.LastResetUtc)).ToList());
    }

    public void SetEnabled(bool enabled)
    {
        lock (_gate)
        {
            var d = Load();
            d.Enabled = enabled;
            JsonFile.Save(_file, d);
        }
    }

    public bool IsEnrolled(string user) => NormalizeUser(user) is { } u && Load().Enrollments.Any(e => e.User == u && e.Confirmed);

    /// <summary>Creates a new authenticator secret for the user (replacing any previous phone).</summary>
    /// <param name="confirmed">True when IT registers the phone in person; false for self-registration (confirmed by a first code).</param>
    public async Task<EnrollStart> EnrollAsync(string user, string by, bool confirmed, CancellationToken ct)
    {
        var u = NormalizeUser(user) ?? throw new ArgumentException("Invalid user name.");
        var ad = await directory.GetUserAsync(u, ct); // must exist
        var secret = Totp.GenerateSecret();
        lock (_gate)
        {
            var d = Load();
            d.Enrollments.RemoveAll(e => e.User == u);
            d.Enrollments.Add(new ResetEnrollment
            {
                User = u, Secret = secrets.Protect(Convert.ToBase64String(secret))!, EnrolledUtc = clock.GetUtcNow(), By = by, Confirmed = confirmed,
            });
            JsonFile.Save(_file, d);
        }
        var uri = Totp.BuildProvisioningUri(secret, ad.UserPrincipalName ?? u, "ServerGuard reset");
        return new EnrollStart(u, uri, QrDataUrl(uri), Base32.Encode(secret));
    }

    public static string QrDataUrl(string text)
    {
        using var gen = new QRCodeGenerator();
        using var data = gen.CreateQrCode(text, QRCodeGenerator.ECCLevel.M);
        return "data:image/png;base64," + Convert.ToBase64String(new PngByteQRCode(data).GetGraphic(6));
    }

    /// <summary>Self-registration: the first code from the phone proves it was added correctly.</summary>
    public bool Confirm(string user, string code)
    {
        var u = NormalizeUser(user);
        lock (_gate)
        {
            var d = Load();
            var e = d.Enrollments.FirstOrDefault(x => x.User == u);
            if (e is null || !Totp.Verify(Convert.FromBase64String(secrets.Unprotect(e.Secret)!), code.Trim(), clock.GetUtcNow())) return false;
            e.Confirmed = true;
            JsonFile.Save(_file, d);
            return true;
        }
    }

    public bool Remove(string user)
    {
        var u = NormalizeUser(user);
        lock (_gate)
        {
            var d = Load();
            if (d.Enrollments.RemoveAll(e => e.User == u) == 0) return false;
            JsonFile.Save(_file, d);
            return true;
        }
    }

    private bool Limited(ConcurrentDictionary<string, (int Count, DateTimeOffset Since)> map, string key, int max)
    {
        var now = clock.GetUtcNow();
        return map.TryGetValue(key, out var v) && now - v.Since < Window && v.Count >= max;
    }

    private void Count(ConcurrentDictionary<string, (int Count, DateTimeOffset Since)> map, string key)
    {
        var now = clock.GetUtcNow();
        map.AddOrUpdate(key, (1, now), (_, v) => now - v.Since < Window ? (v.Count + 1, v.Since) : (1, now));
    }

    /// <returns>The user name that was reset.</returns>
    public async Task<string> ResetAsync(SelfResetRequest req, string ip, CancellationToken ct)
    {
        const string wrong = "The user name or the code is not correct.";
        if (!Load().Enabled) throw new ResetRefusedException("Self-service password reset is not enabled. Please contact IT.");
        if (Limited(_ipAttempts, ip, MaxIpAttempts)) throw new ResetRefusedException("Too many attempts. Try again in 15 minutes.");
        Count(_ipAttempts, ip);
        var u = NormalizeUser(req.User) ?? throw new ResetRefusedException(wrong);
        if (Limited(_userFailures, u, MaxUserFailures)) throw new ResetRefusedException("Too many wrong codes for this account. Try again in 15 minutes or contact IT.");

        var code = (req.Code ?? "").Trim();
        var e = Load().Enrollments.FirstOrDefault(x => x.User == u && x.Confirmed);
        var ok = e is not null && Totp.Verify(Convert.FromBase64String(secrets.Unprotect(e.Secret)!), code, clock.GetUtcNow())
                 && !(_usedCodes.TryGetValue(u, out var used) && used == code); // a code works once
        if (!ok)
        {
            Count(_userFailures, u);
            throw new ResetRefusedException(wrong);
        }
        if (string.IsNullOrEmpty(req.NewPassword) || req.NewPassword.Length < 8) throw new ResetRefusedException("The new password must be at least 8 characters.");

        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADUser").FromModule("ActiveDirectory").With("Identity", u).With("Properties", new[] { "adminCount", "Enabled" }), ct);
        var o = r.Objects.FirstOrDefault() ?? throw new ResetRefusedException(wrong);
        if (o.Int("adminCount") == 1) throw new ResetRefusedException("This is an administrator account: it cannot be reset here. Please contact IT.");
        if (!o.Bool("Enabled")) throw new ResetRefusedException("This account is disabled. Please contact IT.");

        try { await directory.ResetPasswordAsync(u, new ResetPasswordRequest(req.NewPassword, ChangePasswordAtLogon: false, Unlock: true), ct); }
        catch (Exception ex) when (ex is PowerShellExecutionException or DirectoryValidationException)
        {
            throw new ResetRefusedException("The new password does not meet the company's password rules (length, complexity or a recently used password). Choose another one.");
        }
        _usedCodes[u] = code;
        _userFailures.TryRemove(u, out _);
        lock (_gate)
        {
            var d = Load();
            if (d.Enrollments.FirstOrDefault(x => x.User == u) is { } en) en.LastResetUtc = clock.GetUtcNow();
            JsonFile.Save(_file, d);
        }
        return u;
    }
}
