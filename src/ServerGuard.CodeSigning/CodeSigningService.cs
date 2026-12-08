using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.Versioning;
using ServerGuard.Infrastructure.Crypto;

namespace ServerGuard.CodeSigning;

/// <summary>One ServerGuard program and its signature.</summary>
public sealed record SignedFile(
    string Role, string Name, string Path, string? Version, bool Exists, bool Signed, bool Valid, string? Problem,
    string? Subject, string? Issuer, string? Thumbprint, DateTimeOffset? NotAfter, DateTimeOffset? TimestampUtc, bool SelfSigned);

/// <summary>
/// Verdict: "signed" (all valid, one publisher), "unsigned" (none signed), "partial" (some unsigned), "invalid" (a signature
/// does not verify), "mixed" (different publishers). Warnings: missing, no-timestamp, self-signed, expiring, expired.
/// <paramref name="Internal"/>: signed by ServerGuard's own signing authority (short-lived certificates: their end date is expected).
/// </summary>
public sealed record CodeSigningOverview(
    string Verdict, IReadOnlyList<string> Warnings, string? Publisher, string? Thumbprint, DateTimeOffset? CertificateExpires,
    IReadOnlyList<SignedFile> Files, bool Internal = false);

[SupportedOSPlatform("windows")]
public sealed class CodeSigningService(TimeProvider clock, SigningAuthority authority)
{
    /// <summary>Renewal reminder: the next build must be signed with a renewed certificate.</summary>
    public static readonly TimeSpan ExpiryWarning = TimeSpan.FromDays(60);

    private readonly ConcurrentDictionary<string, (long Length, DateTime Written, SignedFile File)> _cache = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The programs ServerGuard ships, next to the running ServerGuard.exe.</summary>
    public static IReadOnlyList<(string Role, string Path)> Programs(string installDir, string? self) =>
    [
        ("server", self ?? System.IO.Path.Combine(installDir, "ServerGuard.exe")),
        ("agent", System.IO.Path.Combine(installDir, "agent", "ServerGuard.Agent.exe")),
        ("join", System.IO.Path.Combine(installDir, "join", "ServerGuard.Join.exe")),
    ];

    public CodeSigningOverview Overview()
    {
        var self = Environment.ProcessPath;
        var dir = System.IO.Path.GetDirectoryName(self) ?? AppContext.BaseDirectory;
        return Assess([.. Programs(dir, self).Select(p => Inspect(p.Role, p.Path))], clock.GetUtcNow(), authority.IssuingSubject());
    }

    private SignedFile Inspect(string role, string path)
    {
        var fi = new FileInfo(path);
        if (fi.Exists && _cache.TryGetValue(path, out var c) && c.Length == fi.Length && c.Written == fi.LastWriteTimeUtc) return c.File;
        var a = Authenticode.Inspect(path);
        var version = fi.Exists ? FileVersionInfo.GetVersionInfo(path).ProductVersion?.Split('+')[0] : null;
        var file = new SignedFile(role, fi.Name, path, version, a.Exists, a.Signed, a.Valid, a.Problem, a.Subject, a.Issuer, a.Thumbprint,
            a.NotAfter, a.TimestampUtc, a.SelfSigned);
        if (fi.Exists) _cache[path] = (fi.Length, fi.LastWriteTimeUtc, file);
        return file;
    }

    /// <summary>Verdict and warnings for a set of files (pure: unit-tested).</summary>
    public static CodeSigningOverview Assess(IReadOnlyList<SignedFile> files, DateTimeOffset now, string? internalIssuer = null)
    {
        var present = files.Where(f => f.Exists).ToList();
        var signed = present.Where(f => f.Signed).ToList();
        var thumbs = signed.Select(f => f.Thumbprint).Where(t => t is not null).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var verdict =
            signed.Count == 0 ? "unsigned"
            : signed.Any(f => !f.Valid) ? "invalid"
            : thumbs.Count > 1 ? "mixed"
            : signed.Count < present.Count ? "partial"
            : "signed";
        var warnings = new List<string>();
        if (present.Count < files.Count) warnings.Add("missing");
        if (signed.Any(f => f.TimestampUtc is null)) warnings.Add("no-timestamp");
        if (signed.Any(f => f.SelfSigned)) warnings.Add("self-signed");
        var main = signed.FirstOrDefault(f => f.Role == "server") ?? signed.FirstOrDefault();
        var expires = signed.Where(f => f.NotAfter is not null).Select(f => f.NotAfter!.Value).DefaultIfEmpty().Min();
        // Short-lived certificates from the own authority end within days by design: with a timestamp nothing breaks, and the
        // next build gets a fresh one. Only certificates bought for a year or more need the renewal reminder.
        var isInternal = internalIssuer is not null && signed.Count > 0
                         && signed.All(f => string.Equals(f.Issuer, internalIssuer, StringComparison.OrdinalIgnoreCase));
        if (signed.Count > 0 && expires != default && !isInternal)
        {
            if (expires <= now) warnings.Add("expired");
            else if (expires - now <= ExpiryWarning) warnings.Add("expiring");
        }
        return new CodeSigningOverview(verdict, warnings, main?.Subject, main?.Thumbprint, expires == default ? null : expires, files, isInternal);
    }
}
