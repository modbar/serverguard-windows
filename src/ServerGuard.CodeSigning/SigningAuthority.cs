using System.Numerics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.CodeSigning;

/// <summary>Who the signatures name (like an Artifact Signing certificate profile): CN, O, L, S, C of every certificate issued.</summary>
public sealed record SigningProfile(string PublisherName, string? Organization = null, string? City = null, string? State = null, string? Country = null);

public sealed record CreateAuthorityRequest(SigningProfile Profile, bool Replace = false);

public sealed record IssueRequest(int Days = SigningAuthority.DefaultDays, string? Purpose = null);

/// <summary>One short-lived signing certificate handed out (the private key is never kept).</summary>
public sealed record IssuedCertificate(string Serial, string Thumbprint, string IssuedBy, DateTimeOffset IssuedUtc, DateTimeOffset NotAfter, string? Purpose);

/// <summary>The certificate (with its private key and the issuing CA) as a password-protected .pfx, shown once.</summary>
public sealed record IssuedPfx(string FileName, string PfxBase64, string Password, IssuedCertificate Certificate);

public sealed record AuthorityCertView(string Subject, string Thumbprint, DateTimeOffset NotAfter);

public sealed record AuthorityView(
    bool Exists, SigningProfile? Profile, AuthorityCertView? Root, AuthorityCertView? Issuing, string? IdentityOid, DateTimeOffset? CreatedUtc,
    string? CreatedBy, bool RootTrustedHere, int DefaultDays, IReadOnlyList<IssuedCertificate> Issued);

/// <summary>Stored state: certificates in DER, CA private keys sealed with the machine key (DPAPI).</summary>
public sealed record AuthorityState(
    SigningProfile Profile, string RootCer, string RootKey, string IssuingCer, string IssuingKey, string IdentityOid,
    DateTimeOffset CreatedUtc, string CreatedBy, List<IssuedCertificate> Issued);

/// <summary>
/// A free, in-house copy of how Azure Artifact Signing works: a root CA and an issuing CA that only ServerGuard holds (keys sealed
/// with DPAPI on the server), and code-signing certificates that live 3 days, made fresh for each signing session. A leaked .pfx
/// is useless within days, so there is no revocation list to run, and the timestamp keeps every signature valid after the
/// certificate ends. Like Artifact Signing, each certificate carries an identity EKU next to code signing (a UUID-based OID
/// unique to this authority). Unlike it, the root is trusted only where you install it (the domain), not by Windows everywhere.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class SigningAuthority(SecretBox secrets, TimeProvider clock)
{
    public const int DefaultDays = 3, MaxDays = 30;
    public const string CodeSigningEku = "1.3.6.1.5.5.7.3.3";
    public static readonly TimeSpan RootLife = TimeSpan.FromDays(365 * 20), IssuingLife = TimeSpan.FromDays(365 * 6);

    private readonly string _file = JsonFile.PathOf("codesigning", "authority.json");
    private readonly Lock _gate = new();

    public AuthorityState? State() => JsonFile.Load<AuthorityState>(_file);

    public AuthorityView View()
    {
        var s = State();
        if (s is null) return new(false, null, null, null, null, null, null, false, DefaultDays, []);
        using var root = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(s.RootCer));
        using var issuing = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(s.IssuingCer));
        return new(true, s.Profile, ViewOf(root), ViewOf(issuing), s.IdentityOid, s.CreatedUtc, s.CreatedBy, TrustedHere(root.Thumbprint), DefaultDays,
            [.. s.Issued.OrderByDescending(i => i.IssuedUtc).Take(200)]);
    }

    private static AuthorityCertView ViewOf(X509Certificate2 c) => new(c.Subject, c.Thumbprint, c.NotAfter.ToUniversalTime());

    /// <summary>Is the root in this server's Trusted Root store (so signatures check as valid here)?</summary>
    private static bool TrustedHere(string thumbprint)
    {
        foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            using var store = new X509Store(StoreName.Root, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
            var any = found.Count > 0;
            foreach (var c in found) c.Dispose();
            if (any) return true;
        }
        return false;
    }

    /// <summary>Checks the profile and builds the X.500 name from it (pure: unit-tested).</summary>
    public static X500DistinguishedName SubjectOf(SigningProfile p, string? suffix = null)
    {
        static string? Clean(string? v, string field, int max)
        {
            v = v?.Trim();
            if (string.IsNullOrEmpty(v)) return null;
            if (v.Length > max) throw new ArgumentException($"{field} is too long (at most {max} characters).");
            if (v.Any(char.IsControl)) throw new ArgumentException($"{field} has invalid characters.");
            return v;
        }
        var b = new X500DistinguishedNameBuilder();
        var cn = Clean(p.PublisherName, "Publisher name", 64) ?? throw new ArgumentException("Write the publisher name (the name people see on the signature).");
        var country = Clean(p.Country, "Country", 2)?.ToUpperInvariant();
        if (country is not null && !CountryRx().IsMatch(country)) throw new ArgumentException("Country is a 2-letter code, like EG.");
        if (country is not null) b.AddCountryOrRegion(country);
        if (Clean(p.State, "State", 64) is { } st) b.AddStateOrProvinceName(st);
        if (Clean(p.City, "City", 64) is { } l) b.AddLocalityName(l);
        if (Clean(p.Organization, "Organization", 64) is { } o) b.AddOrganizationName(o);
        b.AddCommonName(suffix is null ? cn : $"{cn} {suffix}");
        return b.Build();
    }

    [GeneratedRegex("^[A-Z]{2}$")]
    private static partial Regex CountryRx();

    /// <summary>A UUID-based OID (ITU-T X.667: no registration needed), unique to this authority: its identity EKU.</summary>
    public static string NewIdentityOid() => "2.25." + new BigInteger(Guid.NewGuid().ToByteArray(bigEndian: true), isUnsigned: true, isBigEndian: true);

    public AuthorityView Create(CreateAuthorityRequest req, string by)
    {
        var rootName = SubjectOf(req.Profile, "Root CA");
        var issuingName = SubjectOf(req.Profile, "Code Signing CA");
        lock (_gate)
        {
            if (State() is not null && !req.Replace)
                throw new InvalidOperationException("The signing authority already exists. Replacing it means trusting the new root on every machine again.");
            var now = clock.GetUtcNow();
            using var rootKey = RSA.Create(4096);
            var rootReq = new CertificateRequest(rootName, rootKey, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1);
            rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 1, true));
            rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
            using var root = rootReq.CreateSelfSigned(now.AddMinutes(-5), now + RootLife);

            using var issuingKey = RSA.Create(4096);
            var issReq = new CertificateRequest(issuingName, issuingKey, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1);
            issReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            issReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            issReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(CodeSigningEku)], false));
            issReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(issReq.PublicKey, false));
            issReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, true, false));
            using var issuing = issReq.Create(root, now.AddMinutes(-5), now + IssuingLife, Serial());

            var state = new AuthorityState(req.Profile, Convert.ToBase64String(root.RawData), Seal(rootKey), Convert.ToBase64String(issuing.RawData),
                Seal(issuingKey), NewIdentityOid(), now, by, []);
            JsonFile.Save(_file, state);
        }
        return View();
    }

    private string Seal(RSA key) => secrets.Protect(Convert.ToBase64String(key.ExportPkcs8PrivateKey()))!;

    private RSA Unseal(string sealedKey)
    {
        var b64 = secrets.Unprotect(sealedKey) ?? throw new CryptographicException("The signing authority key cannot be opened on this machine (it was sealed on another server).");
        var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(b64), out _);
        return rsa;
    }

    private static byte[] Serial()
    {
        var s = RandomNumberGenerator.GetBytes(16);
        s[0] &= 0x7F; // positive
        s[0] |= 0x01; // no leading zero byte
        return s;
    }

    /// <summary>A fresh code-signing certificate (new key pair) valid for <paramref name="req"/>.Days, with the issuing CA, as a .pfx.</summary>
    public IssuedPfx Issue(IssueRequest req, string by)
    {
        if (req.Days is < 1 or > MaxDays) throw new ArgumentException($"A signing certificate lives 1 to {MaxDays} days ({DefaultDays} recommended).");
        var purpose = req.Purpose?.Trim() is { Length: > 0 } p ? p[..Math.Min(p.Length, 200)] : null;
        lock (_gate)
        {
            var s = State() ?? throw new InvalidOperationException("Create the signing authority first.");
            using var issuingPublic = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(s.IssuingCer));
            using var issuingKey = Unseal(s.IssuingKey);
            using var issuing = issuingPublic.CopyWithPrivateKey(issuingKey);
            var now = clock.GetUtcNow();
            var notAfter = now.AddDays(req.Days);
            if (notAfter > issuing.NotAfter.ToUniversalTime()) throw new InvalidOperationException("The issuing CA expires before this certificate would: renew the authority.");

            using var key = RSA.Create(3072);
            var r = new CertificateRequest(SubjectOf(s.Profile), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            r.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            r.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            r.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(CodeSigningEku), new Oid(s.IdentityOid)], false));
            r.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(r.PublicKey, false));
            r.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuing, true, false));
            using var leafPublic = r.Create(issuing, now.AddMinutes(-5), notAfter, Serial());
            using var leaf = leafPublic.CopyWithPrivateKey(key);

            var password = Password();
            using var chainOnly = X509CertificateLoader.LoadCertificate(issuingPublic.RawData);
            var pfx = new X509Certificate2Collection { leaf, chainOnly }.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);
            var issued = new IssuedCertificate(leaf.SerialNumber, leaf.Thumbprint, by, now, leaf.NotAfter.ToUniversalTime(), purpose);
            s.Issued.Add(issued);
            JsonFile.Save(_file, s with { Issued = [.. s.Issued.OrderByDescending(i => i.IssuedUtc).Take(500)] });
            return new IssuedPfx($"serverguard-signing-{now:yyyyMMdd-HHmm}.pfx", Convert.ToBase64String(pfx), password, issued);
        }
    }

    private static string Password()
    {
        const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        return string.Create(24, 0, (span, _) => { for (var i = 0; i < span.Length; i++) span[i] = chars[RandomNumberGenerator.GetInt32(chars.Length)]; });
    }

    /// <summary>The root or issuing CA certificate (DER) to install as trusted.</summary>
    public byte[] Certificate(bool root)
    {
        var s = State() ?? throw new KeyNotFoundException("There is no signing authority yet.");
        return Convert.FromBase64String(root ? s.RootCer : s.IssuingCer);
    }

    /// <summary>The issuing CA's subject, to recognize files signed by this authority.</summary>
    public string? IssuingSubject()
    {
        var s = State();
        if (s is null) return null;
        using var c = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(s.IssuingCer));
        return c.Subject;
    }
}
