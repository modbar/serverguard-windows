using System.Runtime.Versioning;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Http;
using ServerGuard.CodeSigning;
using ServerGuard.Core.Security;
using ServerGuard.Governance.Approvals;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Join;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class SigningAuthorityTests : IDisposable
{
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _dir = new();
    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 12, 8, 10, 0, 0, TimeSpan.Zero));

    public SigningAuthorityTests() => JsonFile.DataDirectory = _dir.Path;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }

    private static readonly SigningProfile Profile = new("Contoso", "Contoso Co", "Cairo", null, "eg");

    [Fact]
    public void Profile_is_checked()
    {
        Assert.Equal("C=EG, L=Cairo, O=Contoso Co, CN=Contoso Root CA", SigningAuthority.SubjectOf(Profile, "Root CA").Name);
        Assert.Throws<ArgumentException>(() => SigningAuthority.SubjectOf(new SigningProfile(" ")));
        Assert.Throws<ArgumentException>(() => SigningAuthority.SubjectOf(Profile with { Country = "Egypt" }));
        Assert.Throws<ArgumentException>(() => SigningAuthority.SubjectOf(Profile with { City = "a\nb" }));
        Assert.StartsWith("2.25.", SigningAuthority.NewIdentityOid());
        Assert.NotEqual(SigningAuthority.NewIdentityOid(), SigningAuthority.NewIdentityOid());
    }

    [Fact]
    public void Issues_short_lived_code_signing_certificates_that_chain_to_its_root()
    {
        var box = new SecretBox(new FakeMachineProtector());
        var ca = new SigningAuthority(box, _clock);
        Assert.False(ca.View().Exists);
        Assert.Throws<InvalidOperationException>(() => ca.Issue(new IssueRequest(), "admin"));

        var v = ca.Create(new CreateAuthorityRequest(Profile), "CONTOSO\\admin");
        Assert.True(v.Exists);
        Assert.Contains("CN=Contoso Root CA", v.Root!.Subject);
        Assert.Contains("CN=Contoso Code Signing CA", v.Issuing!.Subject);
        Assert.Throws<InvalidOperationException>(() => ca.Create(new CreateAuthorityRequest(Profile), "admin")); // never replaced by accident

        // The CA keys are sealed on disk, never in the clear.
        var json = File.ReadAllText(Path.Combine(_dir.Path, "codesigning", "authority.json"));
        Assert.DoesNotContain("MII", json.Split("\"rootKey\"")[1].Split(',')[0]);

        Assert.Throws<ArgumentException>(() => ca.Issue(new IssueRequest(0), "admin"));
        Assert.Throws<ArgumentException>(() => ca.Issue(new IssueRequest(31), "admin"));
        var issued = ca.Issue(new IssueRequest(Purpose: "build 1.12"), "CONTOSO\\admin");
        Assert.Equal(24, issued.Password.Length);
        Assert.EndsWith(".pfx", issued.FileName);

        var all = X509CertificateLoader.LoadPkcs12Collection(Convert.FromBase64String(issued.PfxBase64), issued.Password);
        Assert.Equal(2, all.Count);
        using var leaf = all.Single(c => c.HasPrivateKey);
        using var issuing = all.Single(c => !c.HasPrivateKey);
        Assert.Equal("C=EG, L=Cairo, O=Contoso Co, CN=Contoso", leaf.Subject);
        Assert.Equal(_clock.GetUtcNow().AddDays(3), leaf.NotAfter.ToUniversalTime(), TimeSpan.FromSeconds(1));
        Assert.Equal(3072, leaf.GetRSAPublicKey()!.KeySize);
        var eku = leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value).ToList();
        Assert.Equal([SigningAuthority.CodeSigningEku, ca.State()!.IdentityOid], eku);
        Assert.False(leaf.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);

        // Chains to the authority's root for code signing (trusting only that root, like a domain PC after the root is published).
        using var root = X509CertificateLoader.LoadCertificate(ca.Certificate(root: true));
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.ExtraStore.Add(issuing);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(SigningAuthority.CodeSigningEku));
        chain.ChainPolicy.VerificationTime = _clock.GetUtcNow().UtcDateTime;
        Assert.True(chain.Build(leaf), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));
        Assert.Equal(3, chain.ChainElements.Count);

        // A signature made with it verifies with the public certificate.
        var data = Encoding.UTF8.GetBytes("ServerGuard.exe");
        var sig = leaf.GetRSAPrivateKey()!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        Assert.True(leaf.GetRSAPublicKey()!.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // Every certificate gets a new key pair, and each one handed out is on record (without its key).
        var second = ca.Issue(new IssueRequest(1), "admin");
        Assert.NotEqual(issued.Certificate.Thumbprint, second.Certificate.Thumbprint);
        Assert.Equal(2, ca.View().Issued.Count);
        Assert.DoesNotContain(issued.Password, File.ReadAllText(Path.Combine(_dir.Path, "codesigning", "authority.json")));

        // Files it signed are recognized: their short life is expected, so no renewal warning.
        var subject = ca.IssuingSubject();
        SignedFile F(string role) => new(role, role + ".exe", role, "1", true, true, true, null, leaf.Subject, subject, leaf.Thumbprint,
            leaf.NotAfter, _clock.GetUtcNow(), false);
        var o = CodeSigningService.Assess([F("server"), F("agent"), F("join")], _clock.GetUtcNow().AddDays(10), subject);
        Assert.True(o.Internal);
        Assert.Empty(o.Warnings);
        Assert.Contains("expired", CodeSigningService.Assess([F("server")], _clock.GetUtcNow().AddDays(10)).Warnings); // a bought certificate would warn

        // Sealed with another machine's key: refuses instead of using a broken key.
        var other = new SigningAuthority(new SecretBox(new OtherProtector()), _clock);
        Assert.Throws<CryptographicException>(() => other.Issue(new IssueRequest(), "admin"));

        var replaced = ca.Create(new CreateAuthorityRequest(Profile, Replace: true), "admin");
        Assert.NotEqual(v.Root.Thumbprint, replaced.Root!.Thumbprint);
        Assert.Empty(replaced.Issued);
    }

    private sealed class OtherProtector : Core.Crypto.IMachineKeyProtector
    {
        public byte[] Protect(byte[] data) => data;
        public byte[] Unprotect(byte[] data) => throw new CryptographicException("not this machine");
    }

    [Fact]
    public void Join_tool_accepts_a_renewed_certificate_from_the_same_ca()
    {
        const string pub = "CN=Contoso, O=Contoso Co / CN=Contoso Code Signing CA";
        Assert.True(AgentSignature.Check($"Valid|AAA|Valid|BBB|{pub}|{pub}").Ok);
        Assert.False(AgentSignature.Check($"Valid|AAA|Valid|BBB|{pub}|CN=Contoso / CN=Someone Else CA").Ok);
        Assert.False(AgentSignature.Check($"Valid|AAA|HashMismatch|BBB|{pub}|{pub}").Ok);
        Assert.False(AgentSignature.Check("Valid|AAA|Valid|BBB||").Ok);
    }

    [Fact]
    public async Task Administrators_skip_approvals_only_when_switched_on()
    {
        var approvals = new ApprovalService(BitLockerServiceTests.Alerts(), _clock);
        approvals.SaveSettings(new ApprovalSettings(["offboard"], [Roles.SuperAdmin]));
        var audit = new ListAuditLog();
        var ran = 0;
        var mw = new ApprovalMiddleware(_ => { ran++; return Task.CompletedTask; });

        HttpContext Call(string user, string role)
        {
            var ctx = new DefaultHttpContext();
            ctx.Request.Method = "POST";
            ctx.Request.Path = "/api/lifecycle/offboard";
            ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{\"user\":\"sara\"}"));
            ctx.Response.Body = new MemoryStream();
            ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, user), new Claim("sg:role", role)], "test"));
            return ctx;
        }

        var held = Call("CONTOSO\\boss", Roles.SuperAdmin);
        await mw.InvokeAsync(held, approvals, audit);
        Assert.Equal(StatusCodes.Status202Accepted, held.Response.StatusCode);
        Assert.Equal(0, ran);

        approvals.SaveSettings(approvals.Settings() with { AdminsSkip = true });
        var admin = Call("CONTOSO\\boss", Roles.SuperAdmin);
        await mw.InvokeAsync(admin, approvals, audit);
        Assert.Equal(1, ran);
        Assert.Contains(audit.Events, e => e.Action == "approval.skip" && e.Target == "offboard" && e.Actor == "CONTOSO\\boss");

        var operatorCall = Call("CONTOSO\\ali", Roles.DirectoryOperator); // everyone else is still held
        await mw.InvokeAsync(operatorCall, approvals, audit);
        Assert.Equal(StatusCodes.Status202Accepted, operatorCall.Response.StatusCode);
        Assert.Equal(1, ran);

        Assert.True(approvals.Settings().Skips([Roles.SuperAdmin]));
        Assert.False(approvals.Settings().Skips([Roles.SecurityOperator]));
        Assert.False(new ApprovalSettings().Skips([Roles.SuperAdmin]));
    }
}
