using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using ServerGuard.CodeSigning;
using ServerGuard.Infrastructure.Crypto;
using ServerGuard.Join;
using ServerGuard.Software;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class CodeSigningTests
{
    /// <summary>A Microsoft-signed DLL that is always present: the .NET runtime itself.</summary>
    private static string SignedDll => Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "coreclr.dll");

    private static long SecurityDirectory(byte[] pe)
    {
        var nt = BitConverter.ToInt32(pe, 0x3C);
        return nt + 24 + (BitConverter.ToUInt16(pe, nt + 24) == 0x20B ? 112 : 96) + 4 * 8;
    }

    [Fact]
    public void Reads_a_real_signature_and_spots_tampering()
    {
        var info = Authenticode.Inspect(SignedDll);
        Assert.True(info.Signed);
        Assert.True(info.Valid, info.Problem);
        Assert.Contains("Microsoft", info.Subject);
        Assert.NotNull(info.TimestampUtc);
        Assert.NotNull(info.Thumbprint);
        Assert.False(info.SelfSigned);
        Assert.True(info.NotAfter > info.NotBefore);

        using var dir = new TempDir();
        var bytes = File.ReadAllBytes(SignedDll);

        var changed = (byte[])bytes.Clone();
        changed[changed.Length / 3] ^= 0xFF; // inside the code, not the signature
        File.WriteAllBytes(dir.File("changed.dll"), changed);
        var c = Authenticode.Inspect(dir.File("changed.dll"));
        Assert.True(c.Signed);
        Assert.False(c.Valid);
        Assert.Equal(info.Thumbprint, c.Thumbprint); // the signer is still readable, but it no longer matches the file
        Assert.Equal("the file was changed after signing", c.Problem);

        var stripped = (byte[])bytes.Clone();
        Array.Clear(stripped, (int)SecurityDirectory(stripped), 8);
        File.WriteAllBytes(dir.File("stripped.dll"), stripped);
        var s = Authenticode.Inspect(dir.File("stripped.dll"));
        Assert.True(s.Exists);
        Assert.False(s.Signed);
        Assert.Equal("not signed", s.Problem);

        File.WriteAllText(dir.File("text.exe"), "MZ but not really a program");
        Assert.False(Authenticode.Inspect(dir.File("text.exe")).Signed);
        Assert.False(Authenticode.Inspect(dir.File("nothing.exe")).Exists);
        using var empty = new MemoryStream();
        Assert.Null(Authenticode.ReadSignatureBlob(empty));
    }

    private static readonly DateTimeOffset Now = new(2026, 12, 8, 10, 0, 0, TimeSpan.Zero);

    private static SignedFile F(string role, bool exists = true, bool signed = true, bool valid = true, string thumb = "AA",
        int daysLeft = 300, bool stamped = true, bool self = false) =>
        new(role, role + ".exe", @"C:\x\" + role + ".exe", "1.10.0", exists, exists && signed, exists && signed && valid, valid ? null : "bad",
            signed ? "CN=Company" : null, signed ? "CN=CA" : null, signed ? thumb : null, signed ? Now.AddDays(daysLeft) : null,
            signed && stamped ? Now.AddDays(-1) : null, self);

    [Fact]
    public void Verdicts_and_warnings()
    {
        var ok = CodeSigningService.Assess([F("server"), F("agent"), F("join")], Now);
        Assert.Equal("signed", ok.Verdict);
        Assert.Empty(ok.Warnings);
        Assert.Equal("AA", ok.Thumbprint);
        Assert.Equal(Now.AddDays(300), ok.CertificateExpires);

        Assert.Equal("unsigned", CodeSigningService.Assess([F("server", signed: false), F("agent", signed: false), F("join", signed: false)], Now).Verdict);
        Assert.Equal("partial", CodeSigningService.Assess([F("server"), F("agent", signed: false), F("join")], Now).Verdict);
        Assert.Equal("invalid", CodeSigningService.Assess([F("server"), F("agent", valid: false), F("join", thumb: "BB")], Now).Verdict);
        Assert.Equal("mixed", CodeSigningService.Assess([F("server"), F("agent", thumb: "BB"), F("join")], Now).Verdict);

        var dev = CodeSigningService.Assess([F("server", signed: false), F("agent", exists: false), F("join", exists: false)], Now);
        Assert.Equal("unsigned", dev.Verdict);
        Assert.Equal(["missing"], dev.Warnings);
        Assert.Null(dev.CertificateExpires);

        var w = CodeSigningService.Assess([F("server", daysLeft: 20, stamped: false, self: true), F("agent"), F("join")], Now);
        Assert.Equal(["no-timestamp", "self-signed", "expiring"], w.Warnings);
        Assert.Contains("expired", CodeSigningService.Assess([F("server", daysLeft: -1)], Now).Warnings);
    }

    [Fact]
    public void Join_tool_only_installs_an_agent_from_its_own_publisher()
    {
        Assert.True(AgentSignature.Check("NotSigned||NotSigned|").Ok); // unsigned build: nothing to compare
        Assert.True(AgentSignature.Check("Valid|ABC|Valid|abc\r\n").Ok);
        Assert.False(AgentSignature.Check("Valid|ABC|NotSigned|").Ok);
        Assert.False(AgentSignature.Check("Valid|ABC|HashMismatch|ABC").Ok);
        var other = AgentSignature.Check("Valid|ABC|Valid|DEF");
        Assert.False(other.Ok);
        Assert.Contains("DEF", other.Note);
        Assert.False(AgentSignature.Check("").Ok);
    }

    [Fact]
    public void Rollout_script_pins_the_agent_signer()
    {
        const string thumb = "0123456789abcdef0123456789abcdef01234567";
        var s = AgentRollout.InstallScript("https://dc1.corp.contoso.com:8443", "ABCD-1234-EFGH", null, thumb);
        Assert.Contains("if ('0123456789ABCDEF0123456789ABCDEF01234567') {", s);
        Assert.Contains("$sig.SignerCertificate.Thumbprint -ne '0123456789ABCDEF0123456789ABCDEF01234567'", s);
        Assert.True(s.IndexOf("Copy-Item", StringComparison.Ordinal) < s.IndexOf("Get-AuthenticodeSignature", StringComparison.Ordinal));
        Assert.True(s.IndexOf("Get-AuthenticodeSignature", StringComparison.Ordinal) < s.IndexOf("& $copy @arguments", StringComparison.Ordinal));
        Assert.Contains("if ('') {", AgentRollout.InstallScript("https://dc1:8443", "ABCD-1234", null)); // unsigned agent: no check
        Assert.Throws<ArgumentException>(() => AgentRollout.InstallScript("https://dc1:8443", "ABCD-1234", null, "x'; calc; '"));
    }
}
