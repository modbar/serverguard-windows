using System.Text;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;

namespace ServerGuard.Core.Tests;

public class PsCommandTests
{
    [Theory]
    [InlineData("Get-ADUser; Remove-Item C:\\")]
    [InlineData("iex")]
    [InlineData("Get-ADUser | Out-File x")]
    [InlineData("& calc")]
    public void Rejects_non_cmdlet_names(string name) =>
        Assert.Throws<ArgumentException>(() => PsCommand.Of(name));

    [Theory]
    [InlineData("Name; whoami")]
    [InlineData("-Force")]
    [InlineData("a b")]
    public void Rejects_bad_parameter_names(string param) =>
        Assert.Throws<ArgumentException>(() => PsCommand.Of("Get-ADUser").With(param, "x"));

    [Fact]
    public void Describe_redacts_secrets()
    {
        var text = PsCommand.Of("Set-ADAccountPassword")
            .With("Identity", "jdoe")
            .With("NewPassword", "SuperSecret!1")
            .Switch("Reset")
            .Describe();

        Assert.DoesNotContain("SuperSecret", text);
        Assert.Contains("-NewPassword ***", text);
        Assert.Contains("-Identity 'jdoe'", text);
        Assert.Contains("-Reset", text);
    }
}

public class TotpTests
{
    // RFC 6238 Appendix B test vectors (SHA1), truncated to 6 digits.
    private static readonly byte[] RfcSecret = Encoding.ASCII.GetBytes("12345678901234567890");

    [Theory]
    [InlineData(59L, "287082")]
    [InlineData(1111111109L, "081804")]
    [InlineData(1234567890L, "005924")]
    [InlineData(2000000000L, "279037")]
    public void Matches_rfc_vectors(long unix, string expected) =>
        Assert.Equal(expected, Totp.Compute(RfcSecret, DateTimeOffset.FromUnixTimeSeconds(unix)));

    [Fact]
    public void Verify_accepts_adjacent_window_and_rejects_far_codes()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var secret = Totp.GenerateSecret();
        Assert.True(Totp.Verify(secret, Totp.Compute(secret, now.AddSeconds(-30)), now));
        Assert.False(Totp.Verify(secret, Totp.Compute(secret, now.AddMinutes(-5)), now));
        Assert.False(Totp.Verify(secret, "12345", now));
        Assert.False(Totp.Verify(secret, "abcdef", now));
    }

    [Fact]
    public void Base32_roundtrip()
    {
        var data = Totp.GenerateSecret();
        Assert.Equal(data, Base32.Decode(Base32.Encode(data)));
    }
}
