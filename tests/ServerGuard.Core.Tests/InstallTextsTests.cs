using System.Runtime.Versioning;
using ServerGuard.Agent.Install;
using ServerGuard.Core.Software;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class InstallTextsTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Every_reason_has_a_sentence(bool arabic)
    {
        foreach (var r in InstallReasons.All.Concat(["badRequest", "badSession"]))
        {
            var t = InstallTexts.Reason(r, arabic);
            Assert.False(string.IsNullOrWhiteSpace(t));
            Assert.NotEqual(InstallTexts.Reason("something-else", arabic), t);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void No_text_is_empty(bool arabic)
    {
        var texts = InstallTexts.For(arabic);
        foreach (var p in typeof(InstallTexts).GetProperties().Where(p => p.PropertyType == typeof(string)))
            Assert.False(string.IsNullOrWhiteSpace((string?)p.GetValue(texts)), p.Name);
        Assert.Equal(arabic, texts.RightToLeft);
    }

    [Fact]
    public void Arabic_and_english_differ()
    {
        Assert.NotEqual(InstallTexts.For(true).Install, InstallTexts.For(false).Install);
        Assert.Contains("{0}", InstallTexts.For(true).BelongsTo);
        Assert.Contains("{0}", InstallTexts.For(false).BelongsTo);
    }
}
