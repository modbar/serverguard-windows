using System.Runtime.Versioning;
using System.Xml.Linq;
using ServerGuard.Shortcuts;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class PortalShortcutTests
{
    private static readonly DateTime When = new(2026, 12, 12, 9, 0, 0, DateTimeKind.Utc);
    private const string Icon = @"\\corp.contoso.com\SYSVOL\corp.contoso.com\Policies\{X}\User\Preferences\Shortcuts\portal.ico";

    [Theory]
    [InlineData("https://dc1.corp.contoso.com:8443", "https://dc1.corp.contoso.com:8443")]
    [InlineData(" https://dc1.corp.contoso.com:8443/ ", "https://dc1.corp.contoso.com:8443")]
    [InlineData("https://dc1.corp.contoso.com:8443/portal", "https://dc1.corp.contoso.com:8443")]
    [InlineData("https://dc1.corp.contoso.com:443", "https://dc1.corp.contoso.com")]
    public void Server_url_is_normalized(string input, string expected) =>
        Assert.Equal(expected, PortalShortcutService.NormalizeServerUrl(input));

    [Theory]
    [InlineData("http://dc1.corp.contoso.com:8443")]
    [InlineData("https://localhost:8443")]
    [InlineData("https://127.0.0.1:8443")]
    [InlineData("https://dc1.corp.contoso.com:8443/other")]
    [InlineData("https://dc1.corp.contoso.com:8443/?x=1")]
    [InlineData("https://user:pw@dc1.corp.contoso.com")]
    [InlineData("dc1")]
    [InlineData(null)]
    public void Bad_server_urls_are_refused(string? input) =>
        Assert.Throws<ArgumentException>(() => PortalShortcutService.NormalizeServerUrl(input));

    [Theory]
    [InlineData("IT Requests")]
    [InlineData("طلبات IT")]
    public void Good_names(string n) => Assert.Equal(n, PortalShortcutService.NormalizeName(n));

    [Theory]
    [InlineData("")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    [InlineData("%DesktopDir%")]
    [InlineData("name.")]
    public void Bad_names(string n) => Assert.Throws<ArgumentException>(() => PortalShortcutService.NormalizeName(n));

    [Fact]
    public void Shortcut_opens_the_portal_in_an_edge_app_window_for_a_group()
    {
        var xml = XDocument.Parse(PortalShortcutService.ShortcutsXml("IT Requests", "https://dc1.corp.contoso.com:8443/portal", Icon,
            ShortcutTargets.Group, "CN=Staff,OU=Groups,DC=corp,DC=contoso,DC=com", "Staff", "S-1-5-21-1-2-3-1105", "CONTOSO", false, [], When));
        var item = Assert.Single(xml.Root!.Elements("Shortcut"));
        var p = item.Element("Properties")!;
        Assert.Equal("U", p.Attribute("action")!.Value);
        Assert.Equal(PortalShortcutService.EdgePath, p.Attribute("targetPath")!.Value);
        Assert.Equal("--app=https://dc1.corp.contoso.com:8443/portal", p.Attribute("arguments")!.Value);
        Assert.Equal(@"%DesktopDir%\IT Requests", p.Attribute("shortcutPath")!.Value);
        Assert.Equal(Icon, p.Attribute("iconPath")!.Value);
        Assert.Equal("1", item.Attribute("userContext")!.Value);
        var g = item.Element("Filters")!.Element("FilterGroup")!;
        Assert.Equal(@"CONTOSO\Staff", g.Attribute("name")!.Value);
        Assert.Equal("S-1-5-21-1-2-3-1105", g.Attribute("sid")!.Value);
    }

    [Fact]
    public void Everyone_has_no_filter_and_renamed_icons_are_deleted()
    {
        var xml = XDocument.Parse(PortalShortcutService.ShortcutsXml("طلبات IT", "https://dc1/portal", Icon, ShortcutTargets.Everyone, null, null, null,
            "CONTOSO", false, ["IT Requests", "طلبات IT"], When));
        var items = xml.Root!.Elements("Shortcut").ToList();
        Assert.Equal(2, items.Count);
        Assert.Equal("D", items[0].Element("Properties")!.Attribute("action")!.Value);
        Assert.Equal(@"%DesktopDir%\IT Requests", items[0].Element("Properties")!.Attribute("shortcutPath")!.Value);
        Assert.Equal("U", items[1].Element("Properties")!.Attribute("action")!.Value);
        Assert.Null(items[1].Element("Filters"));
        Assert.NotEqual(items[0].Attribute("uid")!.Value, items[1].Attribute("uid")!.Value);
    }

    [Fact]
    public void Removing_deletes_from_every_desktop_without_filters()
    {
        var xml = XDocument.Parse(PortalShortcutService.ShortcutsXml("IT Requests", "https://dc1/portal", Icon, ShortcutTargets.Ou,
            "OU=Sales,DC=corp,DC=contoso,DC=com", "OU=Sales,DC=corp,DC=contoso,DC=com", null, "CONTOSO", true, [], When));
        var item = Assert.Single(xml.Root!.Elements("Shortcut"));
        Assert.Equal("D", item.Element("Properties")!.Attribute("action")!.Value);
        Assert.Null(item.Element("Filters"));
    }

    [Fact]
    public void Same_name_keeps_the_same_item_id()
    {
        string Uid(string n) => XDocument.Parse(PortalShortcutService.ShortcutsXml(n, "https://dc1/portal", Icon, ShortcutTargets.Everyone, null, null, null, "C", false, [], When))
            .Root!.Element("Shortcut")!.Attribute("uid")!.Value;
        Assert.Equal(Uid("IT Requests"), Uid("it requests"));
        Assert.Equal(0x00020000 | 5, PortalShortcutService.NextUserVersion(0x00010005));
    }
}
