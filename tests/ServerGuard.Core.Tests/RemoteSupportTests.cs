using System.Xml.Linq;
using ServerGuard.Core.Agents;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.RemoteSupport;

namespace ServerGuard.Core.Tests;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class RemoteSupportTests
{
    private const string Ts = @"HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services";
    private const string Fw = @"HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules";
    private static readonly DateTime When = new(2026, 12, 12, 9, 0, 0, DateTimeKind.Utc);

    private static object? Value(IReadOnlyList<RegistrySetting> s, string key, string name) =>
        s.FirstOrDefault(x => x.Key == key && x.ValueName == name)?.Value;

    [Fact]
    public void Policy_settings_for_rdp_and_assistance()
    {
        var both = RemoteSupportService.PolicySettings(@"CORP\IT Support", rdp: true, assistance: true);
        Assert.Equal(0, Value(both, Ts, "fDenyTSConnections"));
        Assert.Equal(1, Value(both, Ts, "UserAuthentication"));
        Assert.Equal(1, Value(both, Ts, "fAllowUnsolicited"));
        Assert.Equal(1, Value(both, Ts, "fAllowUnsolicitedFullControl"));
        Assert.Equal(@"CORP\IT Support", Value(both, Ts + @"\RAUnsolicit", @"CORP\IT Support"));
        var rules = both.Where(x => x.Key == Fw).ToList();
        Assert.Equal(4, rules.Count);
        Assert.All(rules, r => Assert.Matches(@"^v2\.10\|Action=Allow\|Active=TRUE\|Dir=In\|Protocol=6\|Profile=Domain\|.*Name=ServerGuard .*\|$", (string)r.Value));
        Assert.Contains("LPort=3389|", (string)Value(both, Fw, "ServerGuard-RDP-TCP")!);
        Assert.Contains(@"App=%SystemRoot%\system32\msra.exe|", (string)Value(both, Fw, "ServerGuard-RA-Msra")!);
        Assert.Contains(@"App=%SystemRoot%\system32\raserver.exe|", (string)Value(both, Fw, "ServerGuard-RA-Server")!);
        Assert.Contains("LPort=135|", (string)Value(both, Fw, "ServerGuard-RA-DCOM")!);

        var rdpOnly = RemoteSupportService.PolicySettings(@"CORP\IT", rdp: true, assistance: false);
        Assert.Null(Value(rdpOnly, Ts, "fAllowUnsolicited"));
        Assert.DoesNotContain(rdpOnly, x => x.Key.EndsWith("RAUnsolicit"));
        Assert.Single(rdpOnly, x => x.Key == Fw);

        Assert.Throws<ArgumentException>(() => RemoteSupportService.PolicySettings(@"CORP\IT", rdp: false, assistance: false));
    }

    [Fact]
    public void Groups_xml_adds_member_with_wmi_filter()
    {
        var doc = XDocument.Parse(RemoteSupportService.GroupsXml(@"CORP\IT", "S-1-5-21-1-2-3-1105", remove: false, When));
        var group = doc.Root!.Element("Group")!;
        var props = group.Element("Properties")!;
        Assert.Equal("S-1-5-32-555", (string?)props.Attribute("groupSid"));
        Assert.Equal("U", (string?)props.Attribute("action"));
        var member = props.Element("Members")!.Element("Member")!;
        Assert.Equal(("CORP\\IT", "ADD", "S-1-5-21-1-2-3-1105"), ((string)member.Attribute("name")!, (string)member.Attribute("action")!, (string)member.Attribute("sid")!));
        var wmi = group.Element("Filters")!.Element("FilterWmi")!;
        Assert.Equal("SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1", (string?)wmi.Attribute("query"));
    }

    [Fact]
    public void Groups_xml_remove_uses_REMOVE()
    {
        var doc = XDocument.Parse(RemoteSupportService.GroupsXml(@"CORP\IT", "S-1-5-21-1-2-3-1105", remove: true, When));
        Assert.Equal("REMOVE", (string?)doc.Descendants("Member").Single().Attribute("action"));
    }

    [Fact]
    public void Groups_xml_escapes_names()
    {
        var name = @"CORP\دعم & IT <1>";
        var doc = XDocument.Parse(RemoteSupportService.GroupsXml(name, "S-1-5-21-9", remove: false, When));
        Assert.Equal(name, (string?)doc.Descendants("Member").Single().Attribute("name"));
    }

    [Fact]
    public void Changing_group_removes_the_old_one_first()
    {
        var xml = RemoteSupportService.Combine(
            RemoteSupportService.GroupsXml(@"CORP\Old", "S-1-5-21-1", remove: true, When),
            RemoteSupportService.GroupsXml(@"CORP\New", "S-1-5-21-2", remove: false, When));
        var groups = XDocument.Parse(xml).Root!.Elements("Group").ToList();
        Assert.Equal(2, groups.Count);
        Assert.NotEqual((string?)groups[0].Attribute("uid"), (string?)groups[1].Attribute("uid"));
        var members = groups.Select(g => g.Descendants("Member").Single()).ToList();
        Assert.Equal(("CORP\\Old", "REMOVE"), ((string)members[0].Attribute("name")!, (string)members[0].Attribute("action")!));
        Assert.Equal(("CORP\\New", "ADD"), ((string)members[1].Attribute("name")!, (string)members[1].Attribute("action")!));
    }

    [Fact]
    public void Offer_assistance_command_is_validated()
    {
        Assert.Equal("msra /offerra PC-01", RemoteFiles.OfferAssistance("PC-01"));
        Assert.ThrowsAny<Exception>(() => RemoteFiles.OfferAssistance("pc & calc"));
    }
}
