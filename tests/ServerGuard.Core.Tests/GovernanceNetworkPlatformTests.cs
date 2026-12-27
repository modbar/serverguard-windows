using System.IO.Compression;
using System.Runtime.Versioning;
using System.Security.Claims;
using System.Text;
using System.Xml.Linq;
using ServerGuard.Governance.Approvals;
using ServerGuard.Governance.Privileged;
using ServerGuard.Governance.Requests;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Network.Certificates;
using ServerGuard.Network.Printers;
using ServerGuard.Network.Snmp;
using ServerGuard.Network.Sophos;
using ServerGuard.Platform.Branches;
using ServerGuard.Platform.Cloud;
using ServerGuard.Platform.Reports;
using ServerGuard.Platform.Standby;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class ApprovalRuleTests
{
    private static ApprovalRule Rule(string kind) => ApprovalKinds.Rules.Single(r => r.Kind == kind);

    [Fact]
    public void Agent_power_rule_matches_only_restart_and_shutdown()
    {
        var r = Rule("agent-power");
        Assert.True(r.Matches("POST", "/api/agents/0b1c/commands", """{"type":"restart"}"""));
        Assert.True(r.Matches("POST", "/api/agents/0b1c/commands", """{ "type" : "shutdown" }"""));
        Assert.False(r.Matches("POST", "/api/agents/0b1c/commands", """{"type":"message","argument":"restart please"}"""));
        Assert.False(r.Matches("GET", "/api/agents/0b1c/commands", """{"type":"restart"}"""));
        Assert.True(r.MatchesPath("POST", "/api/agents/0b1c/commands"));
    }

    [Theory]
    [InlineData("gpo-change", "PUT", "/api/gpo/123/settings", true)]
    [InlineData("gpo-change", "POST", "/api/gpos", false)]
    [InlineData("ad-delete", "DELETE", "/api/directory/user", true)]
    [InlineData("ad-delete", "DELETE", "/api/directory/user/x", false)]
    [InlineData("standby-activate", "POST", "/api/standby/activate", true)]
    [InlineData("branch-admins", "DELETE", "/api/branch-admins/5", true)]
    [InlineData("m365-offboard", "POST", "/api/m365/onboard", false)]
    public void Rules_match_method_and_path(string kind, string method, string path, bool expected) =>
        Assert.Equal(expected, Rule(kind).Matches(method, path, "{}"));

    [Fact]
    public void Hash_treats_empty_bodies_the_same_and_detects_changes()
    {
        Assert.Equal(ApprovalService.Hash(null), ApprovalService.Hash("{}"));
        Assert.Equal(ApprovalService.Hash(""), ApprovalService.Hash("  {}  "));
        Assert.NotEqual(ApprovalService.Hash("""{"a":1}"""), ApprovalService.Hash("""{"a":2}"""));
    }

    [Fact]
    public void Same_user_ignores_domain_and_upn_suffix()
    {
        Assert.True(ApprovalService.SameUser(@"CONTOSO\Ahmed", "ahmed@contoso.local"));
        Assert.False(ApprovalService.SameUser(@"CONTOSO\Ahmed", @"CONTOSO\Ahmed2"));
    }

    [Fact]
    public void Every_kind_is_listed_once()
    {
        Assert.Equal(ApprovalKinds.All.Count, ApprovalKinds.All.Distinct().Count());
        Assert.Contains(ApprovalKinds.Elevation, ApprovalKinds.All);
    }
}

[SupportedOSPlatform("windows")]
public class PrivilegedAccessTests
{
    private static readonly PrivilegedSettings Settings = new(["Domain Admins", "Server Operators"], 240, true);

    [Fact]
    public void Validate_defaults_to_requester_and_checks_group_duration_reason()
    {
        var (user, group, minutes, _) = PrivilegedAccessService.Validate(new ElevationRequest(null, "domain admins", 60, "Patch DC tonight"), @"CONTOSO\ali", false, Settings);
        Assert.Equal("ali", user);
        Assert.Equal("Domain Admins", group);
        Assert.Equal(60, minutes);
        Assert.Throws<ArgumentException>(() => PrivilegedAccessService.Validate(new ElevationRequest(null, "Schema Admins", 60, "Need it now"), "ali", false, Settings));
        Assert.Throws<ArgumentException>(() => PrivilegedAccessService.Validate(new ElevationRequest(null, "Domain Admins", 241, "Need it now"), "ali", false, Settings));
        Assert.Throws<ArgumentException>(() => PrivilegedAccessService.Validate(new ElevationRequest(null, "Domain Admins", 60, "x"), "ali", false, Settings));
    }

    [Fact]
    public void Only_privileged_callers_may_request_for_someone_else()
    {
        Assert.Throws<UnauthorizedAccessException>(() => PrivilegedAccessService.Validate(new ElevationRequest("mona", "Domain Admins", 60, "Fix the share"), "ali", false, Settings));
        var (user, _, _, _) = PrivilegedAccessService.Validate(new ElevationRequest("mona", "Domain Admins", 60, "Fix the share"), "ali", true, Settings);
        Assert.Equal("mona", user);
    }

    [Fact]
    public void Tiering_template_denies_all_logon_types_to_tier0_groups()
    {
        var inf = PrivilegedAccessService.TieringTemplate("S-1-5-21-1-2-3");
        foreach (var right in new[] { "SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight", "SeDenyBatchLogonRight", "SeDenyServiceLogonRight" })
            Assert.Contains($"{right} = *S-1-5-21-1-2-3-512,*S-1-5-21-1-2-3-519,*S-1-5-21-1-2-3-518", inf);
        Assert.Throws<ArgumentException>(() => PrivilegedAccessService.TieringTemplate("S-1-5-32-544"));
    }
}

[SupportedOSPlatform("windows")]
public class RequestsAndHelpdeskTests
{
    private static EmployeeRequest Req(string status, string? manager = "boss") =>
        new(Guid.NewGuid(), 1, "emp", null, null, RequestKinds.Group, "Access", null, null, status, manager, DateTimeOffset.UtcNow, []);

    [Fact]
    public void First_and_next_status_follow_the_approval_chain()
    {
        Assert.Equal(RequestStatus.Approved, RequestService.FirstStatus(RequestApprovals.None, "boss"));
        Assert.Equal(RequestStatus.PendingIt, RequestService.FirstStatus(RequestApprovals.It, "boss"));
        Assert.Equal(RequestStatus.PendingManager, RequestService.FirstStatus(RequestApprovals.Manager, "boss"));
        Assert.Equal(RequestStatus.PendingIt, RequestService.FirstStatus(RequestApprovals.ManagerThenIt, null)); // no manager in AD
        Assert.Equal(RequestStatus.PendingIt, RequestService.NextStatus(RequestStatus.PendingManager, RequestApprovals.ManagerThenIt));
        Assert.Equal(RequestStatus.Approved, RequestService.NextStatus(RequestStatus.PendingManager, RequestApprovals.Manager));
        Assert.Equal(RequestStatus.Approved, RequestService.NextStatus(RequestStatus.PendingIt, RequestApprovals.ManagerThenIt));
    }

    [Fact]
    public void Only_the_manager_or_IT_can_decide_and_IT_never_its_own_request()
    {
        Assert.True(RequestService.CanDecide(Req(RequestStatus.PendingManager), @"CONTOSO\boss", false));
        Assert.False(RequestService.CanDecide(Req(RequestStatus.PendingManager), "someone", false));
        Assert.True(RequestService.CanDecide(Req(RequestStatus.PendingIt), "itguy", true));
        Assert.False(RequestService.CanDecide(Req(RequestStatus.PendingIt), "emp", true));
        Assert.False(RequestService.CanDecide(Req(RequestStatus.Approved), "itguy", true));
    }

    [Fact]
    public void Catalog_items_are_validated()
    {
        var pkg = Guid.NewGuid();
        Assert.Throws<ArgumentException>(() => RequestService.ValidateItem(Guid.NewGuid(), new NewRequestItem("group", "Finance share", null, "CN=Finance,DC=c,DC=l", null, "none"), []));
        Assert.Throws<ArgumentException>(() => RequestService.ValidateItem(Guid.NewGuid(), new NewRequestItem("software", "Zoom", null, null, Guid.NewGuid(), "it"), [pkg]));
        var ok = RequestService.ValidateItem(Guid.NewGuid(), new NewRequestItem("software", "Zoom", null, null, pkg, "manager"), [pkg]);
        Assert.Equal(pkg, ok.PackageId);
    }

    [Fact]
    public void Screenshots_must_be_real_png_or_jpeg()
    {
        byte[] png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];
        var r = HelpdeskService.ParseScreenshot("data:image/png;base64," + Convert.ToBase64String(png));
        Assert.Equal("image/png", r!.Value.Type);
        Assert.Null(HelpdeskService.ParseScreenshot(null));
        Assert.Throws<ArgumentException>(() => HelpdeskService.ParseScreenshot("data:image/svg+xml;base64,PHN2Zz4="));
        Assert.Throws<ArgumentException>(() => HelpdeskService.ParseScreenshot("data:image/png;base64," + Convert.ToBase64String("<html>"u8.ToArray())));
    }

    [Fact]
    public void Rdp_file_targets_a_valid_computer_name_only()
    {
        Assert.Contains("full address:s:PC-01", HelpdeskService.RdpFile("PC-01"));
        Assert.ThrowsAny<Exception>(() => HelpdeskService.RdpFile("pc\r\nalternate shell:s:cmd"));
    }

    [Fact]
    public void Employees_do_not_see_internal_notes()
    {
        var t = new Ticket(Guid.NewGuid(), 1, "emp", null, "s", "d", "other", "normal", "open", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
            [new TicketComment("it", DateTimeOffset.UtcNow, "public", false), new TicketComment("it", DateTimeOffset.UtcNow, "secret", true)]);
        Assert.Single(HelpdeskService.ForEmployee(t).Comments);
    }
}

[SupportedOSPlatform("windows")]
public class SnmpAndNetworkTests
{
    [Theory]
    [InlineData("1.3.6.1.2.1.1.1.0")]
    [InlineData("1.3.6.1.4.1.2604.5.1.6.1.1.1.1.2")]
    [InlineData("1.3.6.1.4.1.6574.1.2.0")]
    [InlineData("1.3.6.1.2.1.43.11.1.1.9.1.4294967295")]
    public void Oid_encoding_round_trips(string oid) => Assert.Equal(oid, SnmpClient.DecodeOid(SnmpClient.EncodeOid(oid)));

    [Fact]
    public void Encoded_request_decodes_as_a_response()
    {
        var packet = SnmpClient.Encode(2, "public", 0xA0, ["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.3.0"], requestId: 42);
        packet[Array.IndexOf(packet, (byte)0xA0)] = 0xA2; // GetRequest → Response
        var vars = SnmpClient.Decode(packet);
        Assert.Equal(["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.3.0"], vars.Select(v => v.Oid));
        Assert.All(vars, v => Assert.Null(v.Value));
    }

    [Fact]
    public void Malformed_packets_are_rejected()
    {
        Assert.Throws<SnmpException>(() => SnmpClient.Decode([0x02, 0x01, 0x00]));
        Assert.ThrowsAny<Exception>(() => SnmpClient.EncodeOid("1"));
    }

    [Fact]
    public void Supply_percent_handles_unknown_levels()
    {
        Assert.Equal(25, NetworkMonitor.SupplyOf("Black", 250, 1000).Percent);
        Assert.Null(NetworkMonitor.SupplyOf("Black", -3, 1000).Percent); // -3 = "some remaining"
        Assert.Null(NetworkMonitor.SupplyOf("Black", 10, 0).Percent);
    }

    [Fact]
    public void Problems_cover_ups_toner_ports_storage()
    {
        var d = new NetworkDevice(Guid.NewGuid(), "x", "10.0.0.5", DeviceKinds.Printer, "c", WatchInterfaces: ["uplink"], TonerWarnPercent: 10);
        var s = new DeviceState(d.Id, true, null, null, null, 0, null, null, null,
            [new InterfaceState(1, "uplink", true, false, null, null, null, null)],
            OnBattery: true, Supplies: [new Supply("Black", 5, 5, 100)], Storage: [new StorageUse("vol1", 1000, 950, 95)], TemperatureC: 70);
        var p = NetworkMonitor.Problems(d, s);
        Assert.Contains("on-battery", p);
        Assert.Contains("port-down:uplink", p);
        Assert.Contains("supply-low:Black:5", p);
        Assert.Contains("storage-full:vol1:95", p);
        Assert.Contains("hot:70", p);
        Assert.Equal(["unreachable"], NetworkMonitor.Problems(d, s with { Reachable = false, Failures = 2 }));
    }
}

[SupportedOSPlatform("windows")]
public class SophosPrintersCertificatesTests
{
    [Fact]
    public void Diff_pushes_only_single_ips_and_removes_stale_ones()
    {
        var (add, remove) = SophosService.Diff(["1.2.3.4", "5.6.7.8", "10.0.0.0/8"], ["5.6.7.8", "9.9.9.9"]);
        Assert.Equal(["1.2.3.4"], add);
        Assert.Equal(["9.9.9.9"], remove);
    }

    [Fact]
    public void Syslog_lines_are_parsed_and_threats_alert()
    {
        var line = """device_name="SFW" log_type="ATP" log_component="Firewall" src_ip=192.168.1.20 dst_ip=203.0.113.9 user_name="ali" message="C2 traffic blocked" """;
        var l = SophosService.ParseSyslog(line, "fw", DateTimeOffset.UtcNow);
        Assert.Equal("ATP", l.Type);
        Assert.Equal("192.168.1.20", l.SrcIp);
        Assert.Equal("ali", l.User);
        Assert.Equal("C2 traffic blocked", l.Message);
        Assert.Equal(Severity.Critical, SophosService.AlertFor(l)!.Value.Severity);
        Assert.Null(SophosService.AlertFor(l with { Type = "Firewall" }));
    }

    [Fact]
    public void Request_xml_escapes_credentials()
    {
        var xml = SophosService.RequestXml("api", "p<&>\"", SophosService.AddHost("1.2.3.4"));
        var doc = XDocument.Parse(xml);
        Assert.Equal("p<&>\"", doc.Descendants("Password").Single().Value);
        Assert.Contains("1.2.3.4", xml);
    }

    [Fact]
    public void Printers_xml_has_group_and_ou_filters()
    {
        var a = new[]
        {
            new PrinterAssignment(Guid.NewGuid(), @"\\PRN01\HR-Laser", PrinterTargets.Group, "CN=HR,DC=c,DC=l", "HR", "S-1-5-21-1-2-3-1111", true),
            new PrinterAssignment(Guid.NewGuid(), @"\\PRN01\Floor2", PrinterTargets.Ou, "OU=Floor2,DC=c,DC=l", null, null, false),
            new PrinterAssignment(Guid.NewGuid(), @"\\PRN01\All", PrinterTargets.Everyone, null, null, null, false),
        };
        var xml = XDocument.Parse(PrinterService.PrintersXml(a, _ => null, _ => null, "CONTOSO", new DateTime(2026, 1, 1)));
        var printers = xml.Root!.Elements("SharedPrinter").ToList();
        Assert.Equal(4, printers.Count); // the default assignment adds a default item before its main item
        Assert.Equal("S-1-5-21-1-2-3-1111", printers[0].Descendants("FilterGroup").Single().Attribute("sid")!.Value);
        Assert.Equal("1", printers[0].Element("Properties")!.Attribute("default")!.Value);
        Assert.Equal("0", printers[1].Element("Properties")!.Attribute("default")!.Value);
        Assert.Equal("OU=Floor2,DC=c,DC=l", printers[2].Descendants("FilterOrgUnit").Single().Attribute("name")!.Value);
        Assert.Null(printers[3].Element("Filters"));
    }

    [Fact]
    public void User_version_bump_keeps_the_machine_part()
    {
        Assert.Equal((1 << 16) | 7, PrinterService.NextUserVersion(7));
        Assert.Equal((3 << 16) | 7, PrinterService.NextUserVersion((2 << 16) | 7));
    }

    [Fact]
    public void Endpoints_default_to_443()
    {
        Assert.Equal(("mail.contoso.com", 443), CertificateService.ParseEndpoint("https://mail.contoso.com/owa"));
        Assert.Equal(("intranet", 8443), CertificateService.ParseEndpoint("intranet:8443"));
        Assert.Throws<ArgumentException>(() => CertificateService.ParseEndpoint("bad host"));
    }

    [Fact]
    public void Wlan_profile_uses_the_chosen_method_and_trusted_ca()
    {
        var peap = CertificateService.WlanProfileXml(new WifiProfile("Corp", "peap", "nps.contoso.local", "AABBCCDDEEFF00112233445566778899AABBCCDD"));
        Assert.Contains("<name>Corp</name>", peap);
        Assert.Contains("WPA2", peap);
        Assert.Contains("nps.contoso.local", peap);
        var tls = CertificateService.WlanProfileXml(new WifiProfile("Corp", "eap-tls", "nps.contoso.local", "aa bb cc dd ee ff 00 11 22 33 44 55 66 77 88 99 aa bb cc dd", Wpa3: true));
        Assert.Contains("WPA3ENT", tls);
        Assert.Contains("aa bb cc dd ee ff", tls);
        Assert.Throws<ArgumentException>(() => CertificateService.WlanProfileXml(new WifiProfile("Corp", "peap", "nps.contoso.local", null)));
        Assert.Throws<ArgumentException>(() => CertificateService.WlanProfileXml(new WifiProfile("Corp", "wep", "nps", null)));
    }
}

[SupportedOSPlatform("windows")]
public class PlatformTests
{
    private static ReportSchedule Sched(string freq, int dow = 0, int dom = 1, int hour = 8) =>
        new(Guid.NewGuid(), "r", true, freq, dow, dom, hour, ["alerts"], true, false, true, [], false);

    [Fact]
    public void Daily_weekly_monthly_slots()
    {
        var now = new DateTime(2026, 12, 9, 10, 0, 0); // Wednesday
        Assert.Equal(new DateTime(2026, 12, 9, 8, 0, 0), ReportService.LastSlot(Sched("daily"), now));
        Assert.Equal(new DateTime(2026, 12, 8, 11, 0, 0), ReportService.LastSlot(Sched("daily", hour: 11), now));
        Assert.Equal(new DateTime(2026, 12, 6, 8, 0, 0), ReportService.LastSlot(Sched("weekly", dow: 0), now)); // last Sunday
        Assert.Equal(new DateTime(2026, 12, 9, 8, 0, 0), ReportService.LastSlot(Sched("weekly", dow: 3), now));
        Assert.Equal(new DateTime(2026, 12, 2, 11, 0, 0), ReportService.LastSlot(Sched("weekly", dow: 3, hour: 11), now));
        Assert.Equal(new DateTime(2026, 11, 15, 8, 0, 0), ReportService.LastSlot(Sched("monthly", dom: 15), now));
    }

    [Fact]
    public void Due_once_per_slot()
    {
        var s = Sched("daily");
        var now = new DateTime(2026, 12, 9, 8, 3, 0);
        Assert.True(ReportService.IsDue(s, now, null));
        Assert.True(ReportService.IsDue(s, now, new DateTime(2026, 12, 8, 8, 1, 0)));
        Assert.False(ReportService.IsDue(s, now, new DateTime(2026, 12, 9, 8, 1, 0)));
        Assert.False(ReportService.IsDue(s with { Enabled = false }, now, null));
    }

    [Fact]
    public void Schedule_validation()
    {
        var ok = new ReportScheduleRequest("Weekly", true, "weekly", 0, 1, 8, ["alerts", "bogus"], true, true, true, ["it@contoso.com"], false, "en");
        var s = ReportService.Validate(Guid.NewGuid(), ok, null);
        Assert.Equal(["alerts"], s.Sections);
        Assert.Throws<ArgumentException>(() => ReportService.Validate(Guid.NewGuid(), ok with { Sections = ["bogus"] }, null));
        Assert.Throws<ArgumentException>(() => ReportService.Validate(Guid.NewGuid(), ok with { EmailTo = ["not an email"] }, null));
        Assert.Throws<ArgumentException>(() => ReportService.Validate(Guid.NewGuid(), ok with { DayOfMonth = 31 }, null));
        Assert.Throws<ArgumentException>(() => ReportService.Validate(Guid.NewGuid(), ok with { Excel = false, Html = false }, null));
    }

    private static ReportDocument Doc() => new("Report", DateTimeOffset.UtcNow, "SRV",
        [new("Open alerts", "3")],
        [new ReportTable("Alerts: open/closed [x]", ["Title", "Count", "Since"], [["<Disk & C:>", 5, DateTimeOffset.UtcNow], ["تنبيه", 1, null]])]);

    [Fact]
    public void Xlsx_is_a_valid_workbook_with_one_sheet_per_table()
    {
        using var zip = new ZipArchive(new MemoryStream(XlsxWriter.Build(Doc())));
        var wb = XDocument.Load(zip.GetEntry("xl/workbook.xml")!.Open());
        XNamespace m = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        var names = wb.Descendants(m + "sheet").Select(s => s.Attribute("name")!.Value).ToList();
        Assert.Equal(["Summary", "Alerts- open-closed -x-"], names);
        var sheet = XDocument.Load(zip.GetEntry("xl/worksheets/sheet2.xml")!.Open());
        var text = string.Concat(sheet.Descendants(m + "t").Select(t => t.Value));
        Assert.Contains("<Disk & C:>", text);
        Assert.Contains("تنبيه", text);
        Assert.NotNull(zip.GetEntry("[Content_Types].xml"));
    }

    [Fact]
    public void Column_letters_and_sheet_names()
    {
        Assert.Equal("A", XlsxWriter.Col(0));
        Assert.Equal("Z", XlsxWriter.Col(25));
        Assert.Equal("AA", XlsxWriter.Col(26));
        Assert.Equal("AZ", XlsxWriter.Col(51));
        var existing = new List<(string, ReportTable)> { ("Alerts", null!) };
        Assert.Equal("Alerts (2)", XlsxWriter.SheetName("Alerts", existing));
        Assert.Equal(31, XlsxWriter.SheetName(new string('x', 40), []).Length);
    }

    [Fact]
    public void Html_report_is_rtl_for_arabic_and_encoded()
    {
        var html = HtmlReportWriter.Build(Doc(), arabic: true);
        Assert.Contains("dir=\"rtl\"", html);
        Assert.Contains("&lt;Disk &amp; C:&gt;", html);
        Assert.DoesNotContain("<Disk", html);
    }

    [Fact]
    public void Branch_ou_containment()
    {
        Assert.True(BranchAdminService.InOu("CN=Ali,OU=Users,OU=Alex,DC=c,DC=l", "OU=Alex,DC=c,DC=l"));
        Assert.True(BranchAdminService.InOu("CN=Ali,ou=alex,dc=c,dc=l", "OU=Alex,DC=c,DC=l"));
        Assert.False(BranchAdminService.InOu("CN=Ali,OU=NotAlex,DC=c,DC=l", "OU=Alex,DC=c,DC=l")); // suffix must start at a component
        Assert.False(BranchAdminService.InOu("OU=Alex,DC=c,DC=l", "OU=Alex,DC=c,DC=l"));
        Assert.False(BranchAdminService.InOu("CN=Ali,OU=Alex,DC=c,DC=l", null));
    }

    [Fact]
    public void Branch_permissions_are_the_union_of_assignments()
    {
        var b1 = Guid.NewGuid();
        var b2 = Guid.NewGuid();
        var (ids, reset, enable, devices) = BranchAdminService.Merge([
            new BranchAdmin(Guid.NewGuid(), "a", [b1], ResetPasswords: true, EnableDisable: false, DeviceCommands: false),
            new BranchAdmin(Guid.NewGuid(), "g", [b2], ResetPasswords: false, EnableDisable: true, DeviceCommands: false)]);
        Assert.Equal(2, ids.Count);
        Assert.True(reset && enable);
        Assert.False(devices);
        Assert.DoesNotContain("shutdown", BranchAdminService.AllowedCommands);
    }

    [Fact]
    public void Branch_membership_matches_own_account()
    {
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, @"CONTOSO\ali")], "test"));
        Assert.True(BranchAdminService.IsMember(user, @"contoso\ALI"));
        Assert.False(BranchAdminService.IsMember(user, @"CONTOSO\mona"));
    }

    [Fact]
    public void Standby_package_round_trip_and_tamper_detection()
    {
        var plain = Encoding.UTF8.GetBytes("ServerGuard data");
        const string key = "0123456789abcdefghijklmnopq";
        var sealedData = StandbyService.Seal(plain, key, 1000);
        Assert.Equal(plain, StandbyService.Open(sealedData, key, 1000));
        Assert.Throws<UnauthorizedAccessException>(() => StandbyService.Open(sealedData, key + "x", 1000));
        Assert.Throws<UnauthorizedAccessException>(() => StandbyService.Open(sealedData, key, 1001)); // replayed with another stamp
        sealedData[^1] ^= 1;
        Assert.Throws<UnauthorizedAccessException>(() => StandbyService.Open(sealedData, key, 1000));
        Assert.Throws<ArgumentException>(() => StandbyService.Open([1, 2, 3], key, 1000));
    }

    [Fact]
    public void Standby_package_skips_its_own_folder_and_temp_files()
    {
        var dir = System.IO.Directory.CreateTempSubdirectory("sg-standby-").FullName;
        try
        {
            System.IO.Directory.CreateDirectory(Path.Combine(dir, "join"));
            System.IO.Directory.CreateDirectory(Path.Combine(dir, "standby", "snapshots"));
            File.WriteAllText(Path.Combine(dir, "join", "branches.json"), "[]");
            File.WriteAllText(Path.Combine(dir, "join", "x.json.tmp"), "partial");
            File.WriteAllText(Path.Combine(dir, "standby", "snapshots", "old.zip"), "zip");
            using var zip = new ZipArchive(new MemoryStream(StandbyService.Package(dir)));
            Assert.Equal(["join/branches.json"], zip.Entries.Select(e => e.FullName));
        }
        finally { System.IO.Directory.Delete(dir, true); }
    }

    [Fact]
    public void M365_helpers()
    {
        for (var i = 0; i < 20; i++)
        {
            var p = M365Service.TempPassword();
            Assert.Equal(16, p.Length);
            Assert.Contains(p, char.IsUpper);
            Assert.Contains(p, char.IsLower);
            Assert.Contains(p, char.IsDigit);
            Assert.Contains(p, ch => !char.IsLetterOrDigit(ch));
        }
        Assert.Equal("ahmed.ali", M365Service.Nickname("ahmed.ali$ "));
        Assert.Equal("Insufficient privileges (grant the app User.ReadWrite.All and admin consent)",
            M365Service.GraphError("""{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges"}}""", 403));
        Assert.Equal("Microsoft Graph returned 500.", M365Service.GraphError("<html>", 500));
    }
}
