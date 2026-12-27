using System.Runtime.Versioning;
using System.Xml.Linq;
using ServerGuard.Core.Directory;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Network.Printers;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class BranchPrinterTests
{
    // ---------- rules ----------

    [Fact]
    public void Port_name_carries_branch_prefix()
    {
        Assert.Equal("SG_CAI_192.168.1.50", PrinterRules.PortName("cai", "192.168.1.50"));
        Assert.Equal("SG_ALX_192.168.1.50", PrinterRules.PortName("alx", "192.168.1.50"));
        Assert.Equal("SG_GEN_prn1.contoso.local", PrinterRules.PortName(null, "prn1.contoso.local"));
        Assert.Equal("SG_X_fe80--1", PrinterRules.PortName("x", "fe80::1"));
    }

    [Fact]
    public void Item_uid_is_stable_and_case_blind()
    {
        Assert.Equal(PrinterRules.ItemUid(@"\\SRV\HP", false), PrinterRules.ItemUid(@"\\srv\hp", false));
        Assert.NotEqual(PrinterRules.ItemUid(@"\\SRV\HP", false), PrinterRules.ItemUid(@"\\SRV\HP", true));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a\\b")]
    [InlineData("x\"y")]
    [InlineData("a;b")]
    [InlineData(".hidden")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public void Rejects_bad_share_names(string name) => Assert.Throws<ArgumentException>(() => PrinterRules.ShareName(name));

    [Theory]
    [InlineData("192.168.1.50;rm")]
    [InlineData("-x")]
    [InlineData("a b")]
    public void Rejects_bad_hosts(string host) => Assert.Throws<ArgumentException>(() => PrinterRules.Host(host));

    [Theory]
    [InlineData("10.147.17.20")]
    [InlineData("prn1.contoso.local")]
    [InlineData("fe80::1")]
    public void Accepts_good_hosts(string host) => Assert.Equal(host, PrinterRules.Host(host));

    [Theory]
    [InlineData(@"\\srv\d\x.inf")]
    [InlineData(@"C:\drv\..\x.inf")]
    [InlineData(@"C:\drv\x.exe")]
    [InlineData("x.inf")]
    public void Rejects_bad_inf_paths(string path) => Assert.Throws<ArgumentException>(() => PrinterRules.InfPath(path));

    [Fact]
    public void Accepts_local_inf_path() => Assert.Equal(@"C:\Drivers\HP\hpcu.inf", PrinterRules.InfPath(@"C:\Drivers\HP\hpcu.inf"));

    [Fact]
    public void Host_of_unc() => Assert.Equal("BRANCH-PC", PrinterRules.HostOf(@"\\BRANCH-PC\HP"));

    [Fact]
    public void Approved_servers_include_manual_hosts() =>
        Assert.Equal(["SRV", "BRANCH-PC"], PrinterService.ApprovedServers("SRV", [@"\\BRANCH-PC\HP", @"\\srv\x"]));

    // ---------- Printers.xml ----------

    private static readonly Guid BranchA = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private const string CairoOu = "OU=Cairo,DC=contoso,DC=local";

    private static PrinterAssignment A(string unc, string target, string? dn = null, string? name = null, string? sid = null, bool def = false, Guid? branch = null) =>
        new(Guid.NewGuid(), unc, target, dn, name, sid, def, branch);

    private static List<XElement> Items(IEnumerable<PrinterAssignment> a, Func<string, string?>? printerOu = null, Func<Guid, string?>? branchOu = null) =>
        [.. XDocument.Parse(PrinterService.PrintersXml(a, printerOu ?? (_ => null), branchOu ?? (_ => null), "CONTOSO", new DateTime(2026, 1, 1))).Root!.Elements("SharedPrinter")];

    [Fact]
    public void One_item_per_printer_ors_targets()
    {
        var items = Items([
            A(@"\\SRV\HP", PrinterTargets.UserGroup, "CN=HR,DC=contoso,DC=local", "HR", "S-1-5-21-1-2-3-1111"),
            A(@"\\srv\hp", PrinterTargets.Branch, branch: BranchA),
        ], branchOu: _ => CairoOu);
        var item = Assert.Single(items);
        Assert.Equal("1", item.Attribute("removePolicy")!.Value);
        Assert.Equal("U", item.Element("Properties")!.Attribute("action")!.Value);
        var collection = item.Element("Filters")!.Element("FilterCollection")!;
        Assert.Equal(2, collection.Elements().Count());
        Assert.All(collection.Elements(), e => Assert.Equal("OR", e.Attribute("bool")!.Value));
    }

    [Fact]
    public void Branch_printer_is_and_ed_with_branch_ou()
    {
        var item = Assert.Single(Items([A(@"\\SRV\HP", PrinterTargets.User, name: "ahmed", sid: "S-1-5-21-1-2-3-5000")], printerOu: _ => CairoOu));
        var last = item.Element("Filters")!.Elements().Last();
        Assert.Equal("FilterOrgUnit", last.Name.LocalName);
        Assert.Equal(CairoOu, last.Attribute("name")!.Value);
        Assert.Equal("AND", last.Attribute("bool")!.Value);
        Assert.Equal("0", last.Attribute("userContext")!.Value);
        Assert.Equal(@"CONTOSO\ahmed", item.Descendants("FilterUser").Single().Attribute("name")!.Value);
    }

    [Fact]
    public void Default_item_comes_first_without_remove_policy()
    {
        var items = Items([
            A(@"\\SRV\HP", PrinterTargets.UserGroup, "CN=HR,DC=contoso,DC=local", "HR", "S-1-5-21-1-2-3-1111", def: true),
            A(@"\\SRV\HP", PrinterTargets.Everyone),
        ]);
        Assert.Equal(2, items.Count);
        Assert.Equal("1", items[0].Element("Properties")!.Attribute("default")!.Value);
        Assert.Null(items[0].Attribute("removePolicy"));
        Assert.Equal("0", items[1].Element("Properties")!.Attribute("default")!.Value);
        Assert.Equal("{" + PrinterRules.ItemUid(@"\\SRV\HP", true).ToString().ToUpperInvariant() + "}", items[0].Attribute("uid")!.Value);
        Assert.Equal("{" + PrinterRules.ItemUid(@"\\SRV\HP", false).ToString().ToUpperInvariant() + "}", items[1].Attribute("uid")!.Value);
        Assert.Single(items[0].Descendants("FilterGroup"));
    }

    [Fact]
    public void Everyone_drops_the_collection()
    {
        var item = Assert.Single(Items([
            A(@"\\SRV\HP", PrinterTargets.Everyone),
            A(@"\\SRV\HP", PrinterTargets.UserGroup, "CN=HR,DC=contoso,DC=local", "HR", "S-1-5-21-1-2-3-1111"),
        ]));
        Assert.Null(item.Element("Filters"));
    }

    [Fact]
    public void Computer_targets_use_machine_context()
    {
        var items = Items([
            A(@"\\SRV\A", PrinterTargets.Computer, name: "PC-CAI-01"),
            A(@"\\SRV\B", PrinterTargets.ComputerGroup, "CN=Lab,DC=contoso,DC=local", "Lab", "S-1-5-21-1-2-3-7000"),
        ]);
        var pc = items[0].Descendants("FilterComputer").Single();
        Assert.Equal("PC-CAI-01", pc.Attribute("name")!.Value);
        Assert.Equal("NETBIOS", pc.Attribute("type")!.Value);
        Assert.Equal("0", items[1].Descendants("FilterGroup").Single().Attribute("userContext")!.Value);
    }

    [Fact]
    public void Branch_without_ou_throws()
    {
        var ex = Assert.Throws<ArgumentException>(() => Items([A(@"\\SRV\HP", PrinterTargets.Branch, branch: BranchA)], branchOu: _ => null));
        Assert.Contains(@"\\SRV\HP", ex.Message);
    }

    [Fact]
    public void Legacy_targets_read_as_user_kinds()
    {
        Assert.Equal(PrinterTargets.UserGroup, PrinterTargets.Normalize("group"));
        Assert.Equal(PrinterTargets.UserOu, PrinterTargets.Normalize("ou"));
        var item = Assert.Single(Items([A(@"\\SRV\HP", "group", "CN=HR,DC=contoso,DC=local", "HR", "S-1-5-21-1-2-3-1111")]));
        Assert.Equal("1", item.Descendants("FilterGroup").Single().Attribute("userContext")!.Value);
    }
}

internal sealed class FakeBranches(params PrinterBranchInfo[] branches) : IPrinterBranches
{
    public IReadOnlyList<PrinterBranchInfo> Branches() => branches;
    public IReadOnlyList<string> Machines(Guid branchId) => [];
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public sealed class BranchPrinterStateTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-printers-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;
    private static readonly Guid Cairo = Guid.Parse("22222222-2222-2222-2222-222222222222");
    private static readonly Guid NoOu = Guid.Parse("33333333-3333-3333-3333-333333333333");

    public BranchPrinterStateTests() => JsonFile.DataDirectory = _dir;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static FakeExecutor Ps() => new()
    {
        Responder = c => c.Name switch
        {
            "Get-Printer" => FakeExecutor.Ok(new Dictionary<string, object?> { ["Name"] = "HP", ["ShareName"] = "HP", ["Shared"] = true, ["DriverName"] = "HP Universal Printing PCL 6" }),
            "Get-ADUser" => FakeExecutor.Ok(new Dictionary<string, object?> { ["SID"] = "S-1-5-21-1-2-3-5000", ["SamAccountName"] = "ahmed" }),
            _ => FakeExecutor.Ok(),
        },
    };

    private static PrinterService Service(FakeExecutor ps) =>
        new(ps, new DomainService(ps), new GpoService(ps), new FakeBranches(new(Cairo, "Cairo", "cai", "OU=Cairo,DC=contoso,DC=local"), new(NoOu, "Giza", "giz", null)));

    [Fact]
    public async Task Old_state_file_loads()
    {
        System.IO.Directory.CreateDirectory(Path.Combine(_dir, "network"));
        File.WriteAllText(Path.Combine(_dir, "network", "printers.json"), """
            {"PrintServer":"SRV","Assignments":[
              {"Id":"44444444-4444-4444-4444-444444444444","Unc":"\\\\SRV\\HP","Target":"group","TargetDn":"CN=HR,DC=contoso,DC=local","TargetName":"HR","TargetSid":"S-1-5-21-1-2-3-1111","Default":true},
              {"Id":"55555555-5555-5555-5555-555555555555","Unc":"\\\\SRV\\HP","Target":"ou","TargetDn":"OU=Floor2,DC=contoso,DC=local","Default":false}]}
            """);
        var o = await Service(Ps()).OverviewAsync(null, default);
        Assert.Equal(2, o.Assignments.Count);
        var p = Assert.Single(o.Printers);
        Assert.Null(p.BranchId);
        Assert.False(p.Managed);
        Assert.Equal(2, o.Branches.Count);
    }

    [Fact]
    public async Task Register_moves_printer_to_branch()
    {
        var s = Service(Ps());
        var unc = $@"\\{Environment.MachineName}\HP"; // the printer the (local) print server lists
        await s.RegisterAsync(new RegisterPrinterRequest(unc, Cairo), default);
        await s.RegisterAsync(new RegisterPrinterRequest(unc.ToLowerInvariant(), NoOu), default);
        var p = Assert.Single((await s.OverviewAsync(null, default)).Printers);
        Assert.Equal(NoOu, p.BranchId);
    }

    [Fact]
    public async Task Branch_target_needs_an_ou()
    {
        var s = Service(Ps());
        await Assert.ThrowsAsync<ArgumentException>(() => s.AddAsync(new PrinterAssignmentRequest(@"\\SRV\HP", PrinterTargets.Branch, null, false, TargetBranch: NoOu), default));
        await s.RegisterAsync(new RegisterPrinterRequest(@"\\SRV\HP", NoOu), default);
        await Assert.ThrowsAsync<ArgumentException>(() => s.AddAsync(new PrinterAssignmentRequest(@"\\SRV\HP", PrinterTargets.Everyone, null, false), default));
    }

    [Fact]
    public async Task User_target_stores_sid()
    {
        var a = await Service(Ps()).AddAsync(new PrinterAssignmentRequest(@"\\SRV\HP", PrinterTargets.User, null, false, TargetName: "ahmed"), default);
        Assert.Equal("S-1-5-21-1-2-3-5000", a.TargetSid);
        Assert.Equal("ahmed", a.TargetName);
    }

    // ---------- print server ----------

    private static FakeExecutor Server(string? existingPortAddress = null, string shareOnServer = "Cairo-HP", string portOnServer = "SG_CAI_192.168.1.50") => new()
    {
        Responder = c => c.Name switch
        {
            "Get-PrinterDriver" => FakeExecutor.Ok(new Dictionary<string, object?> { ["Name"] = "HP Universal Printing PCL 6", ["Manufacturer"] = "HP" }),
            "Get-PrinterPort" => existingPortAddress is null ? FakeExecutor.Ok()
                : FakeExecutor.Ok(new Dictionary<string, object?> { ["Name"] = "SG_CAI_192.168.1.50", ["PrinterHostAddress"] = existingPortAddress }),
            "Get-Printer" => FakeExecutor.Ok(new Dictionary<string, object?> { ["Name"] = "Cairo-HP", ["ShareName"] = shareOnServer, ["PortName"] = portOnServer }),
            _ => FakeExecutor.Ok(),
        },
    };

    private static CreatePrinterRequest Req(string? inf = null) =>
        new(Cairo, "Cairo-HP", "192.168.1.50", "HP Universal Printing PCL 6", inf, null, null, null);

    [Fact]
    public async Task Create_runs_port_printer_and_branch_office()
    {
        var ps = Server();
        var rec = await Service(ps).CreateAsync(Req(), default);
        Assert.Equal(["Get-PrinterDriver", "Get-PrinterPort", "Add-PrinterPort", "Add-Printer", "Set-Printer"], ps.Commands.Select(c => c.Name).ToArray());
        var port = ps.Commands.Single(c => c.Name == "Add-PrinterPort");
        Assert.Equal("192.168.1.50", port.Parameters["PrinterHostAddress"]);
        Assert.Equal("SG_CAI_192.168.1.50", port.Parameters["Name"]);
        Assert.Equal("BranchOffice", ps.Commands.Single(c => c.Name == "Set-Printer").Parameters["RenderingMode"]);
        var add = ps.Commands.Single(c => c.Name == "Add-Printer");
        Assert.Contains("Shared", add.Switches);
        Assert.Equal("Cairo", add.Parameters["Location"]);
        Assert.True(rec.Managed);
        Assert.Equal(Cairo, rec.BranchId);
        Assert.Equal($@"\\{Environment.MachineName}\Cairo-HP", rec.Unc);
    }

    [Fact]
    public async Task Create_with_inf_installs_driver_first()
    {
        var ps = Server();
        await Service(ps).CreateAsync(Req(@"C:\Drivers\HP\hpcu.inf"), default);
        Assert.Equal("Add-PrinterDriver", ps.Commands[0].Name);
        Assert.Equal(@"C:\Drivers\HP\hpcu.inf", ps.Commands[0].Parameters["InfPath"]);
    }

    [Fact]
    public async Task Port_with_other_address_is_refused()
    {
        var ps = Server("192.168.1.60");
        await Assert.ThrowsAsync<ArgumentException>(() => Service(ps).CreateAsync(Req(), default));
        Assert.DoesNotContain(ps.Commands, c => c.Name == "Add-Printer");
    }

    [Fact]
    public async Task Delete_unmanaged_only_forgets_it()
    {
        var ps = Server();
        var s = Service(ps);
        var rec = await s.RegisterAsync(new RegisterPrinterRequest(@"\\SRV\HP", null), default);
        Assert.True(await s.DeleteAsync(rec.Id, true, default));
        Assert.DoesNotContain(ps.Commands, c => c.Name == "Remove-Printer");
        Assert.DoesNotContain((await s.OverviewAsync(null, default)).Printers, p => p.Id == rec.Id);
    }

    [Fact]
    public async Task Delete_managed_removes_from_server_and_its_assignments()
    {
        var ps = Server();
        var s = Service(ps);
        var rec = await s.CreateAsync(Req(), default);
        await s.AddAsync(new PrinterAssignmentRequest(rec.Unc, PrinterTargets.Everyone, null, false), default);
        Assert.True(await s.DeleteAsync(rec.Id, true, default));
        Assert.Equal("Cairo-HP", ps.Commands.Single(c => c.Name == "Remove-Printer").Parameters["Name"]);
        Assert.Empty((await s.OverviewAsync(null, default)).Assignments);
    }

    [Fact]
    public async Task Delete_skips_a_printer_whose_share_is_gone()
    {
        var ps = Server(shareOnServer: "Cairo-HP-2"); // the share ServerGuard made is gone; a hand-made printer has the same name
        var s = Service(ps);
        var rec = await s.CreateAsync(Req(), default);
        Assert.True(await s.DeleteAsync(rec.Id, true, default));
        Assert.DoesNotContain(ps.Commands, c => c.Name == "Remove-Printer");
    }

    [Fact]
    public async Task Delete_skips_a_printer_not_on_a_serverguard_port()
    {
        var ps = Server(portOnServer: "IP_192.168.1.50");
        var s = Service(ps);
        var rec = await s.CreateAsync(Req(), default);
        Assert.True(await s.DeleteAsync(rec.Id, true, default));
        Assert.DoesNotContain(ps.Commands, c => c.Name == "Remove-Printer");
    }

    [Fact]
    public async Task Printer_of_a_deleted_branch_shows_as_general()
    {
        var s = Service(Ps());
        var unknown = Guid.NewGuid();
        System.IO.Directory.CreateDirectory(Path.Combine(_dir, "network"));
        File.WriteAllText(Path.Combine(_dir, "network", "printers.json"),
            "{\"Printers\":[{\"Id\":\"66666666-6666-6666-6666-666666666666\",\"Unc\":\"\\\\\\\\SRV\\\\Old\",\"BranchId\":\"" + unknown + "\",\"Managed\":false}]}");
        var p = Assert.Single((await s.OverviewAsync(null, default)).Printers, x => x.Unc == @"\\SRV\Old");
        Assert.Null(p.BranchId);
    }

    [Fact]
    public async Task Moving_a_printer_with_branch_assignments_is_refused()
    {
        var s = Service(Ps());
        var other = Guid.Parse("77777777-7777-7777-7777-777777777777");
        var svc = new PrinterService(Ps(), new DomainService(Ps()), new GpoService(Ps()), new FakeBranches(
            new(Cairo, "Cairo", "cai", "OU=Cairo,DC=contoso,DC=local"), new(other, "Alex", "alx", "OU=Alex,DC=contoso,DC=local"), new(NoOu, "Giza", "giz", null)));
        await svc.RegisterAsync(new RegisterPrinterRequest(@"\\SRV\HP", Cairo), default);
        await svc.AddAsync(new PrinterAssignmentRequest(@"\\SRV\HP", PrinterTargets.Branch, null, false, TargetBranch: Cairo), default);
        await Assert.ThrowsAsync<ArgumentException>(() => svc.RegisterAsync(new RegisterPrinterRequest(@"\\SRV\HP", other), default));
        await svc.AddAsync(new PrinterAssignmentRequest(@"\\SRV\HP", PrinterTargets.Everyone, null, false), default);
        await Assert.ThrowsAsync<ArgumentException>(() => svc.RegisterAsync(new RegisterPrinterRequest(@"\\SRV\HP", NoOu), default));
        _ = s;
    }
}
