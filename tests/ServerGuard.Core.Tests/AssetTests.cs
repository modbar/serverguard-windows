using System.Runtime.Versioning;
using System.Text;
using Xunit.Abstractions;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Assets;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Crypto;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class HardwareTests(ITestOutputHelper output)
{
    /// <summary>One SMBIOS structure: formatted area (type, length, handle, fields) + strings + double zero.</summary>
    private static byte[] Struct(byte type, byte[] fields, params string[] strings)
    {
        var bytes = new List<byte> { type, (byte)(4 + fields.Length), 0, 0 };
        bytes.AddRange(fields);
        if (strings.Length == 0) bytes.Add(0);
        foreach (var s in strings) { bytes.AddRange(Encoding.ASCII.GetBytes(s)); bytes.Add(0); }
        bytes.Add(0);
        return [.. bytes];
    }

    private static byte[] Raw(params byte[][] structs)
    {
        var table = structs.SelectMany(s => s).ToArray();
        return [0, 3, 4, 0, .. BitConverter.GetBytes((uint)table.Length), .. table];
    }

    [Fact]
    public void Parses_the_firmware_tables()
    {
        var uuid = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var raw = Raw(
            Struct(0, [1, 2, 0, 0, 3, 0], "Dell Inc.", "1.21.0", "03/15/2024"),
            // type 1: manufacturer(1) product(2) version(3) serial(4) uuid wake sku(5) family(6)
            Struct(1, [1, 2, 0, 3, .. uuid, 6, 4, 5], "Dell Inc.", "Latitude 5440", "7XK2J34", "0C14", "Latitude"),
            Struct(2, [1, 2, 3, 4], "Dell Inc.", "0K4NW9", "A00", "/7XK2J34/CNCMK0043Q0123/"),
            Struct(3, [1, 10, 0, 2], "Dell Inc.", "7XK2J34"),
            Struct(127, []));
        var s = Hardware.Parse(raw);
        Assert.Equal("Dell Inc.", s.Manufacturer);
        Assert.Equal("Latitude 5440", s.Model);
        Assert.Equal("7XK2J34", s.SerialNumber);
        Assert.Equal("0C14", s.Sku);
        Assert.Equal("1.21.0", s.BiosVersion);
        Assert.Equal("03/15/2024", s.BiosDate);
        Assert.Equal(10, s.ChassisType);
        Assert.Equal(new Guid(uuid).ToString().ToUpperInvariant(), s.Uuid);
        var hw = Hardware.From(s, "Intel(R) Core(TM) i5", 8, 16L << 30, ["AA-BB-CC-DD-EE-FF"]);
        Assert.Equal("laptop", hw.Kind);

        // A self-built PC: placeholder strings, the serial comes from the board.
        var diy = Hardware.Parse(Raw(
            Struct(1, [1, 2, 0, 3], "System manufacturer", "System Product Name", "System Serial Number"),
            Struct(2, [1, 2, 0, 3], "ASUSTeK", "PRIME B550", "210586727800123"),
            Struct(3, [1, 3, 0, 2], "Default string", "Default string")));
        Assert.Null(diy.Manufacturer);
        Assert.Null(diy.SerialNumber);
        var d = Hardware.From(diy, null, 4, 0, []);
        Assert.Equal("210586727800123", d.SerialNumber);
        Assert.Equal("desktop", d.Kind);

        Assert.Equal("vm", Hardware.Kind(3, "Microsoft Corporation", "Virtual Machine"));
        Assert.Equal("vm", Hardware.Kind(1, "VMware, Inc.", "VMware7,1"));
        Assert.Equal("server", Hardware.Kind(23, "HPE", "ProLiant DL380"));
        Assert.Null(Hardware.Clean("To be filled by O.E.M."));
        Assert.Null(Hardware.Clean("0000000000000000"));
        Assert.Equal("PF3ABC12", Hardware.Clean(" PF3ABC12 "));
        Assert.Null(Hardware.Parse([1, 2, 3]).Model); // truncated data does not throw
        Assert.Null(Hardware.Parse(Raw([1, 200, 0, 0, 1])).Model); // a length past the end stops parsing
    }

    [Fact]
    public void Reads_this_computer_without_changing_anything()
    {
        var hw = Hardware.Read();
        output.WriteLine(hw.ToString());
        Assert.Contains(hw.Kind, new[] { "laptop", "desktop", "server", "vm", "other" });
        Assert.True(hw.LogicalCpus > 0);
        Assert.True(hw.MemoryBytes > 0);
    }
}

public class AssetRulesTests
{
    [Fact]
    public void Warranty_tags_and_csv()
    {
        var today = new DateOnly(2026, 12, 8);
        Assert.Equal((WarrantyStates.None, (int?)null), AssetRules.Warranty(null, today, 60));
        Assert.Equal((WarrantyStates.Ok, (int?)100), AssetRules.Warranty(today.AddDays(100), today, 60));
        Assert.Equal((WarrantyStates.Expiring, (int?)60), AssetRules.Warranty(today.AddDays(60), today, 60));
        Assert.Equal((WarrantyStates.Expiring, (int?)0), AssetRules.Warranty(today, today, 60));
        Assert.Equal((WarrantyStates.Expired, (int?)-1), AssetRules.Warranty(today.AddDays(-1), today, 60));

        Assert.Equal("IT-0001", AssetRules.NextTag("IT-", []));
        Assert.Equal("IT-0043", AssetRules.NextTag("IT-", ["IT-0042", "it-0007", "PR-0100", "IT-x"]));

        var a = new Asset
        {
            Tag = "IT-0001", Name = "لابتوب المحاسبة, الدور 2", Kind = "laptop", Status = "in-use", SerialNumber = "7XK2J34", Holder = "ali",
            HolderName = "علي \"المحاسب\"", Notes = "=HYPERLINK(\"http://x\")", Cost = 32500.5m, PurchaseDate = new DateOnly(2025, 1, 15),
            WarrantyEnds = new DateOnly(2028, 1, 15),
        };
        var csv = AssetRules.ToCsv([a]);
        Assert.StartsWith("﻿Tag,Name,", csv);
        Assert.Contains("\"'=HYPERLINK(\"\"http://x\"\")\"", csv); // the formula does not run in Excel
        var rows = AssetRules.ParseCsv(csv);
        Assert.Equal(2, rows.Count);
        var r = AssetRules.RowToRequest(rows[0], rows[1]);
        Assert.Equal(a.Name, r.Name);
        Assert.Equal(a.HolderName, r.HolderName);
        Assert.Equal(a.Notes, r.Notes);
        Assert.Equal(32500.5m, r.Cost);
        Assert.Equal(a.PurchaseDate, r.PurchaseDate);
        Assert.Equal(a.WarrantyEnds, r.WarrantyEnds);

        // Excel in Arabic/European locales saves with semicolons; dates as d/M/yyyy; column names with spaces.
        var semi = AssetRules.ParseCsv("Serial Number;Name;Purchase Date;Cost\r\nABC123;Printer;5/3/2024;1,200\r\n\r\n");
        var p = AssetRules.RowToRequest(semi[0], semi[1]);
        Assert.Equal("ABC123", p.SerialNumber);
        Assert.Equal(new DateOnly(2024, 3, 5), p.PurchaseDate);
        Assert.Equal(1200m, p.Cost);
        Assert.Throws<ArgumentException>(() => AssetRules.RowToRequest(["Name", "WarrantyEnds"], ["x", "next year"]));
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class AssetServiceTests : IDisposable
{
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _dir = new();

    public AssetServiceTests() => JsonFile.DataDirectory = _dir.Path;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }

    private static AssetRequest Req(string name, string? serial = null, string? computer = null, string? holder = null, DateOnly? purchase = null,
        int? months = null, DateOnly? warranty = null, string? tag = null, string? status = null) =>
        new(tag, name, "laptop", status, "Dell Inc.", "Latitude 5440", serial, computer, holder, null, null, null, "Raya", "INV-77",
            purchase, 30000, warranty, null, months);

    private static Guid Enroll(AgentRegistry agents, string machine, HardwareInfo? hw, params string[] users)
    {
        var e = agents.Enroll(new EnrollRequest(agents.EnrollmentKey(), machine, "CONTOSO", "Windows 11 Pro", "1.10.0"), "10.0.0.5")!;
        agents.Accept(agents.Get(e.AgentId)!, new AgentReport { MachineName = machine, Os = "Windows 11 Pro", Hardware = hw, LoggedOnUsers = users }, "10.0.0.5");
        return e.AgentId;
    }

    private static HardwareInfo Hw(string serial, string kind = "laptop") =>
        new("Dell Inc.", "Latitude 5440", serial, null, null, kind, "Dell Inc.", "1.21.0", null, "Intel i5", 8, 16L << 30, []);

    [Fact]
    public void Register_assign_return_discover_alert_and_import()
    {
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 8, 10, 0, 0, TimeSpan.Zero));
        var agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), clock, NullLogger<AgentRegistry>.Instance);
        var alerts = BitLockerServiceTests.Alerts();
        var departures = new List<Departure>();
        var svc = new AssetService(agents, alerts, clock, NullLogger<AssetService>.Instance, () => departures);
        var today = DateOnly.FromDateTime(clock.GetLocalNow().DateTime);

        // Create: tag is generated, warranty computed from months, duplicates refused.
        var a = svc.Save(null, Req("Ali laptop", "7XK2J34", "pc-ali", @"CONTOSO\ali", today.AddMonths(-35), months: 36), "it1");
        Assert.Equal("IT-0001", a.Tag);
        Assert.Equal("PC-ALI", a.ComputerName);
        Assert.Equal("ali", a.Holder);
        Assert.Equal(AssetStatuses.InUse, a.Status); // given to someone, no status: in use
        Assert.Equal(today.AddMonths(-35).AddMonths(36), a.WarrantyEnds);
        Assert.Throws<ArgumentException>(() => svc.Save(null, Req("Copy", "7xk2j34"), "it1"));
        Assert.Throws<ArgumentException>(() => svc.Save(null, Req("Copy", tag: "it-0001"), "it1"));
        Assert.Throws<ArgumentException>(() => svc.Save(null, Req("Copy", computer: "PC-ALI"), "it1"));
        Assert.Throws<ArgumentException>(() => svc.Save(null, Req("Bad", purchase: today, warranty: today.AddDays(-1)), "it1"));
        Assert.Throws<ArgumentException>(() => svc.Save(null, Req("Bad", holder: "a;b"), "it1"));
        var spare = svc.Save(null, Req("Spare", "SPARE1", warranty: today.AddDays(-10)), "it1");
        Assert.Equal("IT-0002", spare.Tag);
        Assert.Equal(AssetStatuses.InStock, spare.Status);

        // Agents: PC-ALI links by name (its serial differs: board swapped), a second PC is discovered.
        Enroll(agents, "PC-ALI", Hw("NEWBOARD1"), @"CONTOSO\ali");
        var omarPc = Enroll(agents, "PC-OMAR", Hw("9ZZ1234", "desktop"), @"CONTOSO\omar");
        var o = svc.Overview();
        var ali = o.Assets.Single(v => v.Asset.Id == a.Id);
        Assert.NotNull(ali.Live);
        Assert.True(ali.Live!.SerialMismatch);
        Assert.Equal(WarrantyStates.Expiring, ali.Warranty);
        Assert.Equal(WarrantyStates.Expired, o.Assets.Single(v => v.Asset.Id == spare.Id).Warranty);
        var found = Assert.Single(o.Discovered);
        Assert.Equal("PC-OMAR", found.MachineName);
        Assert.Equal(@"CONTOSO\omar", found.LoggedOnUser);
        Assert.Equal(1, o.Summary.SerialMismatches);
        Assert.Equal(1, o.Summary.WarrantyExpiring);
        Assert.Equal(1, o.Summary.WarrantyExpired);

        var added = svc.AddDiscovered(omarPc, "omar", "it1");
        Assert.Equal("IT-0003", added.Tag);
        Assert.Equal("desktop", added.Kind);
        Assert.Equal("9ZZ1234", added.SerialNumber);
        Assert.Equal(AssetStatuses.InUse, added.Status);
        Assert.Empty(svc.Overview().Discovered);

        // Alerts: warranty ending soon; the expired spare in stock does not nag.
        Assert.Equal(1, svc.Check());
        Assert.Contains(alerts.List(true), x => x.Key == $"asset:warranty:{a.Id}" && x.Severity == Severity.Warning);

        // Omar leaves: his PC must be collected. Returning it clears the alert.
        clock.Now = clock.Now.AddDays(1);
        departures.Add(new Departure("omar", clock.GetUtcNow()));
        Assert.Equal(2, svc.Check());
        Assert.Equal("omar", svc.Overview().Assets.Single(v => v.Asset.Id == added.Id).CollectFrom);
        var back = svc.Return(added.Id, new ReturnRequest("in-stock", "collected by IT"), "it1");
        Assert.Null(back.Holder);
        Assert.Equal("returned", back.History[^1].What);
        Assert.Equal(1, svc.Check());
        Assert.DoesNotContain(alerts.List(true), x => x.Key == $"asset:collect:{added.Id}");

        // Handing it out again after the departure does not ask to collect it again.
        clock.Now = clock.Now.AddHours(1);
        var given = svc.Assign(added.Id, new AssignRequest(@"omar@contoso.local", "Omar", "Sales", null, "came back"), "it1");
        Assert.Equal("omar", given.Holder);
        Assert.Null(svc.Overview().Assets.Single(v => v.Asset.Id == added.Id).CollectFrom);
        Assert.Throws<ArgumentException>(() => svc.Return(added.Id, new ReturnRequest("in-use", null), "it1"));

        // Retiring the laptop stops its warranty alert.
        svc.Return(a.Id, new ReturnRequest("retired", null), "it1");
        Assert.Equal(0, svc.Check());
        Assert.DoesNotContain(alerts.List(true), x => x.Key.StartsWith("asset:", StringComparison.Ordinal));

        // Edits are recorded in the history; saving the same values records nothing.
        Assert.Contains("Warranty: " + today.AddDays(-10).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), svc.Save(spare.Id, Req("Spare", "SPARE1", tag: "IT-0002") with { WarrantyEnds = null }, "it2").History[^1].Detail);
        var edited = svc.Save(spare.Id, Req("Spare", "SPARE1", tag: "IT-0002", warranty: today.AddDays(-10)) with { Notes = "shelf 3" }, "it2");
        Assert.Equal("edited", edited.History[^1].What);
        Assert.Equal(edited.UpdatedUtc, svc.Save(spare.Id, Req("Spare", "SPARE1", tag: "IT-0002", warranty: today.AddDays(-10)) with { Notes = "shelf 3" }, "it2").UpdatedUtc);

        // Import: matched by serial (empty cells keep values), new rows added, bad rows reported.
        var csv = "Tag,Name,SerialNumber,Location,WarrantyEnds\n,Spare,SPARE1,Store room,\n,Printer HR,PRN-1,HR,2029-01-01\n,Broken,X1,,someday\n";
        var r = svc.Import(csv, "it1");
        Assert.Equal(1, r.Added);
        Assert.Equal(1, r.Updated);
        Assert.Single(r.Errors);
        Assert.Contains("Row 4", r.Errors[0]);
        var s2 = svc.Get(spare.Id);
        Assert.Equal("Store room", s2.Location);
        Assert.Equal("shelf 3", s2.Notes);
        Assert.Equal(4, svc.All().Count);
        Assert.Single(svc.HeldBy("CONTOSO\\omar"));
        Assert.Equal(added.Id, svc.ForComputer("pc-omar")?.Id);

        Assert.True(svc.Delete(spare.Id));
        Assert.False(svc.Delete(spare.Id));
        Assert.Throws<ArgumentException>(() => svc.SaveSettings(new AssetSettings(WarnDays: 0)));
        Assert.Equal("USD", svc.SaveSettings(new AssetSettings(30, true, "DC1-", "usd")).Currency);
        Assert.Equal("DC1-0001", svc.Save(null, Req("Next"), "it1").Tag);
    }
}
