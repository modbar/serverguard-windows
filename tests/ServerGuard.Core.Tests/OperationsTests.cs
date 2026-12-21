using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Agent.Software;
using ServerGuard.Agent.Updates;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Operations;
using ServerGuard.Core.Security;
using ServerGuard.Core.Software;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Operations.Laps;
using ServerGuard.Operations.Lifecycle;
using ServerGuard.Operations.Resilience;
using ServerGuard.Operations.SelfService;
using ServerGuard.Operations.Updates;
using ServerGuard.Software;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class UninstallerTests
{
    [Theory]
    [InlineData("\"C:\\Program Files\\App\\uninst.exe\" /x", "C:\\Program Files\\App\\uninst.exe", "/x")]
    [InlineData("C:\\Program Files\\App\\uninst.exe /S", "C:\\Program Files\\App\\uninst.exe", "/S")]
    [InlineData("C:\\Tools\\remove.exe", "C:\\Tools\\remove.exe", "")]
    public void Split(string line, string exe, string args) => Assert.Equal((exe, args), Uninstaller.Split(line));

    private const string Code = "{11111111-2222-3333-4444-555555555555}";

    [Fact]
    public void Msi_products_use_msiexec_x()
    {
        var psi = Uninstaller.Command(new UninstallEntry("7-Zip", Code, null, $"MsiExec.exe /I{Code}"), null, @"C:\l.log")!;
        Assert.EndsWith("msiexec.exe", psi.FileName, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith($"/x {Code} /qn /norestart", psi.Arguments);
        // An msiexec uninstall string without the WindowsInstaller flag is still treated as MSI.
        Assert.StartsWith($"/x {Code} /qn", Uninstaller.Command(new UninstallEntry("X", null, null, $"MsiExec.exe /X{Code}"), null, "l")!.Arguments);
    }

    [Fact]
    public void Exe_programs_use_quiet_string_or_uninstall_string_plus_switches()
    {
        var quiet = Uninstaller.Command(new UninstallEntry("App", null, "\"C:\\A\\u.exe\" /SILENT", "\"C:\\A\\u.exe\""), "/S", "l")!;
        Assert.Equal(("C:\\A\\u.exe", "/SILENT"), (quiet.FileName, quiet.Arguments));
        var plain = Uninstaller.Command(new UninstallEntry("App", null, null, "\"C:\\A\\u.exe\" _?=C:\\A"), "/S", "l")!;
        Assert.Equal(("C:\\A\\u.exe", "_?=C:\\A /S"), (plain.FileName, plain.Arguments));
        Assert.Null(Uninstaller.Command(new UninstallEntry("App", null, null, null), "/S", "l"));
    }
}

public class SoftwareResolveTests
{
    private static SoftwarePackage P(string name, bool ready) => new() { Name = name, Sha256 = ready ? new string('A', 64) : "", Size = ready ? 1 : 0 };
    private static Assignment A(SoftwarePackage p, string action) => new() { PackageId = p.Id, Action = action };

    [Fact]
    public void Removal_wins_needs_no_file_and_is_never_sent_to_old_agents()
    {
        var chrome = P("Chrome", true);
        var teamviewer = P("TeamViewer", false); // name only: removal does not need an installer
        var pending = P("Pending", false);
        var pk = new[] { chrome, teamviewer, pending }.ToDictionary(p => p.Id);
        Assignment[] matched = [A(chrome, "install"), A(chrome, "uninstall"), A(teamviewer, "uninstall"), A(pending, "install")];

        var now = SoftwareCatalog.Resolve(matched, pk, supportsUninstall: true);
        Assert.Equal(2, now.Count);
        Assert.All(now, p => Assert.Equal(PackageActions.Uninstall, p.Action));

        var old = SoftwareCatalog.Resolve(matched, pk, supportsUninstall: false);
        Assert.Empty(old); // Chrome is to be removed: an old agent must not install it either
    }

    [Fact]
    public void Inventory_counts_computers_and_licences()
    {
        (string, IReadOnlyList<SoftwareItem>)[] data =
        [
            ("PC1", [new("AutoCAD 2025", "25.0", "Autodesk"), new("Microsoft Office Word", "16", "Microsoft")]),
            ("PC2", [new("AutoCAD 2025", "25.1", "Autodesk"), new("Microsoft Office Excel", "16", "Microsoft"), new("Microsoft Office Word", "16", "Microsoft")]),
            ("PC3", [new("autocad 2025", "25.1", null)]),
        ];
        var inv = SoftwareInventory.Aggregate(data);
        var cad = inv[0];
        Assert.Equal(("AutoCAD 2025", 3, "Autodesk"), (cad.Name, cad.Computers, cad.Publisher));
        Assert.Equal(["25.0", "25.1"], cad.Versions);

        var lic = SoftwareInventory.Check([new Licence { Product = "AutoCAD", Owned = 2 }, new Licence { Product = "Microsoft Office", Owned = 5 }], data);
        Assert.True(lic[0].OverLimit);
        Assert.Equal(3, lic[0].Installed);
        Assert.Equal(2, lic[1].Installed); // PC2 counted once although it has Word and Excel
        Assert.False(lic[1].OverLimit);
    }
}

[SupportedOSPlatform("windows")]
public class WindowsUpdateTests
{
    [Fact]
    public void Parses_scan_output_with_several_one_or_no_updates()
    {
        var many = WindowsUpdater.ParseScan("noise\n{\"count\":2,\"items\":[{\"title\":\"2026-11 Cumulative Update\",\"kb\":\"5050001\",\"severity\":\"Critical\"},{\"title\":\"Defender\",\"kb\":\"\",\"severity\":\"\"}]}")!.Value;
        Assert.Equal(2, many.Count);
        Assert.Equal(("KB5050001", "Critical"), (many.Items[0].Kb, many.Items[0].Severity));
        Assert.Null(many.Items[1].Kb);
        var one = WindowsUpdater.ParseScan("{\"count\":1,\"items\":{\"title\":\"Only\",\"kb\":\"1\",\"severity\":null}}")!.Value;
        Assert.Equal("Only", Assert.Single(one.Items).Title);
        Assert.Equal(0, WindowsUpdater.ParseScan("{\"count\":0,\"items\":[]}")!.Value.Count);
        Assert.Null(WindowsUpdater.ParseScan("Exception from HRESULT: 0x8024402C"));
    }

    [Fact]
    public void Parses_install_result()
    {
        var r = WindowsUpdater.ParseInstall("{\"installed\":3,\"failed\":1,\"reboot\":true}", DateTimeOffset.UnixEpoch)!;
        Assert.Equal((3, 1, true), (r.Installed, r.Failed, r.RebootRequired));
    }

    [Fact]
    public void Classifies_most_urgent_first()
    {
        var now = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        var old = now.AddDays(-45);
        Assert.Equal(UpdateStatuses.Installing, UpdatesService.Classify(new DeviceUpdateState { Installing = true, Pending = 3 }, old, true, now));
        Assert.Equal(UpdateStatuses.Requested, UpdatesService.Classify(new DeviceUpdateState { InstallRequestedUtc = now }, old, false, now));
        Assert.Equal(UpdateStatuses.Reboot, UpdatesService.Classify(new DeviceUpdateState { Pending = 2 }, old, true, now));
        Assert.Equal(UpdateStatuses.Pending, UpdatesService.Classify(new DeviceUpdateState { Pending = 2 }, now, false, now));
        Assert.Equal(UpdateStatuses.Stale, UpdatesService.Classify(null, old, false, now));
        Assert.Equal(UpdateStatuses.Ok, UpdatesService.Classify(new DeviceUpdateState { Pending = 0 }, now.AddDays(-3), false, now));
        Assert.Equal(UpdateStatuses.Unknown, UpdatesService.Classify(null, null, false, now));
    }
}

[SupportedOSPlatform("windows")]
public class LapsAndDcTests
{
    [Fact]
    public void Laps_policy_backs_up_to_ad_with_the_chosen_rules()
    {
        var v = LapsService.PolicyValues(new LapsSettings(30, 16, 4)).ToDictionary(x => x.Name, x => x.Value);
        Assert.Equal(2, v["BackupDirectory"]);
        Assert.Equal((30, 16, 4), (v["PasswordAgeDays"], v["PasswordLength"], v["PasswordComplexity"]));
        Assert.Throws<ArgumentException>(() => LapsService.PolicyValues(new LapsSettings(0)));
        Assert.Throws<ArgumentException>(() => LapsService.PolicyValues(new LapsSettings(30, 6)));
        Assert.Throws<ArgumentException>(() => LapsService.PolicyValues(new LapsSettings(30, 15, 5)));
    }

    [Fact]
    public void Laps_expiration_filetime_is_read()
    {
        var when = new DateTimeOffset(2026, 12, 31, 10, 0, 0, TimeSpan.Zero);
        Assert.Equal(when, LapsService.FromFileTime(when.ToFileTime().ToString()));
        Assert.Null(LapsService.FromFileTime(null));
        Assert.Null(LapsService.FromFileTime("0"));
    }

    [Theory]
    [InlineData("192.168.2.0/24", "192.168.2.0/24")]
    [InlineData("192.168.2.77/24", "192.168.2.0/24")]
    [InlineData("10.20.0.0/16", "10.20.0.0/16")]
    [InlineData("192.168.2.0", null)]
    [InlineData("192.168.2.0/4", null)]
    [InlineData("fe80::1/64", null)]
    public void Subnets_are_normalized(string input, string? expected) => Assert.Equal(expected, DcHealthService.NormalizeSubnet(input));

    [Fact]
    public void Single_writable_dc_is_flagged()
    {
        DcInfo Dc(string n, bool ro, bool gc = true) => new(n, null, null, null, ro, gc, [], null);
        Assert.Contains("single-dc", DcHealthService.Assess([Dc("DC1", false), Dc("BR-RODC", true)], []));
        Assert.Empty(DcHealthService.Assess([Dc("DC1", false), Dc("DC2", false)], []));
        Assert.Contains("replication", DcHealthService.Assess([Dc("DC1", false), Dc("DC2", false)], [new("DC2", "DC1", 3, null, "1722")]));
    }

    [Fact]
    public void Rodc_command_needs_a_site()
    {
        var cmd = DomainService.AdditionalDcCommand(new AdditionalDcRequest("corp.contoso.com", "CONTOSO\\admin", "P@ssw0rd!", "Dsrm-Passw0rd!", true, "Alex-Branch"), testOnly: true);
        Assert.Contains("ReadOnlyReplica", cmd.Switches);
        Assert.Equal("Alex-Branch", cmd.Parameters["SiteName"]);
        Assert.Throws<DirectoryValidationException>(() => DomainService.AdditionalDcCommand(new AdditionalDcRequest("corp.contoso.com", "a", "p", "Dsrm-Passw0rd!", true), true));
        Assert.DoesNotContain("ReadOnlyReplica", DomainService.AdditionalDcCommand(new AdditionalDcRequest("corp.contoso.com", "a", "p", "Dsrm-Passw0rd!"), true).Switches);
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class SelfServiceAndLifecycleTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-ops-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public SelfServiceAndLifecycleTests() => JsonFile.DataDirectory = _dir;

    private static FakeExecutor Ad() => new()
    {
        Responder = c => c.Name switch
        {
            "Get-ADUser" => FakeExecutor.Ok(new Dictionary<string, object?>
            {
                ["SamAccountName"] = c.Parameters["Identity"], ["Name"] = c.Parameters["Identity"], ["Enabled"] = true,
                ["UserPrincipalName"] = $"{c.Parameters["Identity"]}@contoso.com", ["DistinguishedName"] = $"CN={c.Parameters["Identity"]},OU=Staff,DC=contoso,DC=com",
                ["adminCount"] = c.Parameters["Identity"] is "boss" ? 1 : null,
                ["MemberOf"] = new[] { "CN=Accounting,OU=Groups,DC=contoso,DC=com", "CN=VPN,OU=Groups,DC=contoso,DC=com" },
            }),
            "Get-ADObject" => FakeExecutor.Ok(new Dictionary<string, object?> { ["objectSid"] = "S-1-5-21-1-2-3-1105", ["isCriticalSystemObject"] = false }),
            _ => FakeExecutor.Ok(),
        },
    };

    private static PasswordResetService Reset(FakeExecutor ps) =>
        new(new DirectoryService(ps), ps, new SecretBox(new FakeMachineProtector()), TimeProvider.System);

    [Theory]
    [InlineData("CONTOSO\\Sara.Ali", "sara.ali")]
    [InlineData("sara@corp.contoso.com", "sara")]
    [InlineData(" ahmed ", "ahmed")]
    [InlineData("a b", null)]
    [InlineData("x';drop", null)]
    public void Normalizes_user_names(string input, string? expected) => Assert.Equal(expected, PasswordResetService.NormalizeUser(input));

    [Fact]
    public async Task Reset_needs_enabled_feature_a_valid_one_time_code_and_a_normal_account()
    {
        var ps = Ad();
        var s = Reset(ps);
        var req = (string user, string code) => new SelfResetRequest(user, code, "N3w-Passw0rd!");
        await Assert.ThrowsAsync<ResetRefusedException>(() => s.ResetAsync(req("sara", "000000"), "10.0.0.5", default)); // disabled
        s.SetEnabled(true);

        var e = await s.EnrollAsync("CONTOSO\\sara", "it", confirmed: true, default);
        Assert.StartsWith("otpauth://totp/", e.OtpauthUri);
        Assert.StartsWith("data:image/png;base64,", e.QrPng);
        var code = Totp.Compute(Base32.Decode(e.Secret), DateTimeOffset.UtcNow);

        await Assert.ThrowsAsync<ResetRefusedException>(() => s.ResetAsync(req("sara", code == "111111" ? "222222" : "111111"), "10.0.0.5", default));
        Assert.Equal("sara", await s.ResetAsync(req("sara", code), "10.0.0.5", default));
        Assert.Contains(ps.Commands, c => c.Name == "Set-ADAccountPassword" && (string)c.Parameters["Identity"]! == "sara");
        Assert.Contains(ps.Commands, c => c.Name == "Unlock-ADAccount");
        await Assert.ThrowsAsync<ResetRefusedException>(() => s.ResetAsync(req("sara", code), "10.0.0.5", default)); // same code twice

        // Not enrolled / admin accounts.
        await Assert.ThrowsAsync<ResetRefusedException>(() => s.ResetAsync(req("ahmed", code), "10.0.0.6", default));
        var b = await s.EnrollAsync("boss", "it", true, default);
        var ex = await Assert.ThrowsAsync<ResetRefusedException>(() => s.ResetAsync(req("boss", Totp.Compute(Base32.Decode(b.Secret), DateTimeOffset.UtcNow)), "10.0.0.6", default));
        Assert.Contains("administrator", ex.Message);
    }

    [Fact]
    public async Task Wrong_codes_lock_the_account_for_a_while()
    {
        var s = Reset(Ad());
        s.SetEnabled(true);
        await s.EnrollAsync("sara", "it", true, default);
        for (var i = 0; i < 5; i++)
            await Assert.ThrowsAsync<ResetRefusedException>(() => s.ResetAsync(new SelfResetRequest("sara", "999999", "N3w-Passw0rd!"), $"10.0.1.{i}", default));
        var ex = await Assert.ThrowsAsync<ResetRefusedException>(() => s.ResetAsync(new SelfResetRequest("sara", "999999", "x"), "10.0.2.1", default));
        Assert.Contains("15 minutes", ex.Message);
    }

    [Fact]
    public async Task Self_registration_is_confirmed_by_a_first_code()
    {
        var s = Reset(Ad());
        var e = await s.EnrollAsync("sara", "sara", confirmed: false, default);
        Assert.False(s.IsEnrolled("sara"));
        Assert.True(s.Confirm("CONTOSO\\sara", Totp.Compute(Base32.Decode(e.Secret), DateTimeOffset.UtcNow)));
        Assert.True(s.IsEnrolled("sara"));
    }

    [Fact]
    public async Task Leaver_is_disabled_first_then_groups_removed_and_phone_unregistered()
    {
        var ps = Ad();
        var reset = Reset(ps);
        await reset.EnrollAsync("sara", "it", true, default);
        var svc = new LifecycleService(new DirectoryService(ps), ps, reset, TimeProvider.System, NullLogger<LifecycleService>.Instance);
        svc.SaveSettings(new LifecycleSettings { DisabledOuDn = "OU=Leavers,DC=contoso,DC=com" });

        var r = await svc.OffboardAsync(new OffboardRequest("sara", Note: "resigned"), "admin", default);
        Assert.Equal(["disable", "password", "groups", "description", "move", "reset-phone"], r.Steps.Select(s => s.Step));
        Assert.All(r.Steps, s => Assert.True(s.Ok, s.Detail));
        var names = ps.Commands.Select(c => c.Name).ToList();
        Assert.True(names.IndexOf("Disable-ADAccount") < names.IndexOf("Set-ADAccountPassword"));
        var remove = ps.Commands.Single(c => c.Name == "Remove-ADPrincipalGroupMembership");
        Assert.Equal(2, ((string[])remove.Parameters["MemberOf"]!).Length);
        Assert.Contains(ps.Commands, c => c.Name == "Move-ADObject" && (string)c.Parameters["TargetPath"]! == "OU=Leavers,DC=contoso,DC=com");
        Assert.False(reset.IsEnrolled("sara"));
        Assert.Single(svc.History());
    }

    [Fact]
    public async Task Joiner_gets_profile_ou_groups_and_one_time_password()
    {
        var ps = Ad();
        ps.Responder = c => c.Name switch
        {
            "New-ADUser" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "CN=Mona Adel,OU=Accounting,DC=contoso,DC=com" }),
            "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DNSRoot"] = "contoso.com" }),
            _ => Ad().Responder!(c),
        };
        var reset = Reset(ps);
        var svc = new LifecycleService(new DirectoryService(ps), ps, reset, TimeProvider.System, NullLogger<LifecycleService>.Instance);
        var t = svc.SaveTemplate(null, new NewRoleTemplate("Accounting", "OU=Accounting,DC=contoso,DC=com", ["CN=Accounting,OU=Groups,DC=contoso,DC=com", "CN=Accounting,OU=Groups,DC=contoso,DC=com"], "Finance", "Accountant"));
        Assert.Single(t.Groups);
        Assert.Throws<ArgumentException>(() => svc.SaveTemplate(null, new NewRoleTemplate("accounting", null, null, null, null)));

        var r = await svc.OnboardAsync(new OnboardRequest(t.Id, "Mona", "Adel", "mona.adel", null, null, null, EnrollReset: true), "admin", default);
        Assert.NotNull(r.Password);
        Assert.NotNull(r.Reset);
        var create = ps.Commands.Single(c => c.Name == "New-ADUser");
        Assert.Equal("OU=Accounting,DC=contoso,DC=com", create.Parameters["Path"]);
        Assert.Equal("Finance", create.Parameters["Department"]);
        Assert.Contains(ps.Commands, c => c.Name == "Add-ADPrincipalGroupMembership");
        Assert.True(reset.IsEnrolled("mona.adel"));
    }

    private sealed class StubHomes(string? answer) : IHomeFolderProvisioner
    {
        public List<string> Asked { get; } = [];
        public Task<string?> ProvisionNewUserAsync(string sam, CancellationToken ct = default) { Asked.Add(sam); return Task.FromResult(answer); }
    }

    [Theory]
    [InlineData("failed: access denied", false)]
    [InlineData(@"ok: \\fs1\Users$\mona.adel as H:", true)]
    public async Task Joiner_home_folder_is_a_step_and_never_fails_onboarding(string answer, bool ok)
    {
        var ps = Ad();
        ps.Responder = c => c.Name switch
        {
            "New-ADUser" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "CN=Mona Adel,DC=contoso,DC=com" }),
            "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DNSRoot"] = "contoso.com" }),
            _ => Ad().Responder!(c),
        };
        var homes = new StubHomes(answer);
        var svc = new LifecycleService(new DirectoryService(ps), ps, Reset(ps), TimeProvider.System, NullLogger<LifecycleService>.Instance, homes);

        var r = await svc.OnboardAsync(new OnboardRequest(null, "Mona", "Adel", "mona.adel", null, null, null), "admin", default);
        Assert.Equal("mona.adel", r.SamAccountName);
        Assert.Equal(["mona.adel"], homes.Asked);
        var step = Assert.Single(svc.History()[0].Steps, s => s.Step == "home-folder");
        Assert.Equal(ok, step.Ok);
        Assert.Equal(answer, step.Detail);
    }

    [Fact]
    public async Task Joiner_without_auto_home_folder_has_no_step()
    {
        var ps = Ad();
        ps.Responder = c => c.Name switch
        {
            "New-ADUser" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "CN=Mona Adel,DC=contoso,DC=com" }),
            "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DNSRoot"] = "contoso.com" }),
            _ => Ad().Responder!(c),
        };
        var svc = new LifecycleService(new DirectoryService(ps), ps, Reset(ps), TimeProvider.System, NullLogger<LifecycleService>.Instance, new StubHomes(null));
        await svc.OnboardAsync(new OnboardRequest(null, "Mona", "Adel", "mona.adel", null, null, null), "admin", default);
        Assert.DoesNotContain(svc.History()[0].Steps, s => s.Step == "home-folder");
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}
