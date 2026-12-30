using ServerGuard.Agent.ResetJoin;

namespace ServerGuard.Core.Tests;

public class ResetChecksTests
{
    private const long Gb = 1L << 30;

    private static VolumeInfo V(string letter, string type = "Fixed", string fs = "NTFS", bool locked = false, long free = 100 * Gb, bool os = false) =>
        new(letter, type, fs, locked, free, os);

    private static ResetFacts Ok() => new(IsServer: false, EditionId: "Professional", WinRe: true, MdmWipeClass: true, ResetConfigExists: false,
        DataDrive: "D:", NoDataDriveOk: false, HasSecondFixedDrive: true, UnescrowedBitLockerDrives: [], WiredUp: true, WifiProfilesWithKey: 0,
        CFreeBytes: 50 * Gb, KitBytes: 200L << 20);

    [Fact]
    public void D_is_chosen_when_usable() =>
        Assert.Equal("D:", ResetChecks.ChooseDataDrive([V("C:", os: true), V("E:"), V("D:")], 10 * Gb));

    [Fact]
    public void E_is_chosen_when_D_is_removable_or_locked()
    {
        Assert.Equal("E:", ResetChecks.ChooseDataDrive([V("C:", os: true), V("D:", type: "Removable"), V("E:")], Gb));
        Assert.Equal("E:", ResetChecks.ChooseDataDrive([V("C:", os: true), V("D:", locked: true), V("E:")], Gb));
        Assert.Equal("E:", ResetChecks.ChooseDataDrive([V("C:", os: true), V("D:", type: "CD-ROM", fs: ""), V("E:")], Gb));
        Assert.Equal("E:", ResetChecks.ChooseDataDrive([V("C:", os: true), V("D:", fs: "FAT32"), V("E:")], Gb));
    }

    [Fact]
    public void No_target_when_nothing_has_room()
    {
        Assert.Null(ResetChecks.ChooseDataDrive([V("C:", os: true), V("D:", free: 5 * Gb)], 5 * Gb));
        Assert.Null(ResetChecks.ChooseDataDrive([V("C:", os: true)], 0));
    }

    [Fact]
    public void Only_C_needs_the_extra_confirmation()
    {
        Assert.Empty(ResetChecks.Problems(Ok()));
        var onlyC = Ok() with { DataDrive = null, HasSecondFixedDrive = false };
        Assert.Contains(ResetChecks.Problems(onlyC), p => p.Contains("only one drive", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(ResetChecks.Problems(onlyC with { NoDataDriveOk = true }));
        // A second drive exists but has no room: no silent loss, even with the confirmation.
        var full = Ok() with { DataDrive = null, HasSecondFixedDrive = true, NoDataDriveOk = true };
        Assert.Contains(ResetChecks.Problems(full), p => p.Contains("room", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Home_and_server_are_refused()
    {
        Assert.NotEmpty(ResetChecks.Problems(Ok() with { EditionId = "Core" }));
        Assert.NotEmpty(ResetChecks.Problems(Ok() with { EditionId = "CoreSingleLanguage" }));
        Assert.Empty(ResetChecks.Problems(Ok() with { EditionId = "EnterpriseS" }));
        Assert.Empty(ResetChecks.Problems(Ok() with { EditionId = "Education" }));
        Assert.NotEmpty(ResetChecks.Problems(Ok() with { IsServer = true }));
    }

    [Fact]
    public void No_network_after_reset_is_refused()
    {
        Assert.Contains(ResetChecks.Problems(Ok() with { WiredUp = false, WifiProfilesWithKey = 0 }), p => p.Contains("network", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(ResetChecks.Problems(Ok() with { WiredUp = false, WifiProfilesWithKey = 1 }));
    }

    [Fact]
    public void Recovery_and_existing_reset_config_and_bitlocker_are_checked()
    {
        Assert.NotEmpty(ResetChecks.Problems(Ok() with { WinRe = false }));
        Assert.NotEmpty(ResetChecks.Problems(Ok() with { MdmWipeClass = false }));
        Assert.NotEmpty(ResetChecks.Problems(Ok() with { ResetConfigExists = true }));
        Assert.Contains(ResetChecks.Problems(Ok() with { UnescrowedBitLockerDrives = ["E:"] }), p => p.Contains("E:"));
        Assert.NotEmpty(ResetChecks.Problems(Ok() with { CFreeBytes = 1 * Gb }));
    }

    [Fact]
    public void WinRe_status_parsing()
    {
        Assert.True(ResetChecks.WinReEnabled("""
            Windows Recovery Environment (Windows RE) and system reset configuration
            Information:

                Windows RE status:         Enabled
                Windows RE location:       \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE
            """));
        Assert.False(ResetChecks.WinReEnabled("""
                Windows RE status:         Disabled
                Windows RE location:
            """));
        // Localized output: no English status line, but a location means WinRE is enabled.
        Assert.True(ResetChecks.WinReEnabled("""
                حالة Windows RE:         ممكّن
                Windows RE location:       \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE
            """));
        Assert.False(ResetChecks.WinReEnabled(""));
    }
}

public class UserFolderCopyTests
{
    private static readonly DateTimeOffset At = new(2026, 12, 29, 14, 5, 0, TimeSpan.Zero);

    private static UserProfile P(string user, string sid = "S-1-5-21-1-2-3-1001", string? docs = null) => new(user, sid, new Dictionary<string, string>
    {
        ["Desktop"] = $@"C:\Users\{user}\Desktop",
        ["Documents"] = docs ?? $@"C:\Users\{user}\Documents",
        ["Downloads"] = $@"C:\Users\{user}\Downloads",
    });

    [Fact]
    public void Folders_go_under_Before_Reset_with_timestamp()
    {
        var plan = UserFolderCopy.Plan([P("ahmed")], "D:", At);
        Assert.Equal(3, plan.Count);
        Assert.Contains(plan, i => i.Source == @"C:\Users\ahmed\Documents" && i.Target == @"D:\Before-Reset\2026-12-29-1405\ahmed\Documents");
    }

    [Fact]
    public void Folders_already_on_the_data_drive_are_skipped()
    {
        var plan = UserFolderCopy.Plan([P("sara", docs: @"D:\Docs\sara")], "D:", At);
        Assert.DoesNotContain(plan, i => i.Folder == "Documents");
        Assert.Equal(2, plan.Count);
    }

    [Fact]
    public void Only_folders_on_the_windows_drive_are_copied_and_counted()
    {
        // The size check plans with "?:" before a drive is chosen: a folder on another drive or a share survives the reset.
        var p = new UserProfile("omar", "S-1-5-21-1-2-3-1002", new Dictionary<string, string>
        {
            ["Desktop"] = @"E:\Desk\omar",
            ["Documents"] = @"\\fs01\home\omar\Documents",
            ["Downloads"] = @"C:\Users\omar\Downloads",
        });
        var sizing = UserFolderCopy.Plan([p], "?:", At);
        Assert.Equal(["Downloads"], sizing.Select(i => i.Folder));
        Assert.Equal(["Downloads"], UserFolderCopy.Plan([p], "D:", At).Select(i => i.Folder));
        Assert.Empty(UserFolderCopy.Plan([p], "D:", At, osDrive: "F:"));
    }

    [Fact]
    public void System_profiles_are_skipped()
    {
        var plan = UserFolderCopy.Plan([P("Default"), P("Public"), P("defaultuser0"), P("svc", sid: "S-1-5-18"), P("lo", sid: "S-1-5-19"), P("ns", sid: "S-1-5-20"), P("mona")], "D:", At);
        Assert.All(plan, i => Assert.Equal("mona", i.User));
    }

    [Fact]
    public void Arabic_and_spaced_names_stay_single_arguments()
    {
        var item = UserFolderCopy.Plan([P("محمد علي")], "E:", At).First(i => i.Folder == "Desktop");
        var args = UserFolderCopy.RobocopyArgs(item);
        Assert.Equal(@"C:\Users\محمد علي\Desktop", args[0]);
        Assert.Equal(@"E:\Before-Reset\2026-12-29-1405\محمد علي\Desktop", args[1]);
        Assert.Equal(["/E", "/R:1", "/W:1", "/XJ", "/COPY:DATS", "/XA:O", "/NP", "/NFL", "/NDL"], args.Skip(2));
    }

    [Fact]
    public void Robocopy_8_and_above_is_failure()
    {
        Assert.True(UserFolderCopy.RobocopyOk(0));
        Assert.True(UserFolderCopy.RobocopyOk(7));
        Assert.False(UserFolderCopy.RobocopyOk(8));
        Assert.False(UserFolderCopy.RobocopyOk(16));
    }
}

public class ResetKitFilesTests
{
    private static readonly System.Xml.Linq.XNamespace U = "urn:schemas-microsoft-com:unattend";

    private static Join.ResetKitManifest Manifest(string? nwid = "a1b2c3d4e5f60708", string? thumb = "AB12") =>
        new(Guid.Parse("11111111-2222-3333-4444-555555555555"), "BR1-PC-001", false, "https://10.147.17.5:8443", thumb, "sgjt_" + new string('t', 43),
            "ENROLL-KEY", nwid,
            [new("anydesk", Guid.NewGuid(), "AnyDesk.exe", new string('a', 64), "exe", "--install \"C:\\Program Files (x86)\\AnyDesk\" --start-with-win --silent"),
             new("zerotier", Guid.NewGuid(), "ZeroTier One.msi", new string('b', 64), "msi", "")]);

    [Fact]
    public void Keyboards_and_locale_come_from_the_users_hive()
    {
        // HKU\<sid>\Control Panel\International\User Profile: languages in order, each with its keyboards (value = order).
        var tips = new Dictionary<string, IReadOnlyList<string>>
        {
            ["ar-EG"] = ["0C01:00000401"],
            ["en-US"] = ["0409:00000409", "0409:00020409"],
        };
        var l = ResetKitFiles.UserLocale(["ar-EG", "en-US"], x => tips.GetValueOrDefault(x, []), ["00000401"], "ar-EG");
        Assert.Equal(("0C01:00000401;0409:00000409", "ar-EG"), l);
    }

    [Fact]
    public void Keyboards_fall_back_to_the_preload_list_then_to_nothing()
    {
        Assert.Equal(("0401:00000401;0409:00000409", "ar-SA"),
            ResetKitFiles.UserLocale(null, _ => [], ["00000401", "00000409"], "ar-SA"));
        Assert.Equal(("0409:00020409", "en-GB"), ResetKitFiles.UserLocale(["en-GB"], _ => [], ["00020409"], null));
        Assert.Null(ResetKitFiles.UserLocale(null, _ => [], null, null));
        Assert.Null(ResetKitFiles.UserLocale([], _ => [], ["bad"], null));
    }

    [Fact]
    public void ResetConfig_runs_our_script_in_both_reset_phases()
    {
        var x = System.Xml.Linq.XDocument.Parse(ResetKitFiles.ResetConfigXml());
        var runs = x.Root!.Elements("Run").ToList();
        Assert.Equal(["BasicReset_AfterImageApply", "FactoryReset_AfterImageApply"], runs.Select(r => (string)r.Attribute("Phase")!).Order());
        Assert.All(runs, r => Assert.Equal(@"ServerGuard\after-image.cmd", (string)r.Element("Path")!));
    }

    [Fact]
    public void Unattend_escapes_values_and_hides_setup_pages()
    {
        var xml = ResetKitFiles.UnattendXml("BR1-PC-001", "0409:00000409", "ar-EG", "ar-SA", "ar-EG", "Egypt Standard Time", "p<&\"'x");
        var x = System.Xml.Linq.XDocument.Parse(xml);
        Assert.Equal("BR1-PC-001", x.Descendants(U + "ComputerName").Single().Value);
        var oobe = x.Descendants(U + "OOBE").Single();
        foreach (var e in new[] { "HideEULAPage", "HideOEMRegistrationScreen", "HideOnlineAccountScreens", "HideWirelessSetupInOOBE" })
            Assert.Equal("true", oobe.Element(U + e)!.Value);
        Assert.Equal("3", oobe.Element(U + "ProtectYourPC")!.Value);
        var account = x.Descendants(U + "LocalAccount").Single();
        Assert.Equal("SGSetup", account.Element(U + "Name")!.Value);
        var pw = account.Element(U + "Password")!;
        Assert.Equal("false", pw.Element(U + "PlainText")!.Value);
        Assert.Equal("p<&\"'xPassword", System.Text.Encoding.Unicode.GetString(Convert.FromBase64String(pw.Element(U + "Value")!.Value)));
        Assert.Equal("Egypt Standard Time", x.Descendants(U + "TimeZone").Single().Value);
        Assert.Equal("ar-EG", x.Descendants(U + "SystemLocale").Single().Value);
    }

    [Fact]
    public void Unattend_uses_the_local_name_of_the_administrators_group()
    {
        var x = System.Xml.Linq.XDocument.Parse(ResetKitFiles.UnattendXml("PC", "0401:00000401", "ar-EG", "ar-SA", "ar-EG", "UTC", "x", "المسؤولون"));
        Assert.Equal("المسؤولون", x.Descendants(U + "LocalAccount").Single().Element(U + "Group")!.Value);
    }

    [Fact]
    public void Only_our_own_reset_config_is_replaced()
    {
        Assert.True(ResetChecks.IsOurResetConfig(ResetKitFiles.ResetConfigXml()));
        Assert.False(ResetChecks.IsOurResetConfig("<Reset><Run Phase=\"BasicReset_AfterImageApply\"><Path>Vendor\\fix.cmd</Path></Run></Reset>"));
    }

    [Fact]
    public void Wifi_profiles_are_counted_from_the_profile_files()
    {
        var root = Path.Combine(Path.GetTempPath(), "sg-wlan-" + Guid.NewGuid().ToString("N"));
        try
        {
            Assert.Equal(0, ResetChecks.CountWifiProfiles(root));
            var nic = System.IO.Directory.CreateDirectory(Path.Combine(root, "{11111111-2222-3333-4444-555555555555}")).FullName;
            File.WriteAllText(Path.Combine(nic, "{A}.xml"), "<WLANProfile/>");
            File.WriteAllText(Path.Combine(nic, "{B}.xml"), "<WLANProfile/>");
            Assert.Equal(2, ResetChecks.CountWifiProfiles(root));
        }
        finally { if (System.IO.Directory.Exists(root)) System.IO.Directory.Delete(root, true); }
    }

    [Fact]
    public void Unattend_has_no_autologon() =>
        Assert.DoesNotContain("AutoLogon", ResetKitFiles.UnattendXml("PC", "0409:00000409", "en-US", "en-US", "en-US", "UTC", "x"));

    [Fact]
    public void Setup_password_is_long_and_random()
    {
        var a = ResetKitFiles.NewSetupPassword();
        Assert.Equal(24, a.Length);
        Assert.NotEqual(a, ResetKitFiles.NewSetupPassword());
    }

    [Fact]
    public void First_boot_script_is_embedded_and_mentions_every_step()
    {
        var ps = ResetKitFiles.FirstBootScript();
        foreach (var s in new[] { "wlan add profile", "zerotier-one_x64.exe", "msiexec", "AnyDesk", "ServerGuard.Agent.exe", "ServerGuard.Join.exe", "Disable-LocalUser", "ResetConfig.xml", "first-boot.json" })
            Assert.Contains(s, ps);
        var cmd = ResetKitFiles.AfterImageCmd();
        Assert.Contains("%TARGETOS%", cmd);
        Assert.Contains(@"Panther\unattend.xml", cmd);
        Assert.Contains(@"Setup\Scripts", cmd);
        Assert.Contains("first-boot.ps1", ResetKitFiles.SetupCompleteCmd());
    }

    [Fact]
    public void Join_and_agent_args_use_the_token_and_the_enrollment_key()
    {
        var c = ResetKitFiles.FirstBoot(Manifest(), "AnyDesk.exe", "ZeroTier One.msi");
        Assert.Equal(["--server", "https://10.147.17.5:8443", "--key", "sgjt_" + new string('t', 43), "--thumbprint", "AB12", "--zerotier", "a1b2c3d4e5f60708",
            "--no-agent", "--no-reboot", "--quiet"], c.JoinArgs);
        Assert.Equal(["install", "--server", "https://10.147.17.5:8443", "--key", "ENROLL-KEY", "--thumbprint", "AB12"], c.AgentArgs);
        Assert.Equal("a1b2c3d4e5f60708", c.ZeroTierNetworkId);
        Assert.Equal("ZeroTier One.msi", c.ZeroTierMsi);
        Assert.Equal("AnyDesk.exe", c.AnyDeskExe);
        Assert.Contains("--silent", c.AnyDeskArgs);
        Assert.Equal(Guid.Parse("11111111-2222-3333-4444-555555555555"), c.JobId);

        var noZt = ResetKitFiles.FirstBoot(Manifest(nwid: null, thumb: null), "AnyDesk.exe", null);
        Assert.DoesNotContain("--zerotier", noZt.JoinArgs);
        Assert.DoesNotContain("--thumbprint", noZt.JoinArgs);
        Assert.Null(noZt.ZeroTierMsi);
    }
}

public class ResetJoinRunnerTests
{
    private sealed class FakeSystem : IResetSystem
    {
        public List<string> Calls { get; } = [];
        public IReadOnlyList<string> Problems { get; set; } = [];
        public bool CopyOk { get; set; } = true;
        public bool StageThrows { get; set; }
        public bool WipeThrows { get; set; }
        public bool InspectThrows { get; set; }
        public Action? OnStage { get; set; }

        public Task<(IReadOnlyList<string> Problems, IReadOnlyList<CopyItem> Copy, string Summary)> InspectAsync(bool noDataDriveOk, CancellationToken ct)
        {
            Calls.Add($"inspect:{noDataDriveOk}");
            if (InspectThrows) throw new FormatException("bad volume json");
            return Task.FromResult<(IReadOnlyList<string>, IReadOnlyList<CopyItem>, string)>((Problems, [new CopyItem("u", "Desktop", @"C:\Users\u\Desktop", @"D:\Before-Reset\x\u\Desktop")], "D:"));
        }
        public Task<(bool Ok, string Summary)> CopyAsync(IReadOnlyList<CopyItem> items, CancellationToken ct)
        {
            Calls.Add("copy");
            return Task.FromResult((CopyOk, CopyOk ? "1 folder(s) copied" : "robocopy 8"));
        }
        public Task StageKitAsync(Join.ResetKitManifest m, CancellationToken ct)
        {
            Calls.Add("stage");
            OnStage?.Invoke();
            return StageThrows ? throw new IOException("hash mismatch") : Task.CompletedTask;
        }
        public void RemoveKit() => Calls.Add("remove-kit");
        public Task WipeAsync(CancellationToken ct)
        {
            Calls.Add("wipe");
            return WipeThrows ? throw new InvalidOperationException("doWipe failed") : Task.CompletedTask;
        }
    }

    private static readonly Guid Job = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    private readonly List<Join.ResetStepReport> _reports = [];
    private int _kitCalls;

    private Task<(bool Ok, string Output)> Run(FakeSystem sys, string argument) =>
        ResetJoinRunner.RunAsync(argument, r => { _reports.Add(r); return Task.CompletedTask; },
            _ => { _kitCalls++; return Task.FromResult(new Join.ResetKitManifest(Job, "BR1-PC-001", false, "https://x", null, "sgjt_x", "K", null, [])); },
            sys, TimeSpan.Zero, default);

    [Fact]
    public async Task Problems_stop_before_any_change()
    {
        var sys = new FakeSystem { Problems = ["Windows RE is disabled."] };
        var (ok, output) = await Run(sys, Job.ToString("N"));
        Assert.False(ok);
        Assert.Contains("Windows RE", output);
        Assert.Equal(["inspect:False"], sys.Calls);
        Assert.Equal(0, _kitCalls);
        var last = _reports.Last();
        Assert.Equal((Join.ResetJobStates.Checking, false), (last.State, last.Ok));
    }

    [Fact]
    public async Task Copy_failure_stops_before_staging()
    {
        var sys = new FakeSystem { CopyOk = false };
        var (ok, _) = await Run(sys, Job.ToString("N") + "|no-data-drive-ok");
        Assert.False(ok);
        Assert.Equal(["inspect:True", "copy"], sys.Calls);
        Assert.Equal((Join.ResetJobStates.CopyingFiles, false), (_reports.Last().State, _reports.Last().Ok));
    }

    [Fact]
    public async Task Staging_failure_cleans_up_and_never_wipes()
    {
        var sys = new FakeSystem { StageThrows = true };
        var (ok, output) = await Run(sys, Job.ToString("N"));
        Assert.False(ok);
        Assert.Contains("hash mismatch", output);
        Assert.Equal(["inspect:False", "copy", "stage", "remove-kit"], sys.Calls);
    }

    [Fact]
    public async Task Wipe_failure_cleans_up_and_reports()
    {
        var sys = new FakeSystem { WipeThrows = true };
        var (ok, _) = await Run(sys, Job.ToString("N"));
        Assert.False(ok);
        Assert.Equal(["inspect:False", "copy", "stage", "wipe", "remove-kit"], sys.Calls);
        Assert.Equal((Join.ResetJobStates.Resetting, false), (_reports.Last().State, _reports.Last().Ok));
    }

    [Fact]
    public async Task Happy_path_reports_states_in_order_then_wipes()
    {
        var sys = new FakeSystem();
        var (ok, _) = await Run(sys, Job.ToString("N"));
        Assert.True(ok);
        Assert.Equal(["inspect:False", "copy", "stage", "wipe"], sys.Calls);
        Assert.Equal([Join.ResetJobStates.Checking, Join.ResetJobStates.CopyingFiles, Join.ResetJobStates.StagingKit, Join.ResetJobStates.Resetting],
            _reports.Where(r => r.Ok).Select(r => r.State).Distinct());
        Assert.All(_reports, r => Assert.Equal(Job, r.JobId));
    }

    [Fact]
    public async Task Refused_resetting_report_cleans_up_and_never_wipes()
    {
        var sys = new FakeSystem();
        var (ok, output) = await ResetJoinRunner.RunAsync(Job.ToString("N"),
            r => r.State == Join.ResetJobStates.Resetting && r.Ok ? throw new HttpRequestException("409 cancelled") : Task.CompletedTask,
            _ => Task.FromResult(new Join.ResetKitManifest(Job, "BR1-PC-001", false, "https://x", null, "sgjt_x", "K", null, [])),
            sys, TimeSpan.Zero, default);
        Assert.False(ok);
        Assert.Contains("409", output);
        Assert.Equal(["inspect:False", "copy", "stage", "remove-kit"], sys.Calls);
    }

    [Fact]
    public async Task Stopping_the_agent_before_the_wipe_cleans_up()
    {
        using var cts = new CancellationTokenSource();
        var sys = new FakeSystem { OnStage = cts.Cancel };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ResetJoinRunner.RunAsync(Job.ToString("N"), _ => Task.CompletedTask,
            _ => Task.FromResult(new Join.ResetKitManifest(Job, "BR1-PC-001", false, "https://x", null, "sgjt_x", "K", null, [])),
            sys, TimeSpan.FromSeconds(30), cts.Token));
        Assert.Equal(["inspect:False", "copy", "stage", "remove-kit"], sys.Calls);
    }

    [Fact]
    public async Task Inspect_crash_is_reported_as_a_failed_check()
    {
        var sys = new FakeSystem { InspectThrows = true };
        var (ok, output) = await Run(sys, Job.ToString("N"));
        Assert.False(ok);
        Assert.Contains("bad volume json", output);
        Assert.Equal((Join.ResetJobStates.Checking, false), (_reports.Last().State, _reports.Last().Ok));
    }

    [Fact]
    public async Task Bad_argument_is_refused()
    {
        var (ok, _) = await Run(new FakeSystem(), "not-a-guid");
        Assert.False(ok);
        Assert.Empty(_reports);
    }
}
