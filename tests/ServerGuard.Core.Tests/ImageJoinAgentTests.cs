using ServerGuard.Agent.ImageJoin;
using ServerGuard.Core.Join;

namespace ServerGuard.Core.Tests;

/// <summary>"Install fresh Windows and join" on the agent: disk checks, generated scripts and the run with its undo.</summary>
public class ImageJoinAgentTests
{
    private const long Gb = 1L << 30;
    private const long Need = 8 * Gb;

    /// <summary>A good GPT/UEFI laptop: one disk, C: is partition 3, plenty of room.</summary>
    internal static DiskFacts Good() => new("GPT", false, 4, false, false, "UEFI", 0, 3, 600L * 1024 * 1024, 200 * Gb,
        "{11111111-2222-3333-4444-555555555555}", 120 * Gb, 150 * Gb, false, true, true, "AMD64", 1, true);

    [Fact]
    public void ImageChecks_GoodGpt_NoProblems() => Assert.Empty(ImageChecks.Problems(Good(), Need, win11: true, unsupportedHardwareOk: false));

    [Fact]
    public void ImageChecks_Dynamic_Refused() =>
        Assert.Contains(ImageChecks.Problems(Good() with { Dynamic = true }, Need, true, false), p => p.Contains("dynamic", StringComparison.OrdinalIgnoreCase));

    [Fact]
    public void ImageChecks_Mbr4Primaries_Refused()
    {
        var mbr = Good() with { PartitionStyle = "MBR", Firmware = "BIOS", PrimaryCount = 4 };
        Assert.Contains(ImageChecks.Problems(mbr, Need, false, false), p => p.Contains("four primary", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(ImageChecks.Problems(mbr with { PrimaryCount = 3 }, Need, false, false));
        // The extended partition takes one of the four MBR slots too.
        Assert.Contains(ImageChecks.Problems(mbr with { PrimaryCount = 3, HasExtended = true }, Need, false, false),
            p => p.Contains("four primary", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(ImageChecks.Problems(mbr with { PrimaryCount = 2, HasExtended = true }, Need, false, false));
    }

    [Fact]
    public void ImageChecks_MbrActiveOs_Refused()
    {
        var mbr = Good() with { PartitionStyle = "MBR", Firmware = "BIOS", PrimaryCount = 2, OsIsActiveSystemPartition = true };
        Assert.Contains(ImageChecks.Problems(mbr, Need, false, false), p => p.Contains("boot files", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ImageChecks_CannotShrink_Refused() =>
        Assert.Contains(ImageChecks.Problems(Good() with { ShrinkableBytes = 5 * Gb }, Need, true, false), p => p.Contains("shrink", StringComparison.OrdinalIgnoreCase));

    [Fact]
    public void ImageChecks_FreeUnder10Gb_Refused() =>
        Assert.Contains(ImageChecks.Problems(Good() with { FreeBytes = 17 * Gb }, Need, true, false), p => p.Contains("10 GB", StringComparison.Ordinal));

    [Fact]
    public void ImageChecks_Win11NoTpm_RefusedUnlessConfirmed()
    {
        var old = Good() with { Tpm20 = false };
        Assert.Contains(ImageChecks.Problems(old, Need, win11: true, unsupportedHardwareOk: false), p => p.Contains("TPM", StringComparison.Ordinal));
        Assert.Empty(ImageChecks.Problems(old, Need, win11: true, unsupportedHardwareOk: true));
        Assert.Empty(ImageChecks.Problems(old, Need, win11: false, unsupportedHardwareOk: false));
        Assert.Contains(ImageChecks.Problems(Good() with { SecureBootCapable = false }, Need, true, false), p => p.Contains("Secure Boot", StringComparison.Ordinal));
    }

    [Fact]
    public void ImageChecks_Encrypted_Allowed() => Assert.Empty(ImageChecks.Problems(Good() with { OsEncrypted = true }, Need, true, false));

    [Fact]
    public void ImageChecks_Home_Allowed() => Assert.Empty(ImageChecks.Problems(Good(), Need, true, false)); // the edition is not a check here

    [Fact]
    public void ImageChecks_ServerOrArm_Refused()
    {
        Assert.Contains(ImageChecks.Problems(Good() with { ProductType = 3 }, Need, true, false), p => p.Contains("server", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(ImageChecks.Problems(Good() with { Architecture = "ARM64" }, Need, true, false), p => p.Contains("x64", StringComparison.Ordinal));
    }

    [Fact]
    public void ImageChecks_DataDriveKeyNotBackedUp_Refused() =>
        Assert.Contains(ImageChecks.Problems(Good() with { DataKeysEscrowed = false }, Need, true, false), p => p.Contains("recovery key", StringComparison.Ordinal));

    [Fact]
    public void Target_FromFacts()
    {
        var t = ImageChecks.Target(Good());
        Assert.Equal(new ImageTarget(0, 3, 600L * 1024 * 1024, 200 * Gb, "{11111111-2222-3333-4444-555555555555}", "UEFI"), t);
    }

    [Fact]
    public void Win11_FromImageVersion()
    {
        Assert.True(ImageChecks.IsWindows11("10.0.26100"));
        Assert.True(ImageChecks.IsWindows11("10.0.22000"));
        Assert.False(ImageChecks.IsWindows11("10.0.19045"));
    }

    // ---------------- Task 7: boot entry, WinPE script, kit changes ----------------

    private static readonly System.Xml.Linq.XNamespace U = "urn:schemas-microsoft-com:unattend";
    private static readonly Guid Job = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    private static ImageTarget Gpt() => ImageChecks.Target(Good());
    private static ImageTarget Mbr() => new(1, 2, 105_906_176, 100 * Gb, "1A2B3C4D", "BIOS");

    [Fact]
    public void Bcd_Uefi_UsesWinloadEfi_AndBootSequence()
    {
        Assert.Equal(["/create", "/d", "ServerGuard ramdisk", "/device"], ImageScripts.BcdCreateDevice());
        Assert.Equal(["/create", "/d", "ServerGuard install", "/application", "osloader"], ImageScripts.BcdCreateLoader());
        const string dev = "{11111111-1111-1111-1111-111111111111}", ldr = "{22222222-2222-2222-2222-222222222222}";
        var cmds = ImageScripts.BcdSetUp(dev, ldr, "S:", "UEFI").Select(a => string.Join(' ', a)).ToList();
        Assert.Contains($"/set {dev} ramdisksdidevice partition=S:", cmds);
        Assert.Contains($@"/set {dev} ramdisksdipath \boot\boot.sdi", cmds);
        Assert.Contains($@"/set {ldr} device ramdisk=[S:]\sources\boot.wim,{dev}", cmds);
        Assert.Contains($@"/set {ldr} osdevice ramdisk=[S:]\sources\boot.wim,{dev}", cmds);
        Assert.Contains($@"/set {ldr} path \windows\system32\boot\winload.efi", cmds);
        Assert.Contains($"/set {ldr} winpe yes", cmds);
        Assert.Equal($"/bootsequence {ldr}", cmds[^1]); // one boot only, last, after everything is set
        Assert.Equal([["/delete", ldr, "/f"], ["/delete", dev, "/f"]], ImageScripts.BcdRemove(dev, ldr));
    }

    [Fact]
    public void Bcd_Bios_UsesWinloadExe()
    {
        var cmds = ImageScripts.BcdSetUp("{d}", "{l}", "S:", "BIOS").Select(a => string.Join(' ', a)).ToList();
        Assert.Contains(@"/set {l} path \windows\system32\boot\winload.exe", cmds);
        Assert.DoesNotContain(cmds, c => c.Contains("winload.efi"));
    }

    [Fact]
    public void ParseCreatedId_ReadsGuid()
    {
        Assert.Equal("{0cb3b571-2f2e-4343-a879-d86a476d7215}",
            ImageScripts.ParseCreatedId("The entry {0cb3b571-2f2e-4343-a879-d86a476d7215} was successfully created."));
        Assert.Equal("{0cb3b571-2f2e-4343-a879-d86a476d7215}", ImageScripts.ParseCreatedId("تم إنشاء الإدخال {0cb3b571-2f2e-4343-a879-d86a476d7215} بنجاح."));
        Assert.Null(ImageScripts.ParseCreatedId("The parameter is incorrect."));
    }

    private static int At(string script, string text)
    {
        var i = script.IndexOf(text, StringComparison.OrdinalIgnoreCase);
        Assert.True(i >= 0, $"'{text}' is not in the script");
        return i;
    }

    [Fact]
    public void InstallScript_FormatsOnlyAfterAllChecks()
    {
        var s = ImageScripts.InstallCmd(Gpt(), Job, "ar-SA");
        var format = At(s, "format fs=ntfs");
        Assert.True(At(s, "findstr /r /c:\" 629145600 *$\"") < format);
        Assert.True(At(s, "findstr /i /c:\"{11111111-2222-3333-4444-555555555555}\"") < format);
        Assert.True(At(s, "select disk 0") < format);
        Assert.True(At(s, "select partition 3") < format);
        Assert.True(format < At(s, @"dism /apply-image /imagefile:%SG%\install.wim /index:1 /applydir:W:\"));
        Assert.True(At(s, "/apply-image") < At(s, @"bcdboot W:\Windows /l ar-SA /f UEFI"));
        Assert.True(At(s, "bcdboot") < At(s, @"/add-driver /driver:%SG%\drivers /recurse"));
        Assert.True(At(s, "/add-driver") < At(s, @"call W:\Recovery\OEM\ServerGuard\after-image.cmd"));
        Assert.True(At(s, "set TARGETOS=W:\\Windows") < At(s, "after-image.cmd"));
        Assert.True(At(s, "after-image.cmd") < At(s, "delete partition override"));
        Assert.True(At(s, "delete partition override") < At(s, "extend"));
        Assert.Contains("*S-1-5-18:(OI)(CI)F", s); // the kit (token, keys) only for SYSTEM and Administrators
        Assert.Contains("\r\n", s);
    }

    [Fact]
    public void InstallScript_Mismatch_RestartsWithoutFormat()
    {
        var s = ImageScripts.InstallCmd(Gpt(), Job, "en-US");
        var label = At(s, ":mismatch");
        var tail = s[label..];
        var end = tail.IndexOf("wpeutil reboot", StringComparison.OrdinalIgnoreCase);
        Assert.True(end > 0);
        Assert.DoesNotContain("format", tail[..end], StringComparison.OrdinalIgnoreCase);
        Assert.True(At(s, "|| goto mismatch") < At(s, "format fs=ntfs"));
    }

    [Fact]
    public void InstallScript_RunsFromRam()
    {
        var s = ImageScripts.InstallCmd(Gpt(), Job, "en-US");
        Assert.True(At(s, @"X:\sg-install.cmd") < At(s, "diskpart")); // the SGIMAGE partition it starts from is deleted at the end
    }

    [Fact]
    public void InstallScript_Mbr_UsesSignatureAndBios()
    {
        var s = ImageScripts.InstallCmd(Mbr(), Job, "en-US");
        Assert.Contains("findstr /i /c:\"1A2B3C4D\"", s);
        Assert.Contains("findstr /r /c:\" 105906176 *$\"", s);
        Assert.Contains("select disk 1", s);
        Assert.Contains("/f BIOS", s);
    }

    [Fact]
    public void InstallScript_RetryOnlyOnce()
    {
        var s = ImageScripts.InstallCmd(Gpt(), Job, "en-US");
        var failed = s[At(s, ":failed")..];
        Assert.Contains(@"tried.txt", failed);
        Assert.Contains("bcdedit /default {current}", failed);
        Assert.True(failed.IndexOf("if exist", StringComparison.OrdinalIgnoreCase) < failed.IndexOf("wpeutil reboot", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void JobFile_AndMarker()
    {
        Assert.Contains(Job.ToString("N"), ImageScripts.MarkerText(Job));
        var j = System.Text.Json.JsonDocument.Parse(ImageScripts.JobJson(Job, Gpt())).RootElement;
        Assert.Equal(Job, j.GetProperty("jobId").GetGuid());
        Assert.Equal(629145600, j.GetProperty("offset").GetInt64());
    }

    [Fact]
    public void Unattend_NoGroupElement_AndProductKeyWhenGiven()
    {
        var x = System.Xml.Linq.XDocument.Parse(ServerGuard.Agent.ResetJoin.ResetKitFiles.UnattendXml("PC", "0401:00000401", "ar-EG", "en-US", "ar-EG", "UTC", "x",
            administratorsGroup: null, productKey: "VK7JG-NPHTM-C97JM-9MPGT-3V66T"));
        Assert.Null(x.Descendants(U + "LocalAccount").Single().Element(U + "Group"));
        var specialize = x.Descendants(U + "settings").Single(e => (string?)e.Attribute("pass") == "specialize");
        Assert.Equal("VK7JG-NPHTM-C97JM-9MPGT-3V66T", specialize.Descendants(U + "ProductKey").Single().Value);
        var plain = ServerGuard.Agent.ResetJoin.ResetKitFiles.UnattendXml("PC", "0409:00000409", "en-US", "en-US", "en-US", "UTC", "x");
        Assert.DoesNotContain("ProductKey", plain);
        Assert.Contains("<Group>Administrators</Group>", plain);
    }

    [Fact]
    public void Unattend_Group_KeptOnlyWhenImageLanguageIsThePcs()
    {
        Assert.Equal("المسؤولون", ImageScripts.AdministratorsGroupFor("ar-SA", "ar-SA", "المسؤولون"));
        Assert.Null(ImageScripts.AdministratorsGroupFor("en-US", "ar-SA", "المسؤولون"));
    }

    [Fact]
    public void SetupComplete_AddsSetupAccountBySid()
    {
        var c = ServerGuard.Agent.ResetJoin.ResetKitFiles.SetupCompleteCmd();
        Assert.True(At(c, "Add-LocalGroupMember -SID S-1-5-32-544 -Member SGSetup") < At(c, "first-boot.ps1"));
    }

    [Fact]
    public void FirstBoot_LicenceKey_Passed()
    {
        var m = new ResetKitManifest(Job, "BR1-PC-001", false, "https://10.147.17.5:8443", null, "sgjt_x", "K", null, [], ResetModes.Image,
            new WindowsImageKit([], "Windows 11 Pro", "en-US", "10.0.26100", "VK7JG-NPHTM-C97JM-9MPGT-3V66T", "ABCDE-FGHJK-LMNPQ-RSTVW-XY234", false));
        Assert.Equal("ABCDE-FGHJK-LMNPQ-RSTVW-XY234", ServerGuard.Agent.ResetJoin.ResetKitFiles.FirstBoot(m, "AnyDesk.exe", null).LicenceKey);
        Assert.Null(ServerGuard.Agent.ResetJoin.ResetKitFiles.FirstBoot(m with { Image = null }, "AnyDesk.exe", null).LicenceKey);
        var ps = ServerGuard.Agent.ResetJoin.ResetKitFiles.FirstBootScript();
        Assert.True(At(ps, "slmgr.vbs") > At(ps, "'domain join'"));
        Assert.Contains("/ato", ps);
        Assert.DoesNotContain("Write-Log \"licence $($cfg.LicenceKey", ps);
    }

    // ---------------- Task 9: what the PC reports about its disk ----------------

    [Fact]
    public void ImageFacts_Parse_GptUefi()
    {
        const string json = """
            {"style":"GPT","dynamic":false,"count":4,"extended":false,"active":false,"firmware":"UEFI","disk":0,"partition":3,"offset":629145600,
             "size":214748364800,"diskId":"{11111111-2222-3333-4444-555555555555}","shrinkable":128849018880,"free":161061273600,"encrypted":true,
             "tpm":"2.0, 0, 1.59","secureBoot":true,"arch":"AMD64","productType":1}
            """;
        var f = ImageFacts.Parse(json, dataKeysEscrowed: true);
        Assert.Equal(Good() with { OsEncrypted = true, ShrinkableBytes = 128849018880, FreeBytes = 161061273600 }, f);
    }

    [Fact]
    public void ImageFacts_Parse_MbrBiosActive()
    {
        const string json = """
            {"style":"MBR","dynamic":false,"count":2,"extended":false,"active":true,"firmware":"Legacy","disk":1,"partition":2,"offset":105906176,
             "size":107374182400,"diskId":"1a2b3c4d","shrinkable":1,"free":2,"encrypted":false,"tpm":"","secureBoot":false,"arch":"AMD64","productType":1}
            """;
        var f = ImageFacts.Parse(json, dataKeysEscrowed: false);
        Assert.Equal("MBR", f.PartitionStyle);
        Assert.Equal("BIOS", f.Firmware);
        Assert.True(f.OsIsActiveSystemPartition);
        Assert.Equal("1A2B3C4D", f.DiskId);
        Assert.False(f.DataKeysEscrowed);
    }

    [Fact]
    public void ImageFacts_Parse_MissingTpm_IsFalse()
    {
        const string json = """{"style":"GPT","firmware":"UEFI","disk":0,"partition":3,"offset":1,"size":2,"shrinkable":3,"free":4,"arch":"AMD64","productType":1}""";
        var f = ImageFacts.Parse(json, true);
        Assert.False(f.Tpm20);
        Assert.False(f.SecureBootCapable);
        Assert.False(ImageFacts.Parse(json.Replace("\"productType\":1", "\"tpm\":\"1.2, 2, 3\",\"productType\":1"), true).Tpm20);
    }

    [Fact]
    public void ImageFile_Paths_OnTheTemporaryPartition()
    {
        Assert.Equal(@"S:\sources\boot.wim", ImageFacts.PathOn("S:", WindowsImageFiles.BootWim));
        Assert.Equal(@"S:\boot\boot.sdi", ImageFacts.PathOn("S:", WindowsImageFiles.BootSdi));
        Assert.Equal(@"S:\install.wim", ImageFacts.PathOn("S:", WindowsImageFiles.InstallWim));
        Assert.Throws<ArgumentException>(() => ImageFacts.PathOn("S:", @"..\evil"));
    }

    [Fact]
    public void OurBcdEntries_FromEnumOutput_AnyLanguage()
    {
        const string output = "Windows Boot Manager\r\n--------------------\r\nidentifier              {9dea862c-5cdd-4e70-acc1-f32b344d4795}\r\ndescription             Windows Boot Manager\r\n\r\n"
            + "\u0645\u062d\u0645\u0644 \u062a\u0645\u0647\u064a\u062f\r\n\u0627\u0644\u0645\u0639\u0631\u0641 {0cb3b571-2f2e-4343-a879-d86a476d7215}\r\n\u0627\u0644\u0648\u0635\u0641 ServerGuard install\r\n\r\n"
            + "Device options\r\nidentifier              {1cb3b571-2f2e-4343-a879-d86a476d7215}\r\ndescription             ServerGuard ramdisk\r\n\r\n"
            + "Windows Boot Loader\r\nidentifier              {current}\r\ndescription             Windows 11\r\n";
        Assert.Equal(["{0cb3b571-2f2e-4343-a879-d86a476d7215}", "{1cb3b571-2f2e-4343-a879-d86a476d7215}"], ImageScripts.OurBcdEntries(output));
    }

    [Fact]
    public void InstallScript_Offset_MatchesTheWholeNumber()
    {
        var script = ImageScripts.InstallCmd(Mbr(), Guid.Empty, "en-US");
        Assert.Contains("findstr /r /c:\" 105906176 *$\" X:\\sg-detail.txt >nul || goto mismatch", script);
        Assert.DoesNotContain("findstr /c:\" 105906176\"", script);
    }

    [Fact]
    public void InstallScript_NoDiskId_NeverFormats()
    {
        var script = ImageScripts.InstallCmd(Mbr() with { DiskId = null }, Guid.Empty, "en-US");
        var check = script.IndexOf("sg-detail.txt", StringComparison.Ordinal);
        var format = script.IndexOf("sg-format.txt", StringComparison.Ordinal);
        Assert.Contains("goto mismatch", script[check..format]);
        Assert.Contains("no disk id", script[check..format], StringComparison.OrdinalIgnoreCase);
        Assert.Matches(@"(?m)^goto mismatch\r?$", script[check..format]);
    }

    [Fact]
    public void PrepareDiskScript_LocksTheTemporaryPartition_AndCleansUpOnFailure()
    {
        var job = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        var script = ImageScripts.PrepareDiskScript(Good(), 8 * Gb, job);
        Assert.Contains("Resize-Partition -DiskNumber 0 -PartitionNumber 3 -Size", script);
        Assert.Contains("-Offset", script);
        // Only SYSTEM and Administrators may write what WinPE runs.
        Assert.Contains("/inheritance:r", script);
        Assert.Contains("*S-1-5-18:(OI)(CI)F", script);
        Assert.Contains("*S-1-5-32-544:(OI)(CI)F", script);
        // The job id is on the partition from the start, so a run cut short is reported at the next agent start.
        Assert.Contains("sg-job-id.txt", script);
        Assert.Contains(job.ToString("N"), script);
        // A failure after New-Partition removes the new partition before growing C: back.
        var catchAt = script.IndexOf("catch", StringComparison.Ordinal);
        Assert.True(script.IndexOf("Remove-Partition", catchAt, StringComparison.Ordinal) > catchAt);
        Assert.True(script.IndexOf("Remove-Partition", catchAt, StringComparison.Ordinal) < script.IndexOf("SizeMax", catchAt, StringComparison.Ordinal));
    }
}
