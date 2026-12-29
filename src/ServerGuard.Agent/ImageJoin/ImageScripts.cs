using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ServerGuard.Agent.ImageJoin;

/// <summary>The text the agent writes for a fresh install: the one-time WinPE boot entry and WinPE's per-job script. Generated here so the
/// rule "never format a partition that is not C:" can be tested as text: no PowerShell in the ISO's WinPE, and its tools may speak Arabic,
/// so the checks match values (disk ID, offset), never labels.</summary>
public static partial class ImageScripts
{
    public const string MarkerFile = "sg-job.txt";
    public const string InstallFile = "sg-install.cmd";
    public const string JobFile = "job.json";
    public const string LogFile = "sg-install.log";

    // ---------------- boot entry (bcdedit) ----------------

    /// <summary>A device-options entry of our own (not the shared {ramdiskoptions}): the created id is in the output.</summary>
    public static string[] BcdCreateDevice() => ["/create", "/d", "ServerGuard ramdisk", "/device"];

    public static string[] BcdCreateLoader() => ["/create", "/d", "ServerGuard install", "/application", "osloader"];

    /// <summary>WinPE from <c>{volume}\sources\boot.wim</c> as a ramdisk, then a one-time boot into it (last, once all is set).</summary>
    public static IReadOnlyList<string[]> BcdSetUp(string deviceId, string loaderId, string volume, string firmware)
    {
        var ramdisk = $@"ramdisk=[{volume}]\sources\boot.wim,{deviceId}";
        var winload = firmware.Equals("UEFI", StringComparison.OrdinalIgnoreCase) ? "winload.efi" : "winload.exe";
        return
        [
            ["/set", deviceId, "ramdisksdidevice", $"partition={volume}"],
            ["/set", deviceId, "ramdisksdipath", @"\boot\boot.sdi"],
            ["/set", loaderId, "device", ramdisk],
            ["/set", loaderId, "osdevice", ramdisk],
            ["/set", loaderId, "path", $@"\windows\system32\boot\{winload}"],
            ["/set", loaderId, "systemroot", @"\windows"],
            ["/set", loaderId, "winpe", "yes"],
            ["/set", loaderId, "detecthal", "yes"],
            ["/bootsequence", loaderId],
        ];
    }

    public static IReadOnlyList<string[]> BcdRemove(string deviceId, string loaderId) => [["/delete", loaderId, "/f"], ["/delete", deviceId, "/f"]];

    [GeneratedRegex(@"\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}")]
    private static partial Regex BraceGuid();

    /// <summary>The id in bcdedit's "The entry {…} was successfully created." (any language).</summary>
    public static string? ParseCreatedId(string output) => BraceGuid().Match(output) is { Success: true } m ? m.Value.ToLowerInvariant() : null;

    /// <summary>The PowerShell that shrinks C: and makes SGIMAGE right after it (so WinPE can grow C: back over it). Numbers only. The
    /// root is closed to everyone but SYSTEM and Administrators: WinPE runs what is on it with full access to the disks.</summary>
    public static string PrepareDiskScript(DiskFacts f, long bytes, Guid jobId)
    {
        const long mb = 1L << 20;
        bytes = (bytes + mb - 1) / mb * mb;
        var newSize = (f.Size - bytes) / mb * mb;
        return $$"""
            $ErrorActionPreference = 'Stop'
            Resize-Partition -DiskNumber {{f.DiskNumber}} -PartitionNumber {{f.PartitionNumber}} -Size {{newSize}}
            $n = $null
            try {
              $n = New-Partition -DiskNumber {{f.DiskNumber}} -Offset {{f.Offset + newSize}} -Size {{bytes}} -AssignDriveLetter
              Format-Volume -Partition $n -FileSystem NTFS -NewFileSystemLabel '{{WindowsImageSystemLabel}}' -Confirm:$false | Out-Null
              $l = (Get-Partition -DiskNumber {{f.DiskNumber}} -PartitionNumber $n.PartitionNumber).DriveLetter
              & icacls.exe "$($l):\" /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
              if ($LASTEXITCODE -ne 0) { throw "icacls failed on $($l):" }
              Set-Content -LiteralPath "$($l):\sg-job-id.txt" -Value 'job {{jobId:N}}' -Encoding ASCII
              "letter=$l"
            } catch {
              if ($n) { Remove-Partition -DiskNumber {{f.DiskNumber}} -PartitionNumber $n.PartitionNumber -Confirm:$false -ErrorAction SilentlyContinue }
              $max = (Get-PartitionSupportedSize -DiskNumber {{f.DiskNumber}} -PartitionNumber {{f.PartitionNumber}}).SizeMax
              Resize-Partition -DiskNumber {{f.DiskNumber}} -PartitionNumber {{f.PartitionNumber}} -Size $max
              throw
            }
            """;
    }

    /// <summary>The temporary partition's label (WinPE's startnet.cmd and the leftover check look for it).</summary>
    public const string WindowsImageSystemLabel = "SGIMAGE";

    /// <summary>Our entries in <c>bcdedit /enum all</c> (found by their descriptions, which are ours; the labels are translated).</summary>
    public static IReadOnlyList<string> OurBcdEntries(string enumOutput) =>
        [.. System.Text.RegularExpressions.Regex.Split(enumOutput.Replace("\r\n", "\n"), @"\n\s*\n")
            .Where(b => b.Contains("ServerGuard install", StringComparison.Ordinal) || b.Contains("ServerGuard ramdisk", StringComparison.Ordinal))
            .Select(b => BraceGuid().Match(b)).Where(m => m.Success).Select(m => m.Value.ToLowerInvariant())];

    // ---------------- WinPE ----------------

    /// <summary>
    /// <c>sg-install.cmd</c>, run by WinPE's startnet.cmd from the SGIMAGE partition (%SG%). It copies itself to X:\ (RAM) first, because the
    /// partition it starts from is deleted at the end. Before anything is formatted, the target must have this disk ID and this offset;
    /// otherwise the PC restarts into its old Windows (the boot into WinPE was one-time) with nothing changed.
    /// </summary>
    public static string InstallCmd(ImageTarget t, Guid jobId, string uiLanguage)
    {
        var firmware = t.Firmware.Equals("UEFI", StringComparison.OrdinalIgnoreCase) ? "UEFI" : "BIOS";
        var lang = Safe(uiLanguage, "en-US");
        var log = @"X:\sg-install.log";
        var sb = new StringBuilder();
        void L(string line) => sb.Append(line).Append("\r\n");

        L("@echo off");
        L($"rem ServerGuard: install a fresh Windows on disk {t.Disk} partition {t.Partition} (job {jobId:N}).");
        L(@"if /i not ""%~dp0""==""X:\"" (");
        L(@"  copy /y ""%~f0"" X:\sg-install.cmd >nul");
        L(@"  X:\sg-install.cmd");
        L(")");
        L($@"echo %DATE% %TIME% start (SG=%SG%) >> {log}");
        L("");
        L("rem 1. The PC's own drivers (storage and network) for this WinPE.");
        L(@"for /r ""%SG%\drivers"" %%I in (*.inf) do drvload ""%%I"" >nul 2>&1");
        L("");
        L("rem 2. Is it the same partition? Values only: diskpart's labels may be in another language.");
        L($"(echo select disk {t.Disk}& echo uniqueid disk& echo select partition {t.Partition}& echo detail partition) > X:\\sg-check.txt");
        L(@"diskpart /s X:\sg-check.txt > X:\sg-detail.txt 2>&1");
        L($@"type X:\sg-detail.txt >> {log}");
        if (string.IsNullOrEmpty(t.DiskId))
        {
            L($@"echo no disk id in the job: refusing to format >> {log}");
            L("goto mismatch");
        }
        else L($"findstr /i /c:\"{Safe(t.DiskId, "")}\" X:\\sg-detail.txt >nul || goto mismatch");
        // The whole number: " 105906176" must not match " 1059061760000".
        L($"findstr /r /c:\" {t.Offset} *$\" X:\\sg-detail.txt >nul || goto mismatch");
        L("");
        L("rem 3. Format the old C: and put the new Windows on it.");
        L($"(echo select disk {t.Disk}& echo select partition {t.Partition}& echo format fs=ntfs quick label=Windows& echo remove all noerr& echo assign letter=W) > X:\\sg-format.txt");
        L($@"diskpart /s X:\sg-format.txt >> {log} 2>&1 || goto failed");
        L($@"dism /apply-image /imagefile:%SG%\install.wim /index:1 /applydir:W:\ >> {log} 2>&1 || goto failed");
        L($@"bcdboot W:\Windows /l {lang} /f {firmware} >> {log} 2>&1 || goto failed");
        L($@"dism /image:W:\ /add-driver /driver:%SG%\drivers /recurse >> {log} 2>&1");
        L("");
        L("rem 4. The kit (as after Part 1's reset), only for SYSTEM and Administrators: it holds the join token.");
        L(@"xcopy ""%SG%\kit"" ""W:\Recovery\OEM\ServerGuard\"" /e /i /h /y >> " + log + " 2>&1 || goto failed");
        L(@"icacls W:\Recovery\OEM\ServerGuard /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F /T >> " + log + " 2>&1");
        L(@"set TARGETOS=W:\Windows");
        L("set TARGETOSDRIVE=W:");
        L(@"call W:\Recovery\OEM\ServerGuard\after-image.cmd");
        L("");
        L("rem 5. Give the space back: delete SGIMAGE and grow the new C: over it.");
        L($@"if not exist W:\Windows\Temp mkdir W:\Windows\Temp");
        L($@"echo %DATE% %TIME% installed; removing SGIMAGE >> {log}");
        L($@"copy /y {log} W:\Windows\Temp\ServerGuard-image.log >nul");
        L("(echo select volume %SG:~0,1%& echo delete partition override) > X:\\sg-remove.txt");
        L($"(echo select disk {t.Disk}& echo select partition {t.Partition}& echo extend) >> X:\\sg-remove.txt");
        L(@"diskpart /s X:\sg-remove.txt >> W:\Windows\Temp\ServerGuard-image.log 2>&1");
        L("wpeutil reboot");
        L("goto :eof");
        L("");
        L(":mismatch");
        L($@"echo %DATE% %TIME% the partition is not the one the agent checked: nothing changed, back to Windows >> {log}");
        L($@"copy /y {log} %SG%\{LogFile} >nul");
        L("wpeutil reboot");
        L("goto :eof");
        L("");
        L(":failed");
        L($@"echo %DATE% %TIME% install failed after the format >> {log}");
        L($@"copy /y {log} %SG%\{LogFile} >nul");
        L(@"if exist %SG%\tried.txt (");
        L("  echo ServerGuard: the install failed twice. The log is on the SGIMAGE partition. Connect on site.");
        L("  goto :eof");
        L(")");
        L(@"echo 1 > %SG%\tried.txt");
        L("rem The old Windows is gone: start WinPE again (once) instead of a Windows that is not there.");
        L("bcdedit /default {current}");
        L("wpeutil reboot");
        return sb.ToString();
    }

    /// <summary>What the agent finds again on SGIMAGE if WinPE gave up (the job, and where C: was).</summary>
    public static string JobJson(Guid jobId, ImageTarget t) => JsonSerializer.Serialize(new
    {
        jobId, disk = t.Disk, partition = t.Partition, offset = t.Offset, size = t.Size, diskId = t.DiskId, firmware = t.Firmware,
    });

    public static string MarkerText(Guid jobId) => "ServerGuard fresh Windows install, job " + jobId.ToString("N") + "\r\n";

    /// <summary>The unattend's Administrators group name: the PC's local name works only when the image speaks the PC's language;
    /// otherwise none (SetupComplete.cmd adds the account by SID).</summary>
    public static string? AdministratorsGroupFor(string imageLanguage, string pcUiLanguage, string pcGroupName) =>
        imageLanguage.Equals(pcUiLanguage, StringComparison.OrdinalIgnoreCase) ? pcGroupName : null;

    [GeneratedRegex(@"^[A-Za-z0-9{}\-]+$")]
    private static partial Regex SafeToken();

    private static string Safe(string value, string fallback) => SafeToken().IsMatch(value) ? value : fallback;
}
