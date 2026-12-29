using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ServerGuard.Agent.ResetJoin;
using ServerGuard.Core.Join;

namespace ServerGuard.Agent.ImageJoin;

/// <summary>The real PC for a fresh install: Storage cmdlets for the disk, pnputil for the drivers, bcdedit for the one-time WinPE boot,
/// BitLocker, and Part 1's kit (written by <see cref="WindowsResetSystem"/>) on the temporary SGIMAGE partition.</summary>
[SupportedOSPlatform("windows")]
public sealed partial class WindowsImageSystem(ServerClient client, Guid agentId, string secret, BitLocker.BitLockerManager bitlocker) : IImageSystem
{
    public const string Label = "SGIMAGE";
    /// <summary>Room for the PC's exported (third-party) drivers on the temporary partition.</summary>
    private const long DriverEstimate = 3L << 30;
    private static readonly TimeSpan Long = TimeSpan.FromMinutes(30);

    private const string FactsScript = """
        $ErrorActionPreference = 'Stop'
        $l = $env:SystemDrive.Substring(0, 1)
        $p = Get-Partition -DriveLetter $l
        $d = Get-Disk -Number $p.DiskNumber
        $s = Get-PartitionSupportedSize -DiskNumber $p.DiskNumber -PartitionNumber $p.PartitionNumber
        $v = Get-Volume -DriveLetter $l
        $parts = @(Get-Partition -DiskNumber $p.DiskNumber)
        $dyn = @($parts | Where-Object { $_.MbrType -eq 66 -or "$($_.GptType)" -eq '{5808c8aa-7e8f-42e0-85d2-e1e90434cfb3}' }).Count -gt 0
        $enc = $false; try { $enc = ((Get-BitLockerVolume -MountPoint $env:SystemDrive).VolumeStatus -ne 'FullyDecrypted') } catch { }
        $tpm = ''; try { $tpm = "$((Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop).SpecVersion)" } catch { }
        $sb = $false; try { Confirm-SecureBootUEFI | Out-Null; $sb = $true } catch { }
        $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
        $id = if ("$($d.PartitionStyle)" -eq 'GPT') { "$($d.Guid)" } else { '{0:X8}' -f [uint32]$d.Signature }
        [pscustomobject]@{
          style = "$($d.PartitionStyle)"; dynamic = $dyn; count = @($parts | Where-Object { "$($_.Type)" -notin @('Extended', 'Logical') }).Count
          extended = @($parts | Where-Object { "$($_.Type)" -eq 'Extended' }).Count -gt 0; active = [bool]$p.IsActive
          firmware = "$env:firmware_type"; disk = [int]$p.DiskNumber; partition = [int]$p.PartitionNumber; offset = [long]$p.Offset; size = [long]$p.Size
          diskId = $id; shrinkable = [long]($p.Size - $s.SizeMin); free = [long]$v.SizeRemaining; encrypted = $enc; tpm = $tpm; secureBoot = $sb
          arch = "$arch"; productType = [int](Get-CimInstance Win32_OperatingSystem).ProductType
        } | ConvertTo-Json -Compress
        """;

    private static Task<(bool Ok, string Output)> PowerShellAsync(string script, TimeSpan timeout, CancellationToken ct) =>
        WindowsResetSystem.PowerShellAsync(script, timeout, ct);

    private static async Task<string> RunAsync(string exe, string[] args, TimeSpan timeout, CancellationToken ct)
    {
        var (ok, output) = await Probes.RunAsync(exe, args, timeout, ct);
        if (!ok) throw new IOException($"{Path.GetFileName(exe)} {string.Join(' ', args)} failed: {output.Trim()}");
        return output;
    }

    private static string Bcdedit => Path.Combine(Environment.SystemDirectory, "bcdedit.exe");

    // ---------------- checks ----------------

    public async Task<ImageInspection> InspectAsync(ImageFlags flags, long imageBytes, bool win11, CancellationToken ct)
    {
        var osDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
        var (ok, json) = await PowerShellAsync(FactsScript, TimeSpan.FromMinutes(2), ct);
        if (!ok || !json.TrimStart().StartsWith('{')) throw new IOException("The disk could not be read: " + json.Trim());
        var facts = ImageFacts.Parse(json.Trim(), (await bitlocker.UnescrowedDataDrivesAsync(osDrive, ct)).Count == 0);
        var need = RoundUpMb(ImageRules.TempPartitionBytes([imageBytes], DriverEstimate));

        var problems = ImageChecks.Problems(facts, need, win11, flags.UnsupportedHardwareOk).ToList();
        var volumes = await WindowsResetSystem.VolumesAsync(ct);
        var profiles = await UserFolderCopy.ProfilesAsync(ct);
        var all = UserFolderCopy.Plan(profiles, "?:", DateTimeOffset.Now);
        var copyBytes = all.Sum(i => WindowsResetSystem.FolderSize(i.Source));
        var dataDrive = ResetChecks.ChooseDataDrive(volumes, copyBytes);
        var copy = dataDrive is null ? [] : UserFolderCopy.Plan(profiles, dataDrive, DateTimeOffset.Now);
        if (dataDrive is null && !flags.NoDataDriveOk)
            problems.Add("There is no other drive with room for the users' files: confirm to install anyway (the files on C: are lost).");
        if (!WindowsResetSystem.WiredUp() && WindowsResetSystem.WifiProfiles() == 0)
            problems.Add("This PC has no wired network and no saved Wi-Fi: it could not come back after the install.");

        var summary = $"C: is disk {facts.DiskNumber} partition {facts.PartitionNumber} ({facts.PartitionStyle}, {facts.Firmware}); "
            + $"temporary partition {need >> 30} GB; " + (dataDrive is null ? "users' folders are not copied." : $"users' folders ({copyBytes >> 20} MB) go to {dataDrive}\\Before-Reset.");
        return new ImageInspection(problems, copy, facts, need, summary);
    }

    private static long RoundUpMb(long bytes) => (bytes + (1L << 20) - 1) / (1L << 20) * (1L << 20);

    public Task<(bool Ok, string Summary)> CopyAsync(IReadOnlyList<CopyItem> items, CancellationToken ct) => UserFolderCopy.RunAsync(items, ct);

    // ---------------- the temporary partition ----------------

    public async Task<string> PrepareDiskAsync(DiskFacts f, long bytes, CancellationToken ct)
    {
        bytes = RoundUpMb(bytes);
        var newSize = (f.Size - bytes) / (1L << 20) * (1L << 20);
        // Numbers only in the script. The new partition goes right after C: so that WinPE can grow C: over it at the end.
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            Resize-Partition -DiskNumber {{f.DiskNumber}} -PartitionNumber {{f.PartitionNumber}} -Size {{newSize}}
            try {
              $n = New-Partition -DiskNumber {{f.DiskNumber}} -Offset {{f.Offset + newSize}} -Size {{bytes}} -AssignDriveLetter
              Format-Volume -Partition $n -FileSystem NTFS -NewFileSystemLabel '{{Label}}' -Confirm:$false | Out-Null
              "letter=$((Get-Partition -DiskNumber {{f.DiskNumber}} -PartitionNumber $n.PartitionNumber).DriveLetter)"
            } catch {
              $max = (Get-PartitionSupportedSize -DiskNumber {{f.DiskNumber}} -PartitionNumber {{f.PartitionNumber}}).SizeMax
              Resize-Partition -DiskNumber {{f.DiskNumber}} -PartitionNumber {{f.PartitionNumber}} -Size $max
              throw
            }
            """;
        var (ok, output) = await PowerShellAsync(script, Long, ct);
        var m = LetterLine().Match(output);
        if (!ok || !m.Success) throw new IOException("The temporary partition could not be made: " + output.Trim());
        return m.Groups[1].Value.ToUpperInvariant() + ":";
    }

    [GeneratedRegex(@"letter=([A-Za-z])\b")]
    private static partial Regex LetterLine();

    public async Task RemovePartitionAndGrowAsync(string volume)
    {
        var letter = Letter(volume);
        // Only ever a partition labelled SGIMAGE.
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $v = Get-Volume -DriveLetter {{letter}}
            if ($v.FileSystemLabel -ne '{{Label}}') { throw "{{letter}}: is not the temporary partition ($($v.FileSystemLabel))" }
            $p = Get-Partition -DriveLetter {{letter}}
            Remove-Partition -DiskNumber $p.DiskNumber -PartitionNumber $p.PartitionNumber -Confirm:$false
            $c = Get-Partition -DriveLetter $env:SystemDrive.Substring(0, 1)
            $max = (Get-PartitionSupportedSize -DiskNumber $c.DiskNumber -PartitionNumber $c.PartitionNumber).SizeMax
            if ($max -gt $c.Size) { Resize-Partition -DiskNumber $c.DiskNumber -PartitionNumber $c.PartitionNumber -Size $max }
            'removed'
            """;
        var (ok, output) = await PowerShellAsync(script, Long, CancellationToken.None);
        if (!ok || !output.Contains("removed", StringComparison.Ordinal)) throw new IOException("The temporary partition was not removed: " + output.Trim());
    }

    private static char Letter(string volume) =>
        volume.Length >= 1 && char.IsAsciiLetter(volume[0]) ? char.ToUpperInvariant(volume[0]) : throw new ArgumentException("Not a drive: " + volume);

    // ---------------- download ----------------

    public async Task DownloadAsync(Guid jobId, WindowsImageFile file, string volume, CancellationToken ct)
    {
        var target = ImageFacts.PathOn($"{Letter(volume)}:", file.Name);
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var downloader = new Distribution.SourceDownloader();
        var waited = TimeSpan.Zero;
        for (var times = 0; ; times++)
        {
            var sources = waited >= TimeSpan.FromMinutes(30) ? null : file.Sources;
            var outcome = await downloader.DownloadAsync(sources, file.Sha256, target, c => FromHqAsync(jobId, file, target, c),
                r => client.ReportDpFallbackAsync(agentId, secret, r, ct), ct);
            if (outcome != Distribution.SourceOutcome.Busy) break;
            var wait = ServerGuard.Core.Distribution.DpRules.BusyDelay(times);
            await Task.Delay(wait, ct);
            waited += wait;
        }
        await using var s = File.OpenRead(target);
        if (!Convert.ToHexString(await SHA256.HashDataAsync(s, ct)).Equals(file.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            s.Close();
            File.Delete(target);
            throw new IOException($"{file.Name}: the downloaded file does not match the server's image (SHA-256).");
        }
    }

    /// <summary>From HQ over the branch link: resumes where a broken transfer stopped, up to 20 tries.</summary>
    private async Task FromHqAsync(Guid jobId, WindowsImageFile file, string target, CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            var offset = File.Exists(target) ? new FileInfo(target).Length : 0;
            if (offset >= file.Size) offset = 0;
            try
            {
                await client.DownloadImageFileAsync(agentId, secret, jobId, file.Sha256, target, offset, ct);
                return;
            }
            catch (Exception ex) when (attempt < 20 && !ct.IsCancellationRequested && ex is HttpRequestException { StatusCode: null } or IOException or TaskCanceledException)
            {
                AgentLog.Write($"Fresh Windows: {file.Name} download broke ({ex.Message}); resuming in a minute");
                await Task.Delay(TimeSpan.FromMinutes(1), ct);
            }
        }
    }

    // ---------------- staging ----------------

    public async Task StageAsync(ResetKitManifest m, ImageTarget t, string volume, CancellationToken ct)
    {
        var root = $"{Letter(volume)}:\\";
        var drivers = Path.Combine(root, "drivers");
        Directory.CreateDirectory(drivers);
        await RunAsync(Path.Combine(Environment.SystemDirectory, "pnputil.exe"), ["/export-driver", "*", drivers], Long, ct);
        await new WindowsResetSystem(client, agentId, secret, bitlocker).StageKitIntoAsync(m, Path.Combine(root, "kit"), ct);
        var image = m.Image ?? throw new InvalidOperationException("No Windows image in the kit.");
        await File.WriteAllTextAsync(Path.Combine(root, ImageScripts.JobFile), ImageScripts.JobJson(m.JobId, t), new UTF8Encoding(false), ct);
        await File.WriteAllTextAsync(Path.Combine(root, ImageScripts.InstallFile), ImageScripts.InstallCmd(t, m.JobId, image.Language), Encoding.ASCII, ct);
        // The marker last: WinPE runs the job only when everything is in place.
        await File.WriteAllTextAsync(Path.Combine(root, ImageScripts.MarkerFile), ImageScripts.MarkerText(m.JobId), Encoding.ASCII, ct);
    }

    // ---------------- BitLocker and boot ----------------

    public async Task SuspendBitLockerAsync(CancellationToken ct)
    {
        var (ok, output) = await PowerShellAsync("Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 2 | Out-Null; 'ok'", TimeSpan.FromMinutes(2), ct);
        if (!ok || !output.Contains("ok", StringComparison.Ordinal)) throw new IOException("BitLocker could not be suspended: " + output.Trim());
    }

    public async Task ResumeBitLockerAsync() =>
        await PowerShellAsync("Resume-BitLocker -MountPoint $env:SystemDrive | Out-Null", TimeSpan.FromMinutes(2), CancellationToken.None);

    public async Task<(string Device, string Loader)> ArmBootAsync(string volume, DiskFacts f, CancellationToken ct)
    {
        string? device = null, loader = null;
        try
        {
            device = ImageScripts.ParseCreatedId(await RunAsync(Bcdedit, ImageScripts.BcdCreateDevice(), TimeSpan.FromMinutes(1), ct))
                ?? throw new IOException("bcdedit did not say which entry it created.");
            loader = ImageScripts.ParseCreatedId(await RunAsync(Bcdedit, ImageScripts.BcdCreateLoader(), TimeSpan.FromMinutes(1), ct))
                ?? throw new IOException("bcdedit did not say which entry it created.");
            foreach (var args in ImageScripts.BcdSetUp(device, loader, $"{Letter(volume)}:", f.Firmware))
                await RunAsync(Bcdedit, args, TimeSpan.FromMinutes(1), ct);
            return (device, loader);
        }
        catch
        {
            if (device is not null) await DisarmBootAsync(device, loader ?? device);
            throw;
        }
    }

    public async Task DisarmBootAsync(string device, string loader)
    {
        foreach (var args in ImageScripts.BcdRemove(device, loader))
            await Probes.RunAsync(Bcdedit, args, TimeSpan.FromMinutes(1), CancellationToken.None);
    }

    public Task RestartAsync(CancellationToken ct) =>
        RunAsync(Path.Combine(Environment.SystemDirectory, "shutdown.exe"), ["/r", "/t", "0", "/c", "ServerGuard: installing a fresh Windows"], TimeSpan.FromMinutes(1), ct);

    // ---------------- leftovers ----------------

    private const string FindScript = """
        $v = Get-Volume | Where-Object { $_.FileSystemLabel -eq 'SGIMAGE' } | Select-Object -First 1
        if (-not $v) { 'none'; return }
        if (-not $v.DriveLetter) { Get-Partition -Volume $v | Add-PartitionAccessPath -AssignDriveLetter; $v = Get-Volume -UniqueId $v.UniqueId }
        "letter=$($v.DriveLetter)"
        """;

    [GeneratedRegex(@"job ([0-9a-fA-F]{32})")]
    private static partial Regex MarkerJob();

    public async Task<ImageLeftover?> FindLeftoverAsync(CancellationToken ct)
    {
        var (_, output) = await PowerShellAsync(FindScript, TimeSpan.FromMinutes(2), ct);
        var m = LetterLine().Match(output);
        if (!m.Success) return null;
        var root = m.Groups[1].Value.ToUpperInvariant() + @":\";
        Guid? job = null;
        string? log = null;
        try
        {
            var marker = Path.Combine(root, ImageScripts.MarkerFile);
            if (File.Exists(marker) && MarkerJob().Match(await File.ReadAllTextAsync(marker, ct)) is { Success: true } j) job = Guid.ParseExact(j.Groups[1].Value, "N");
            var logFile = Path.Combine(root, ImageScripts.LogFile);
            if (File.Exists(logFile)) log = await File.ReadAllTextAsync(logFile, ct);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AgentLog.Write($"Fresh Windows: leftover not readable: {ex.Message}"); }
        // WinPE installed this Windows and only the removal of SGIMAGE failed: clean up, report nothing (the job goes on).
        if (File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp", "ServerGuard-image.log"))) job = null;
        return new ImageLeftover(job, root[..2], log);
    }

    public async Task CleanUpLeftoverAsync(ImageLeftover leftover)
    {
        var (_, entries) = await Probes.RunAsync(Bcdedit, ["/enum", "all"], TimeSpan.FromMinutes(1), CancellationToken.None);
        foreach (var id in ImageScripts.OurBcdEntries(entries))
            await Probes.RunAsync(Bcdedit, ["/delete", id, "/f"], TimeSpan.FromMinutes(1), CancellationToken.None);
        await ResumeBitLockerAsync();
        await RemovePartitionAndGrowAsync(leftover.Volume);
    }
}
