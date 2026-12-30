using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using ServerGuard.Core.Join;

namespace ServerGuard.Agent.ResetJoin;

/// <summary>The real PC: registry, reagentc, Get-Volume, BitLocker, robocopy, the kit in C:\Recovery\OEM and the MDM reset.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsResetSystem(ServerClient client, Guid agentId, string secret, BitLocker.BitLockerManager bitlocker) : IResetSystem
{
    /// <summary>Room kept for the kit when checking C: (installers + agent + join tool), before the manifest is known.</summary>
    private const long KitEstimate = 500L << 20;

    private const string VolumesScript = """
        $ErrorActionPreference = 'Stop'
        $os = $env:SystemDrive
        @(Get-Volume | Where-Object { $_.DriveLetter } | ForEach-Object {
          $l = "$($_.DriveLetter):"
          $lock = $false
          try { $lock = ((Get-BitLockerVolume -MountPoint $l -ErrorAction Stop).LockStatus -eq 'Locked') } catch { }
          [pscustomobject]@{ letter = $l; type = "$($_.DriveType)"; fs = "$($_.FileSystemType)"; locked = $lock; free = [long]$_.SizeRemaining; os = ($l -eq $os) }
        }) | ConvertTo-Json -Compress
        """;

    private const string MdmClassScript = """
        $i = Get-CimInstance -Namespace 'root\cimv2\mdm\dmmap' -ClassName 'MDM_RemoteWipe' -Filter "ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'" -ErrorAction SilentlyContinue
        if ($i) { 'yes' } else { 'no' }
        """;

    private const string LocaleScript = """
        $l = Get-WinUserLanguageList
        [pscustomobject]@{ input = "$($l[0].InputMethodTips[0])"; system = "$((Get-WinSystemLocale).Name)"; ui = "$([Globalization.CultureInfo]::InstalledUICulture.Name)"; user = "$($l[0].LanguageTag)" } | ConvertTo-Json -Compress
        """;

    // The documented way to start "Reset this PC - Remove everything" from SYSTEM (what Intune's wipe uses).
    private const string WipeScript = """
        $ErrorActionPreference = 'Stop'
        $ns = 'root\cimv2\mdm\dmmap'
        $session = New-CimSession
        $instance = Get-CimInstance -Namespace $ns -ClassName 'MDM_RemoteWipe' -Filter "ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'"
        $params = New-Object Microsoft.Management.Infrastructure.CimMethodParametersCollection
        $params.Add([Microsoft.Management.Infrastructure.CimMethodParameter]::Create('param', '', 'String', 'In'))
        $session.InvokeMethod($ns, $instance, 'doWipeMethod', $params) | Out-Null
        'started'
        """;

    internal static async Task<(bool Ok, string Output)> PowerShellAsync(string script, TimeSpan timeout, CancellationToken ct) =>
        await Probes.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Probes.Encode(script)], timeout, ct);

    public async Task<(IReadOnlyList<string> Problems, IReadOnlyList<CopyItem> Copy, string Summary)> InspectAsync(bool noDataDriveOk, CancellationToken ct)
    {
        using var nt = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        using var po = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ProductOptions");
        var edition = nt?.GetValue("EditionID") as string ?? "";
        var isServer = !string.Equals(po?.GetValue("ProductType") as string, "WinNT", StringComparison.OrdinalIgnoreCase);
        var (_, reagentc) = await Probes.RunAsync(Path.Combine(Environment.SystemDirectory, "reagentc.exe"), ["/info"], TimeSpan.FromMinutes(1), ct);
        var (_, mdm) = await PowerShellAsync(MdmClassScript, TimeSpan.FromMinutes(1), ct);
        var volumes = await VolumesAsync(ct);
        var profiles = await UserFolderCopy.ProfilesAsync(ct);
        var osDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";

        // Size of what would be copied (sources on the OS drive), to pick a drive with room.
        var all = UserFolderCopy.Plan(profiles, "?:", DateTimeOffset.Now, osDrive);
        var need = all.Sum(i => FolderSize(i.Source));
        var dataDrive = ResetChecks.ChooseDataDrive(volumes, need);
        var copy = dataDrive is null ? [] : UserFolderCopy.Plan(profiles, dataDrive, DateTimeOffset.Now, osDrive);
        var hasSecond = volumes.Any(v => !v.IsOs && v.DriveType.Equals("Fixed", StringComparison.OrdinalIgnoreCase));

        var facts = new ResetFacts(isServer, edition, ResetChecks.WinReEnabled(reagentc), mdm.Trim() == "yes", MakersResetConfig(),
            dataDrive, noDataDriveOk, hasSecond, await bitlocker.UnescrowedDataDrivesAsync(osDrive, ct), WiredUp(), WifiProfiles(),
            new DriveInfo(osDrive).AvailableFreeSpace, KitEstimate);
        var summary = dataDrive is null ? "No data drive: users' folders are not copied." : $"Users' folders ({need / (1 << 20)} MB) go to {dataDrive}\\Before-Reset.";
        return (ResetChecks.Problems(facts), copy, summary);
    }

    internal static async Task<IReadOnlyList<VolumeInfo>> VolumesAsync(CancellationToken ct)
    {
        var (ok, output) = await PowerShellAsync(VolumesScript, TimeSpan.FromMinutes(1), ct);
        if (!ok || string.IsNullOrWhiteSpace(output)) return [];
        using var doc = JsonDocument.Parse(output);
        var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : [doc.RootElement];
        return items.Select(e => new VolumeInfo(e.GetProperty("letter").GetString() ?? "", e.GetProperty("type").GetString() ?? "",
            e.GetProperty("fs").GetString() ?? "", e.GetProperty("locked").GetBoolean(), e.GetProperty("free").GetInt64(), e.GetProperty("os").GetBoolean())).ToList();
    }

    internal static long FolderSize(string path)
    {
        try
        {
            if (!Directory.Exists(path)) return 0;
            var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline };
            return new DirectoryInfo(path).EnumerateFiles("*", opts).Sum(f => f.Length);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    internal static bool WiredUp() => NetworkInterface.GetAllNetworkInterfaces().Any(n => n.OperationalStatus == OperationalStatus.Up
        && n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet
        && !n.Description.Contains("ZeroTier", StringComparison.OrdinalIgnoreCase) && !n.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase)
        && n.GetIPProperties().GatewayAddresses.Count > 0);

    /// <summary>Saved Wi-Fi profiles, from the profile files (netsh's text is translated on Arabic Windows).</summary>
    internal static int WifiProfiles() => ResetChecks.CountWifiProfiles(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Wlansvc\Profiles\Interfaces"));

    /// <summary>A ResetConfig.xml we did not write (the PC maker's): never overwritten. Ours, left by a stopped run, is replaced.</summary>
    private static bool MakersResetConfig()
    {
        try { return File.Exists(ResetKitFiles.ResetConfigPath) && !ResetChecks.IsOurResetConfig(File.ReadAllText(ResetKitFiles.ResetConfigPath)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return true; }
    }

    /// <summary>The Administrators group's name in this Windows' language (unattend wants the name; the new image has the same language).</summary>
    private static string AdministratorsGroup()
    {
        try
        {
            var name = new System.Security.Principal.SecurityIdentifier("S-1-5-32-544").Translate(typeof(System.Security.Principal.NTAccount)).Value;
            return name[(name.IndexOf('\\') + 1)..];
        }
        catch (SystemException) { return "Administrators"; } // not mapped: the English name
    }

    public Task<(bool Ok, string Summary)> CopyAsync(IReadOnlyList<CopyItem> items, CancellationToken ct) => UserFolderCopy.RunAsync(items, ct);

    /// <summary>A kit installer from the branch distribution point when the server offers it, else HQ; a busy distribution point is asked
    /// again (1, 2, 4, 8 minutes...) for up to 30 minutes, then HQ.</summary>
    private async Task DownloadInstallerAsync(ResetKitInstaller i, string file, CancellationToken ct)
    {
        var downloader = new Distribution.SourceDownloader();
        var waited = TimeSpan.Zero;
        for (var times = 0; ; times++)
        {
            var sources = waited >= TimeSpan.FromMinutes(30) ? null : i.Sources;
            var outcome = await downloader.DownloadAsync(sources, i.Sha256, file, c => client.DownloadPackageAsync(agentId, secret, i.PackageId, file, c),
                r => client.ReportDpFallbackAsync(agentId, secret, r, ct), ct);
            if (outcome != Distribution.SourceOutcome.Busy) return;
            var wait = ServerGuard.Core.Distribution.DpRules.BusyDelay(times);
            await Task.Delay(wait, ct);
            waited += wait;
        }
    }

    public Task StageKitAsync(ResetKitManifest m, CancellationToken ct) => StageKitIntoAsync(m, ResetKitFiles.KitFolder, ct);

    /// <summary>Part 1's kit into <paramref name="kit"/>. For an image job (<see cref="ResetKitManifest.Image"/>) the unattend takes the
    /// image's language and setup key, and no ResetConfig.xml is written (WinPE runs after-image.cmd itself).</summary>
    internal async Task StageKitIntoAsync(ResetKitManifest m, string kit, CancellationToken ct)
    {
        if (Directory.Exists(kit)) Directory.Delete(kit, recursive: true);
        Directory.CreateDirectory(kit);
        // Only SYSTEM and Administrators: the kit holds the join token and the enrollment key until the join succeeds.
        var (aclOk, acl) = await Probes.RunAsync("icacls.exe", [kit, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/T"],
            TimeSpan.FromMinutes(1), ct);
        if (!aclOk) throw new IOException("Could not protect the kit folder: " + acl);

        var installers = Directory.CreateDirectory(Path.Combine(kit, "installers")).FullName;
        string? anyDesk = null, zeroTier = null;
        foreach (var i in m.Installers)
        {
            var file = Path.Combine(installers, Path.GetFileName(i.FileName));
            await DownloadInstallerAsync(i, file, ct);
            await using (var s = File.OpenRead(file))
                if (!Convert.ToHexString(await SHA256.HashDataAsync(s, ct)).Equals(i.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new IOException($"{i.FileName}: the downloaded file does not match the Software catalog (SHA-256).");
            var (_, sig) = await PowerShellAsync($"(Get-AuthenticodeSignature -LiteralPath '{file.Replace("'", "''")}').Status", TimeSpan.FromMinutes(1), ct);
            if (!sig.Trim().Equals("Valid", StringComparison.OrdinalIgnoreCase)) throw new IOException($"{i.FileName} is not validly signed ({sig.Trim()}).");
            if (i.Role == ResetKitRoles.AnyDesk) anyDesk = Path.GetFileName(file);
            if (i.Role == ResetKitRoles.ZeroTier) zeroTier = Path.GetFileName(file);
        }
        if (m.ZeroTierNetworkId is not null && zeroTier is null) throw new IOException("The ZeroTier installer is missing from the kit.");

        // The same programs this server gives every PC (the TLS connection to it is already validated / pinned).
        await client.DownloadPublicAsync("join/ServerGuard.Join.exe", Path.Combine(kit, "ServerGuard.Join.exe"), ct);
        await client.DownloadPublicAsync("agent/ServerGuard.Agent.exe", Path.Combine(kit, "ServerGuard.Agent.exe"), ct);

        CopyIdentity(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"ZeroTier\One"), ["identity.public", "identity.secret"],
            Path.Combine(kit, @"identity\zerotier"));
        CopyIdentity(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AnyDesk"), ["service.conf", "system.conf"],
            Path.Combine(kit, @"identity\anydesk"));
        var wifi = Directory.CreateDirectory(Path.Combine(kit, "wifi")).FullName;
        await Probes.RunAsync("netsh.exe", ["wlan", "export", "profile", "key=clear", $"folder={wifi}"], TimeSpan.FromMinutes(1), ct);

        var (_, localeJson) = await PowerShellAsync(LocaleScript, TimeSpan.FromMinutes(1), ct);
        var (input, system, ui, user) = ParseLocale(localeJson);
        if (SignedInUserLocale() is { } signedIn) (input, user) = (signedIn.Input, signedIn.User ?? user); // the script runs as SYSTEM
        var utf8 = new UTF8Encoding(false);
        var group = AdministratorsGroup();
        string? productKey = null;
        if (m.Image is { } image)
        {
            group = ImageJoin.ImageScripts.AdministratorsGroupFor(image.Language, ui, group); // a name of another language may not exist
            ui = image.Language;
            productKey = image.GenericKey is { Length: > 0 } k ? k : null;
        }
        File.WriteAllText(Path.Combine(kit, "unattend.xml"),
            ResetKitFiles.UnattendXml(m.ComputerName, input, system, ui, user, TimeZoneInfo.Local.Id, ResetKitFiles.NewSetupPassword(), group, productKey), utf8);
        File.WriteAllText(Path.Combine(kit, "SetupComplete.cmd"), ResetKitFiles.SetupCompleteCmd(), Encoding.ASCII);
        File.WriteAllText(Path.Combine(kit, "after-image.cmd"), ResetKitFiles.AfterImageCmd(), Encoding.ASCII);
        File.WriteAllText(Path.Combine(kit, "first-boot.ps1"), ResetKitFiles.FirstBootScript(), new UTF8Encoding(true));
        File.WriteAllText(Path.Combine(kit, "first-boot.json"), JsonSerializer.Serialize(ResetKitFiles.FirstBoot(m, anyDesk, zeroTier)), utf8);
        if (m.Image is null) File.WriteAllText(ResetKitFiles.ResetConfigPath, ResetKitFiles.ResetConfigXml(), utf8);
    }

    private static (string Input, string System, string Ui, string User) ParseLocale(string json)
    {
        try
        {
            using var d = JsonDocument.Parse(json);
            string Get(string n, string fallback) => d.RootElement.TryGetProperty(n, out var v) && v.GetString() is { Length: > 0 } s ? s : fallback;
            return (Get("input", "0409:00000409"), Get("system", "en-US"), Get("ui", "en-US"), Get("user", "en-US"));
        }
        catch (JsonException) { return ("0409:00000409", "en-US", "en-US", "en-US"); }
    }

    /// <summary>The keyboards and locale of the last user who signed in (else any signed-in user), from their loaded registry hive;
    /// null when no user hive is loaded.</summary>
    private static (string Input, string? User)? SignedInUserLocale()
    {
        try
        {
            using var logonUi = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI");
            List<string> sids = logonUi?.GetValue("LastLoggedOnUserSID") is string last ? [last] : [];
            sids.AddRange(Registry.Users.GetSubKeyNames().Where(n => n.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !n.EndsWith("_Classes", StringComparison.Ordinal)));
            foreach (var sid in sids.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                using var hive = Registry.Users.OpenSubKey(sid);
                if (hive is null) continue;
                using var profile = hive.OpenSubKey(@"Control Panel\International\User Profile");
                using var preloadKey = hive.OpenSubKey(@"Keyboard Layout\Preload");
                using var intl = hive.OpenSubKey(@"Control Panel\International");
                var preload = preloadKey?.GetValueNames().OrderBy(n => int.TryParse(n, out var i) ? i : int.MaxValue)
                    .Select(n => preloadKey.GetValue(n) as string).OfType<string>().ToList();
                var locale = ResetKitFiles.UserLocale(profile?.GetValue("Languages") as string[], l => KeyboardsOf(profile, l), preload,
                    intl?.GetValue("LocaleName") as string);
                if (locale is not null) return locale;
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        return null;
    }

    /// <summary>A language's keyboards ("0C01:00000401"), in the user's order (each value is its position).</summary>
    private static IReadOnlyList<string> KeyboardsOf(RegistryKey? profile, string language)
    {
        using var k = profile?.OpenSubKey(language);
        return k is null ? [] : k.GetValueNames().Where(n => n.Contains(':')).OrderBy(n => k.GetValue(n) is int i ? i : int.MaxValue).ToList();
    }

    private static void CopyIdentity(string from, string[] files, string to)
    {
        if (!files.Any(f => File.Exists(Path.Combine(from, f)))) return;
        Directory.CreateDirectory(to);
        foreach (var f in files.Where(f => File.Exists(Path.Combine(from, f))))
            File.Copy(Path.Combine(from, f), Path.Combine(to, f), overwrite: true);
    }

    public void RemoveKit()
    {
        try { if (Directory.Exists(ResetKitFiles.KitFolder)) Directory.Delete(ResetKitFiles.KitFolder, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AgentLog.Write($"Reset and join: kit not removed: {ex.Message}"); }
        try { if (!MakersResetConfig()) File.Delete(ResetKitFiles.ResetConfigPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AgentLog.Write($"Reset and join: ResetConfig.xml not removed: {ex.Message}"); }
    }

    public async Task WipeAsync(CancellationToken ct)
    {
        var (ok, output) = await PowerShellAsync(WipeScript, TimeSpan.FromMinutes(5), ct);
        if (!ok || !output.Contains("started", StringComparison.Ordinal)) throw new InvalidOperationException("Windows did not start the reset: " + output.Trim());
    }

    /// <summary>"Retry join": the join step of first-boot.ps1, from the kit left on the PC.</summary>
    public static async Task<(bool Ok, string Output)> RetryJoinAsync(CancellationToken ct)
    {
        var script = Path.Combine(ResetKitFiles.KitFolder, "first-boot.ps1");
        if (!File.Exists(script)) return (false, "The reset kit is no longer on this PC.");
        var (ok, output) = await Probes.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-JoinOnly"],
            TimeSpan.FromMinutes(30), ct);
        return (ok, ok ? "Joined: the PC restarts in 30 seconds." : "The join failed again; see C:\\Windows\\Temp\\ServerGuard-first-boot.log. " + output.Trim());
    }
}
