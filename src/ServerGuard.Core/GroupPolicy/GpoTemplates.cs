namespace ServerGuard.Core.GroupPolicy;

public enum RegType { DWord, String, ExpandString }

public sealed record RegistrySetting(string Key, string ValueName, RegType Type, object Value);

public sealed record TemplateParameter(string Key, string Kind, object Default);   // Kind: "int" | "text" | "path"

/// <summary>A ready-made policy made only of registry-based (Administrative Template) settings.</summary>
public sealed record GpoTemplate(
    string Id, string Category, string Scope, IReadOnlyList<TemplateParameter> Parameters,
    Func<IReadOnlyDictionary<string, string>, IReadOnlyList<RegistrySetting>> Build);

public static class GpoTemplates
{
    private const string HkcuPol = @"HKCU\Software\Policies\Microsoft\Windows";
    private const string HkcuExplorer = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    private const string HkcuSystem = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string HklmPol = @"HKLM\Software\Policies\Microsoft";
    private const string HklmSystem = @"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string HklmExplorer = @"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";

    public static readonly IReadOnlyList<GpoTemplate> All =
    [
        new("screen-lock", "security", "user", [new("minutes", "int", 10)], p =>
        [
            new($@"{HkcuPol}\Control Panel\Desktop", "ScreenSaveActive", RegType.String, "1"),
            new($@"{HkcuPol}\Control Panel\Desktop", "ScreenSaverIsSecure", RegType.String, "1"),
            new($@"{HkcuPol}\Control Panel\Desktop", "ScreenSaveTimeOut", RegType.String,
                (Math.Clamp(Int(p, "minutes", 10), 1, 120) * 60).ToString()),
        ]),
        new("usb-storage-block", "security", "computer", [], _ =>
        [
            new($@"{HklmPol}\Windows\RemovableStorageDevices", "Deny_All", RegType.DWord, 1),
        ]),
        new("autorun-off", "security", "computer", [], _ =>
        [
            new(HklmExplorer, "NoDriveTypeAutoRun", RegType.DWord, 255),
            new(HklmExplorer, "NoAutorun", RegType.DWord, 1),
        ]),
        new("firewall-on", "security", "computer", [], _ =>
        [
            new($@"{HklmPol}\WindowsFirewall\DomainProfile", "EnableFirewall", RegType.DWord, 1),
            new($@"{HklmPol}\WindowsFirewall\StandardProfile", "EnableFirewall", RegType.DWord, 1),
            new($@"{HklmPol}\WindowsFirewall\PublicProfile", "EnableFirewall", RegType.DWord, 1),
        ]),
        new("defender-baseline", "security", "computer", [], _ =>
        [
            new($@"{HklmPol}\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring", RegType.DWord, 0),
            new($@"{HklmPol}\Windows Defender\Real-Time Protection", "DisableBehaviorMonitoring", RegType.DWord, 0),
            new($@"{HklmPol}\Windows Defender", "PUAProtection", RegType.DWord, 1),
            new($@"{HklmPol}\Windows Defender\Spynet", "SpynetReporting", RegType.DWord, 2),
            new($@"{HklmPol}\Windows Defender\Spynet", "SubmitSamplesConsent", RegType.DWord, 1),
        ]),
        new("network-hardening", "security", "computer", [], _ =>
        [
            new($@"{HklmPol}\Windows NT\DNSClient", "EnableMulticast", RegType.DWord, 0),                 // LLMNR off
            new(@"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", RegType.DWord, 0), // SMBv1 server off
            new(@"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters", "RequireSecuritySignature", RegType.DWord, 1),
        ]),
        new("windows-update", "maintenance", "computer", [new("hour", "int", 3)], p =>
        [
            new($@"{HklmPol}\Windows\WindowsUpdate\AU", "NoAutoUpdate", RegType.DWord, 0),
            new($@"{HklmPol}\Windows\WindowsUpdate\AU", "AUOptions", RegType.DWord, 4),
            new($@"{HklmPol}\Windows\WindowsUpdate\AU", "ScheduledInstallDay", RegType.DWord, 0),
            new($@"{HklmPol}\Windows\WindowsUpdate\AU", "ScheduledInstallTime", RegType.DWord, Math.Clamp(Int(p, "hour", 3), 0, 23)),
        ]),
        // Stops Windows Update completely: no automatic or manual updates, no Microsoft Update servers (points at a WSUS
        // address that does not exist). Defender definitions keep coming straight from Microsoft's malware center (MMPC).
        new("windows-update-block", "maintenance", "computer", [], _ =>
        [
            // Nothing automatic: computers point at a dummy update server. The agent installs only IT-approved updates.
            new($@"{HklmPol}\Windows\WindowsUpdate\AU", "NoAutoUpdate", RegType.DWord, 1),
            new($@"{HklmPol}\Windows\WindowsUpdate\AU", "UseWUServer", RegType.DWord, 1),
            new($@"{HklmPol}\Windows\WindowsUpdate\AU", "NoAutoRebootWithLoggedOnUsers", RegType.DWord, 1),
            new($@"{HklmPol}\Windows\WindowsUpdate", "WUServer", RegType.String, Operations.UpdateBlock.DummyServer),
            new($@"{HklmPol}\Windows\WindowsUpdate", "WUStatusServer", RegType.String, Operations.UpdateBlock.DummyServer),
            // Users see nothing: no "Check for updates", no update or restart notifications.
            new($@"{HklmPol}\Windows\WindowsUpdate", "SetDisableUXWUAccess", RegType.DWord, 1),
            new($@"{HklmPol}\Windows\WindowsUpdate", "SetUpdateNotificationLevel", RegType.DWord, 1),
            new($@"{HklmPol}\Windows\WindowsUpdate", "UpdateNotificationLevel", RegType.DWord, 2),
            new($@"{HklmPol}\Windows\WindowsUpdate", "ExcludeWUDriversInQualityUpdate", RegType.DWord, 1),
            // Explicitly off (1.12.0 had them on): they also stop the agent from fetching approved updates from Microsoft.
            new($@"{HklmPol}\Windows\WindowsUpdate", "DisableWindowsUpdateAccess", RegType.DWord, 0),
            new($@"{HklmPol}\Windows\WindowsUpdate", "DoNotConnectToWindowsUpdateInternetLocations", RegType.DWord, 0),
            new($@"{HklmPol}\Windows Defender\Signature Updates", "FallbackOrder", RegType.String, "MMPC"),
        ]),
        new("disable-cmd", "restrictions", "user", [], _ =>
        [
            new($@"{HkcuPol}\System", "DisableCMD", RegType.DWord, 2),   // 2 = block the console, logon scripts still run
        ]),
        new("disable-control-panel", "restrictions", "user", [], _ =>
        [
            new(HkcuExplorer, "NoControlPanel", RegType.DWord, 1),
        ]),
        new("disable-regedit", "restrictions", "user", [], _ =>
        [
            new(HkcuSystem, "DisableRegistryTools", RegType.DWord, 1),
        ]),
        new("wallpaper", "desktop", "user", [new("path", "path", @"\\server\share\wallpaper.jpg")], p =>
        [
            new(HkcuSystem, "Wallpaper", RegType.String, Text(p, "path")),
            new(HkcuSystem, "WallpaperStyle", RegType.String, "4"),   // fill
        ]),
        new("logon-message", "desktop", "computer", [new("title", "text", "Notice"), new("text", "text", "Authorized use only.")], p =>
        [
            new(HklmSystem, "legalnoticecaption", RegType.String, Text(p, "title")),
            new(HklmSystem, "legalnoticetext", RegType.String, Text(p, "text")),
        ]),
    ];

    public static GpoTemplate Get(string id) =>
        All.FirstOrDefault(t => t.Id == id) ?? throw new Directory.DirectoryValidationException($"Unknown template '{id}'.");

    private static int Int(IReadOnlyDictionary<string, string> p, string key, int fallback) =>
        p.TryGetValue(key, out var v) && int.TryParse(v, out var i) ? i : fallback;

    private static string Text(IReadOnlyDictionary<string, string> p, string key)
    {
        var v = p.TryGetValue(key, out var s) ? s.Trim() : "";
        if (v.Length is 0 or > 1024 || v.Any(c => char.IsControl(c) && c is not '\r' and not '\n'))
            throw new Directory.DirectoryValidationException($"'{key}' is required (max 1024 characters).");
        return v;
    }
}
