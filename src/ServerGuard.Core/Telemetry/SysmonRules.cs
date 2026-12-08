using System.Globalization;
using System.Text.RegularExpressions;

namespace ServerGuard.Core.Telemetry;

/// <summary>
/// Detection rules run by the agent on its Sysmon log (only matches are sent to the server). Each one is a well-known
/// attacker technique with few false positives: credential dumping from lsass, wiping shadow copies before ransomware,
/// download cradles, Office spawning a shell, clearing logs, unsigned drivers.
/// </summary>
public static partial class SysmonRules
{
    public const string LsassAccess = "lsass-access", LsassThread = "lsass-thread", CredentialTool = "credential-tool", ShadowDelete = "shadow-delete",
        LogClear = "log-clear", EncodedPowerShell = "encoded-powershell", DownloadCradle = "download-cradle", OfficeShell = "office-shell",
        AddAdmin = "add-admin", UnsignedDriver = "unsigned-driver", ProcessTampering = "process-tampering";

    public static readonly IReadOnlyList<string> All =
        [LsassAccess, LsassThread, CredentialTool, ShadowDelete, LogClear, EncodedPowerShell, DownloadCradle, OfficeShell, AddAdmin, UnsignedDriver, ProcessTampering];

    /// <summary>Sysmon event IDs the rules need: process create, driver load, remote thread, process access, process tampering.</summary>
    public static readonly IReadOnlyList<int> EventIds = [1, 6, 8, 10, 25];

    public static string SeverityOf(string rule) => rule switch
    {
        LsassAccess or LsassThread or CredentialTool or ShadowDelete => "critical",
        AddAdmin or ProcessTampering => "medium",
        _ => "high",
    };

    /// <summary>Programs that legitimately read lsass memory (only when they run from a Windows or Program Files folder).</summary>
    private static readonly HashSet<string> LsassReaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "MsMpEng.exe", "MsSense.exe", "SenseIR.exe", "SenseNdr.exe", "NisSrv.exe", "MRT.exe", "csrss.exe", "wininit.exe", "services.exe", "lsm.exe",
        "svchost.exe", "wmiprvse.exe", "vmtoolsd.exe", "VsTskMgr.exe", "ServerGuard.Agent.exe", "WerFault.exe", "MpDefenderCoreService.exe", "smartscreen.exe",
    };

    private static readonly HashSet<string> OfficeApps = new(StringComparer.OrdinalIgnoreCase)
        { "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe" };

    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
        "bitsadmin.exe", "schtasks.exe", "msbuild.exe", "installutil.exe",
    };

    private static readonly HashSet<string> DumpTools = new(StringComparer.OrdinalIgnoreCase)
        { "mimikatz.exe", "mimilib.dll", "pypykatz.exe", "nanodump.exe", "safetykatz.exe", "lazagne.exe" };

    [GeneratedRegex(@"comsvcs(\.dll)?\W.*(minidump|#\s*\+?0*24\b)|procdump(64)?(\.exe)?\s.*-ma\s.*lsass|sekurlsa::|lsadump::|privilege::debug|\breg(\.exe)?\s+save\s+hklm\\(sam|security|system)\b|ntdsutil(\.exe)?.*\bifm\b|\bntds\.dit\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CredentialRx();

    [GeneratedRegex(@"vssadmin(\.exe)?\s+(delete\s+shadows|resize\s+shadowstorage)|wmic(\.exe)?.*shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup|backup)|bcdedit(\.exe)?.*(recoveryenabled\s+(no|off)|bootstatuspolicy\s+ignoreallfailures)|win32_shadowcopy.*(delete|remove-)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ShadowRx();

    [GeneratedRegex(@"wevtutil(\.exe)?\s+(cl|clear-log)\b|\bclear-eventlog\b|\bremove-eventlog\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LogClearRx();

    [GeneratedRegex(@"\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{40,}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EncodedRx();

    [GeneratedRegex(@"certutil(\.exe)?.*\s[-/](urlcache|verifyctl|decode)\b|bitsadmin(\.exe)?.*/transfer\b|(\biex\b|invoke-expression).*(downloadstring|net\.webclient|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod)|download(string|file|data)\(\s*['""]https?:|mshta(\.exe)?['""]?\s+['""]?(https?|javascript|vbscript):|regsvr32(\.exe)?.*/i:\s*https?:|rundll32(\.exe)?.*javascript:",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CradleRx();

    [GeneratedRegex(@"\bnet1?(\.exe)?\s+(localgroup\s+(administrators|""?remote desktop users""?)|group\s+""?(domain|enterprise) admins""?)\s+.*/add\b|\bnet1?(\.exe)?\s+user\s+\S+.*\s/add\b|add-localgroupmember.*administrators",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AddAdminRx();

    public static string FileName(string? path) => string.IsNullOrEmpty(path) ? "" : path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    private static bool IsLsass(string? image) => FileName(image).Equals("lsass.exe", StringComparison.OrdinalIgnoreCase);

    private static bool TrustedFolder(string path)
    {
        var p = path.Replace('/', '\\');
        return p.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase) || p.StartsWith(@"C:\Program Files\", StringComparison.OrdinalIgnoreCase)
            || p.StartsWith(@"C:\Program Files (x86)\", StringComparison.OrdinalIgnoreCase)
            || p.StartsWith(@"C:\ProgramData\Microsoft\Windows Defender\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Access mask from Sysmon ("0x1010").</summary>
    public static int Mask(string? granted) =>
        granted is { Length: > 2 } g && g.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
        && int.TryParse(g.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var m) ? m : 0;

    /// <summary>The rule an event matches (null = none). Pure: unit-tested.</summary>
    public static string? Match(SysmonEvent e, IReadOnlyCollection<string>? allowLsass = null)
    {
        switch (e.EventId)
        {
            case 10 when IsLsass(e.TargetImage):
                if ((Mask(e.GrantedAccess) & 0x10) == 0) return null; // PROCESS_VM_READ: needed to dump memory
                var src = e.SourceImage ?? "";
                if (LsassReaders.Contains(FileName(src)) && TrustedFolder(src)) return null;
                if (allowLsass?.Any(a => a.Equals(src, StringComparison.OrdinalIgnoreCase) || a.Equals(FileName(src), StringComparison.OrdinalIgnoreCase)) == true) return null;
                return LsassAccess;
            case 8 when IsLsass(e.TargetImage):
                return LsassThread;
            case 6:
                return string.Equals(e.Signed, "false", StringComparison.OrdinalIgnoreCase)
                    || e.SignatureStatus is { Length: > 0 } st && !st.Equals("Valid", StringComparison.OrdinalIgnoreCase) ? UnsignedDriver : null;
            case 25:
                return ProcessTampering;
            case 1:
                return MatchProcess(e);
            default:
                return null;
        }
    }

    private static string? MatchProcess(SysmonEvent e)
    {
        var cmd = e.CommandLine ?? "";
        var image = FileName(e.Image);
        var parent = FileName(e.ParentImage);
        // ServerGuard's own agent runs PowerShell with -EncodedCommand for its fixed probe scripts.
        var fromAgent = parent.StartsWith("ServerGuard", StringComparison.OrdinalIgnoreCase);
        if (DumpTools.Contains(image) || CredentialRx().IsMatch(cmd)) return CredentialTool;
        if (ShadowRx().IsMatch(cmd)) return ShadowDelete;
        if (LogClearRx().IsMatch(cmd)) return LogClear;
        if (CradleRx().IsMatch(cmd)) return DownloadCradle;
        if (OfficeApps.Contains(parent) && Shells.Contains(image)) return OfficeShell;
        if (!fromAgent && (image.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) || image.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase))
            && EncodedRx().IsMatch(" " + cmd)) return EncodedPowerShell;
        if (AddAdminRx().IsMatch(cmd)) return AddAdmin;
        return null;
    }

    /// <summary>The hit sent to the server (long fields cut).</summary>
    public static SysmonHit Hit(SysmonEvent e, string rule)
    {
        static string? Cut(string? s, int n) => s is null ? null : s.Length <= n ? s : s[..n] + "…";
        var detail = e.EventId switch
        {
            10 => $"{e.SourceImage} → {e.TargetImage} ({e.GrantedAccess})",
            8 => $"{e.SourceImage} → {e.TargetImage}",
            6 => $"{e.ImageLoaded} ({e.Signature} {e.SignatureStatus})".Trim(),
            _ => e.CommandLine,
        };
        var image = e.EventId is 8 or 10 ? e.SourceImage : e.EventId == 6 ? e.ImageLoaded : e.Image;
        return new SysmonHit(e.At, rule, SeverityOf(rule), e.EventId, Cut(image, 400), Cut(e.ParentImage, 400), Cut(detail, 1500), Cut(e.User, 200));
    }
}
