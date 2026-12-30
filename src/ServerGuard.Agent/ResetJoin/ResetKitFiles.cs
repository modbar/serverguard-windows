using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using ServerGuard.Core.Join;

namespace ServerGuard.Agent.ResetJoin;

/// <summary>What first-boot.ps1 reads (first-boot.json, next to it in the kit folder).</summary>
public sealed record FirstBootConfig(
    Guid JobId, string ServerUrl, string? ZeroTierNetworkId, string? ZeroTierMsi, string? AnyDeskExe, string AnyDeskArgs,
    IReadOnlyList<string> AgentArgs, IReadOnlyList<string> JoinArgs, string? LicenceKey = null);

/// <summary>
/// The files of the reset kit. Windows keeps C:\Recovery\OEM through a reset and runs the scripts named in ResetConfig.xml
/// after it applies the new image; after-image.cmd puts unattend.xml and SetupComplete.cmd into the new Windows.
/// </summary>
public static class ResetKitFiles
{
    public const string OemFolder = @"C:\Recovery\OEM";
    public const string KitFolder = @"C:\Recovery\OEM\ServerGuard";
    public const string ResetConfigPath = @"C:\Recovery\OEM\ResetConfig.xml";
    public const string SetupAccount = "SGSetup";

    public static string ResetConfigXml()
    {
        static XElement Run(string phase) => new("Run", new XAttribute("Phase", phase),
            new XElement("Path", @"ServerGuard\after-image.cmd"), new XElement("Duration", "5"));
        return new XDocument(new XDeclaration("1.0", "utf-8", null),
            new XElement("Reset", Run("BasicReset_AfterImageApply"), Run("FactoryReset_AfterImageApply"))).ToString();
    }

    private static readonly XNamespace U = "urn:schemas-microsoft-com:unattend";
    private static readonly XNamespace Wcm = "http://schemas.microsoft.com/WMIConfig/2002/State";

    private static XElement Component(string name, params object?[] content) => new(U + "component",
        new XAttribute("name", name), new XAttribute("processorArchitecture", "amd64"), new XAttribute("publicKeyToken", "31bf3856ad364e35"),
        new XAttribute("language", "neutral"), new XAttribute("versionScope", "nonSxS"), new XAttribute(XNamespace.Xmlns + "wcm", Wcm), content);

    /// <summary>The signed-in user's keyboards and locale (the agent runs as SYSTEM, whose own settings are the setup defaults).</summary>
    public static (string Input, string? User)? UserLocale(IReadOnlyList<string>? languages, Func<string, IReadOnlyList<string>> tipsOf,
        IReadOnlyList<string>? preload, string? localeName)
    {
        // Each language's first keyboard ("0C01:00000401"), else the Preload layouts ("00000401" -> "0401:00000401").
        var tips = (languages ?? []).Select(l => tipsOf(l).FirstOrDefault(t => IsTip(t))).OfType<string>().ToList();
        if (tips.Count == 0)
            tips = (preload ?? []).Where(k => k.Length == 8 && k.All(char.IsAsciiHexDigit)).Select(k => $"{k[4..]}:{k}").ToList();
        if (tips.Count == 0) return null;
        var user = localeName is { Length: > 0 } n ? n : languages?.FirstOrDefault(l => l.Length > 0);
        return (string.Join(';', tips.Distinct(StringComparer.OrdinalIgnoreCase)), user);
    }

    private static bool IsTip(string t) => t.Length == 13 && t[4] == ':' && t.Remove(4, 1).All(char.IsAsciiHexDigit);

    /// <summary>Skips the Windows setup screens: name, language/region/keyboard and time zone as before the reset, one local
    /// administrator <see cref="SetupAccount"/> (disabled by first-boot.ps1 after the domain join). No auto-logon.</summary>
    public static string UnattendXml(string computerName, string inputLocale, string systemLocale, string uiLanguage, string userLocale, string timeZone,
        string setupPassword, string? administratorsGroup = "Administrators", string? productKey = null)
    {
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(setupPassword + "Password")); // unattend's "not plain text" form
        var doc = new XDocument(new XDeclaration("1.0", "utf-8", null),
            new XElement(U + "unattend",
                new XElement(U + "settings", new XAttribute("pass", "specialize"),
                    Component("Microsoft-Windows-Shell-Setup", new XElement(U + "ComputerName", computerName),
                        productKey is { Length: > 0 } ? new XElement(U + "ProductKey", productKey) : null)),
                new XElement(U + "settings", new XAttribute("pass", "oobeSystem"),
                    Component("Microsoft-Windows-International-Core",
                        new XElement(U + "InputLocale", inputLocale), new XElement(U + "SystemLocale", systemLocale),
                        new XElement(U + "UILanguage", uiLanguage), new XElement(U + "UserLocale", userLocale)),
                    Component("Microsoft-Windows-Shell-Setup",
                        new XElement(U + "OOBE",
                            new XElement(U + "HideEULAPage", "true"), new XElement(U + "HideOEMRegistrationScreen", "true"),
                            new XElement(U + "HideOnlineAccountScreens", "true"), new XElement(U + "HideWirelessSetupInOOBE", "true"),
                            new XElement(U + "ProtectYourPC", "3")),
                        new XElement(U + "UserAccounts", new XElement(U + "LocalAccounts",
                            new XElement(U + "LocalAccount", new XAttribute(Wcm + "action", "add"),
                                new XElement(U + "Password", new XElement(U + "Value", encoded), new XElement(U + "PlainText", "false")),
                                administratorsGroup is { Length: > 0 } ? new XElement(U + "Group", administratorsGroup) : null,
                                new XElement(U + "DisplayName", "ServerGuard setup"),
                                new XElement(U + "Name", SetupAccount)))),
                        new XElement(U + "TimeZone", timeZone)))));
        return doc.Declaration + Environment.NewLine + doc.ToString();
    }

    public static string NewSetupPassword()
    {
        const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+-=?";
        return new string(Enumerable.Range(0, 24).Select(_ => chars[RandomNumberGenerator.GetInt32(chars.Length)]).ToArray());
    }

    /// <summary>Also puts the setup account in Administrators by SID: the unattend's group name may not exist in an image of another
    /// language (then the unattend has none).</summary>
    public static string SetupCompleteCmd() =>
        "@echo off\r\n" +
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Add-LocalGroupMember -SID S-1-5-32-544 -Member SGSetup -ErrorAction SilentlyContinue\" >> \"%WINDIR%\\Temp\\ServerGuard-first-boot.log\" 2>&1\r\n" +
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%SystemDrive%\\Recovery\\OEM\\ServerGuard\\first-boot.ps1\" >> \"%WINDIR%\\Temp\\ServerGuard-first-boot.log\" 2>&1\r\n";

    public static string FirstBootScript() => Resource("first-boot.ps1");

    public static string AfterImageCmd() => Resource("after-image.cmd");

    private static string Resource(string name)
    {
        using var s = typeof(ResetKitFiles).Assembly.GetManifestResourceStream("ServerGuard.Agent.ResetJoin." + name)
            ?? throw new InvalidOperationException($"Missing embedded {name}.");
        using var r = new StreamReader(s);
        return r.ReadToEnd();
    }

    public static FirstBootConfig FirstBoot(ResetKitManifest m, string? anyDeskExe, string? zeroTierMsi)
    {
        List<string> join = ["--server", m.ServerUrl, "--key", m.JoinToken];
        List<string> agent = ["install", "--server", m.ServerUrl, "--key", m.EnrollmentKey];
        if (m.Thumbprint is { Length: > 0 } t) { join.AddRange(["--thumbprint", t]); agent.AddRange(["--thumbprint", t]); }
        if (m.ZeroTierNetworkId is { } n) join.AddRange(["--zerotier", n]);
        join.AddRange(["--no-agent", "--no-reboot", "--quiet"]);
        var anyArgs = m.Installers.FirstOrDefault(i => i.Role == ResetKitRoles.AnyDesk)?.InstallArgs ?? "";
        return new FirstBootConfig(m.JobId, m.ServerUrl, m.ZeroTierNetworkId, m.ZeroTierNetworkId is null ? null : zeroTierMsi, anyDeskExe,
            anyArgs.Length > 0 ? anyArgs : "--install \"C:\\Program Files (x86)\\AnyDesk\" --start-with-win --silent", agent, join, m.Image?.LicenceKey);
    }
}
