namespace ServerGuard.Core.Security;

/// <summary>
/// The kind of a Microsoft Defender threat, read from its name ("Type:Platform/Family.Variant", e.g.
/// "Trojan:Win32/Emotet"). The web app shows the kind and how to handle it.
/// </summary>
public static class ThreatCategories
{
    private static readonly Dictionary<string, string> ByType = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Ransom"] = "ransomware",
        ["Trojan"] = "trojan", ["TrojanDownloader"] = "trojan", ["TrojanDropper"] = "trojan", ["TrojanClicker"] = "trojan", ["TrojanProxy"] = "trojan",
        ["TrojanSpy"] = "stealer", ["PWS"] = "stealer", ["Spyware"] = "stealer", ["Keylogger"] = "stealer",
        ["Backdoor"] = "backdoor", ["Worm"] = "worm", ["Virus"] = "virus", ["Exploit"] = "exploit", ["HackTool"] = "hacktool",
        ["PUA"] = "pua", ["PUADlcEnv"] = "pua", ["PUAMiner"] = "pua", ["Adware"] = "pua", ["BrowserModifier"] = "pua",
        ["SoftwareBundler"] = "pua", ["Program"] = "pua", ["MonitoringTool"] = "pua",
    };

    /// <summary>ransomware, trojan, stealer, backdoor, worm, virus, exploit, hacktool, pua or other.</summary>
    public static string Of(string? threatName)
    {
        if (string.IsNullOrWhiteSpace(threatName)) return "other";
        if (threatName.Contains("Ransom", StringComparison.OrdinalIgnoreCase)) return "ransomware";
        var colon = threatName.IndexOf(':');
        var type = colon > 0 ? threatName[..colon].Trim() : "";
        if (ByType.TryGetValue(type, out var category)) return category;
        return type.StartsWith("PUA", StringComparison.OrdinalIgnoreCase) ? "pua" : "other"; // PUABundler, PUADlManager, ...
    }
}
