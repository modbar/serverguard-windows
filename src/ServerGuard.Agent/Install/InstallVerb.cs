using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace ServerGuard.Agent.Install;

/// <summary>The "Install with ServerGuard" right-click entry on .exe and .msi files (written by the agent service).</summary>
[SupportedOSPlatform("windows")]
public static class InstallVerb
{
    private const string Key = "ServerGuardInstall";
    private static readonly string[] Classes = ["exefile", "Msi.Package"];

    public static string Command(string agentExe) => $"\"{agentExe}\" install-ui \"%1\"";

    /// <summary>Menu text in the PC's display language (the published agent uses invariant globalization, so not CultureInfo).</summary>
    public static string Text(int langId) => (langId & 0x3FF) == 0x01 ? "تثبيت عن طريق ServerGuard" : "Install with ServerGuard";

    [DllImport("kernel32.dll")]
    private static extern ushort GetSystemDefaultUILanguage();

    public static void Register()
    {
        if (Environment.ProcessPath is not { } exe) return;
        try
        {
            foreach (var c in Classes)
            {
                using var k = Registry.LocalMachine.CreateSubKey($@"SOFTWARE\Classes\{c}\shell\{Key}");
                k.SetValue("MUIVerb", Text(GetSystemDefaultUILanguage()));
                k.SetValue("Icon", $"\"{exe}\",0");
                using var cmd = k.CreateSubKey("command");
                cmd.SetValue("", Command(exe));
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            AgentLog.Write($"Could not add the Install with ServerGuard menu: {ex.Message}");
        }
    }

    public static void Unregister()
    {
        foreach (var c in Classes)
        {
            try { Registry.LocalMachine.DeleteSubKeyTree($@"SOFTWARE\Classes\{c}\shell\{Key}", throwOnMissingSubKey: false); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException) { }
        }
    }
}
