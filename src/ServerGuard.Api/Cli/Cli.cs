using ServerGuard.Api.Hosting;

namespace ServerGuard.Api.Cli;

public sealed class CliException(string message) : Exception(message);

/// <summary>
/// Command-line entry points of ServerGuard.exe. With no arguments the EXE runs the server
/// (that is what the Windows Service does); with a command it manages / diagnoses itself.
/// </summary>
public static class Cli
{
    private static readonly HashSet<string> Commands = new(StringComparer.OrdinalIgnoreCase)
    {
        "service", "doctor", "dr", "version", "--version", "help", "--help", "-h", "/?",
    };

    public static bool IsCommand(string[] args) => args.Length > 0 && Commands.Contains(args[0]);

    public static async Task<int> RunAsync(string[] args)
    {
        try
        {
            switch (args[0].ToLowerInvariant())
            {
                case "version" or "--version":
                    Console.WriteLine($"ServerGuard {Version}");
                    return 0;
                case "doctor":
                    return await Doctor.RunAsync();
                case "dr":
                    return await DrCommands.RunAsync(args);
                case "service" when OperatingSystem.IsWindows():
                    return RunService(args.Skip(1).ToArray());
                case "service":
                    throw new CliException("Windows services are only supported on Windows.");
                default:
                    PrintHelp();
                    return 0;
            }
        }
        catch (CliException ex)
        {
            WriteColored(ConsoleColor.Red, $"Error: {ex.Message}");
            return 1;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
        {
            WriteColored(ConsoleColor.Red, $"Error: {ex.Message}");
            return 1;
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static int RunService(string[] args)
    {
        var sub = args.FirstOrDefault()?.ToLowerInvariant();
        switch (sub)
        {
            case "install":
                ServiceManager.Install(start: args.Contains("--start", StringComparer.OrdinalIgnoreCase));
                return 0;
            case "uninstall":
                ServiceManager.Uninstall();
                return 0;
            case "start":
                ServiceManager.Start();
                return 0;
            case "stop":
                ServiceManager.Stop();
                return 0;
            case "restart":
                ServiceManager.Stop();
                ServiceManager.Start();
                return 0;
            case "status":
                return ServiceManager.PrintStatus();
            default:
                PrintHelp();
                return 1;
        }
    }

    public static string Version =>
        typeof(Cli).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    private static void PrintHelp() => Console.WriteLine($"""
        ServerGuard {Version} - Windows Server management platform

        Usage:
          ServerGuard.exe                      Run the server (used by the Windows Service)
          ServerGuard.exe service install      Register the Windows Service (delayed auto-start, auto-restart on failure)
          ServerGuard.exe service install --start
          ServerGuard.exe service start|stop|restart|status
          ServerGuard.exe service uninstall    Stop and remove the service (data is kept)
          ServerGuard.exe doctor               Check configuration, certificate, PowerShell, service and health
          ServerGuard.exe dr                   Disaster recovery: verify/restore archives, rebuild the vault (see 'dr runbook')
          ServerGuard.exe version

        Data & logs: {AppPaths.DataDirectory}
        """);

    internal static void WriteColored(ConsoleColor color, string text)
    {
        var old = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(text);
        Console.ForegroundColor = old;
    }
}
