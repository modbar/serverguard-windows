using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;
using ServerGuard.Api.Hosting;

namespace ServerGuard.Api.Cli;

/// <summary>Registers and controls the ServerGuard Windows Service (sc.exe + ServiceController).</summary>
[SupportedOSPlatform("windows")]
public static class ServiceManager
{
    private const string DisplayName = "ServerGuard Management Platform";
    private const string Description = "ServerGuard - Windows Server management, security and backup platform.";
    private static string Name => AppPaths.ServiceName;

    public static void Install(bool start)
    {
        RequireAdmin();
        var binPath = $"\"{AppPaths.ExePath}\"";
        var verb = Exists() ? "config" : "create";

        // delayed-auto: starts ~2 min after boot, once networking/AD/DNS are up.
        Sc(verb, Name, "binPath=", binPath, "start=", "delayed-auto", "DisplayName=", DisplayName);
        Sc("description", Name, Description);
        // Restart after 5s, 5s, then every 30s; reset the failure counter daily.
        Sc("failure", Name, "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/30000");
        // Also apply recovery when the process exits with an error code (not only on crashes).
        Sc("failureflag", Name, "1");

        // Single-file EXE: extract the runtime to a protected, permanent folder instead of C:\Windows\Temp
        // (temp cleaners could delete it while the service runs).
        Directory.CreateDirectory(AppPaths.ExtractionDirectory);
        using (var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{Name}", writable: true)
                         ?? throw new CliException("Service registry key not found after install."))
        {
            key.SetValue("Environment", new[] { $"DOTNET_BUNDLE_EXTRACT_BASE_DIR={AppPaths.ExtractionDirectory}" }, RegistryValueKind.MultiString);
        }

        Cli.WriteColored(ConsoleColor.Green, $"Service '{Name}' {(verb == "create" ? "installed" : "updated")}: {binPath}");
        if (start) Start();
    }

    public static void Uninstall()
    {
        RequireAdmin();
        if (!Exists())
        {
            Console.WriteLine($"Service '{Name}' is not installed.");
            return;
        }
        Stop();
        Sc("delete", Name);
        Cli.WriteColored(ConsoleColor.Green, $"Service '{Name}' removed. Data kept in {AppPaths.DataDirectory}");
    }

    public static void Start()
    {
        RequireAdmin();
        using var sc = Open();
        if (sc.Status == ServiceControllerStatus.Running)
        {
            Console.WriteLine("Service is already running.");
            return;
        }
        Console.Write("Starting service");
        sc.Start();
        Wait(sc, ServiceControllerStatus.Running);
        Cli.WriteColored(ConsoleColor.Green, " running.");
    }

    public static void Stop()
    {
        RequireAdmin();
        using var sc = Open();
        if (sc.Status == ServiceControllerStatus.Stopped) return;
        Console.Write("Stopping service");
        if (sc.Status != ServiceControllerStatus.StopPending) sc.Stop();
        Wait(sc, ServiceControllerStatus.Stopped);
        Cli.WriteColored(ConsoleColor.Green, " stopped.");
    }

    public static int PrintStatus()
    {
        if (!Exists())
        {
            Console.WriteLine($"Service '{Name}' is not installed.");
            return 1;
        }
        using var sc = Open();
        var image = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{Name}")?.GetValue("ImagePath");
        Console.WriteLine($"Service  : {Name} ({sc.DisplayName})");
        Console.WriteLine($"Status   : {sc.Status}");
        Console.WriteLine($"Start    : {sc.StartType}");
        Console.WriteLine($"Binary   : {image}");
        Console.WriteLine($"Logs     : {AppPaths.LogDirectory}");
        return sc.Status == ServiceControllerStatus.Running ? 0 : 2;
    }

    public static bool Exists() =>
        ServiceController.GetServices().Any(s => string.Equals(s.ServiceName, Name, StringComparison.OrdinalIgnoreCase));

    public static ServiceControllerStatus? Status()
    {
        if (!Exists()) return null;
        using var sc = Open();
        return sc.Status;
    }

    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static void RequireAdmin()
    {
        if (!IsAdministrator())
            throw new CliException("This command must be run from an elevated prompt (Run as Administrator).");
    }

    private static ServiceController Open() =>
        Exists() ? new ServiceController(Name) : throw new CliException($"Service '{Name}' is not installed. Run: ServerGuard.exe service install");

    private static void Wait(ServiceController sc, ServiceControllerStatus target)
    {
        var deadline = DateTime.UtcNow.AddSeconds(90);
        while (DateTime.UtcNow < deadline)
        {
            sc.Refresh();
            if (sc.Status == target) return;
            Console.Write('.');
            Thread.Sleep(1000);
        }
        Console.WriteLine();
        throw new CliException($"Timed out waiting for the service to become {target}. See logs in {AppPaths.LogDirectory}");
    }

    private static void Sc(params string[] args)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"))
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new CliException("Could not start sc.exe.");
        var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0)
            throw new CliException($"sc.exe {args[0]} failed ({p.ExitCode}): {output.Trim()}");
    }
}
