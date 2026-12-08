using System.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ServerGuard.Api.Hosting;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.Crypto;
using ServerGuard.Infrastructure.PowerShell;

namespace ServerGuard.Api.Cli;

/// <summary>`ServerGuard.exe doctor` — one command that tells an admin what is (not) working.</summary>
public static class Doctor
{
    private enum Result { Ok, Warn, Fail, Info }

    private static int _failures;

    public static async Task<int> RunAsync()
    {
        _failures = 0;
        Console.WriteLine($"ServerGuard {Cli.Version} - doctor");
        Console.WriteLine(new string('-', 60));

        var root = AppPaths.ContentRoot ?? Directory.GetCurrentDirectory();
        var environment = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT") ?? "Production";
        var config = new ConfigurationBuilder()
            .SetBasePath(root)
            .AddJsonFile("appsettings.json", optional: true)
            .AddJsonFile($"appsettings.{environment}.json", optional: true)
            .AddEnvironmentVariables()
            .Build();

        Report(Result.Info, "Install folder", AppPaths.InstallDirectory);
        Report(Result.Info, "Environment", environment);
        var isAdmin = OperatingSystem.IsWindows() && ServiceManager.IsAdministrator();
        Report(isAdmin ? Result.Ok : Result.Warn, "Administrator", isAdmin ? "yes" : "no - some checks are limited; run elevated");

        // Configuration
        Report(File.Exists(Path.Combine(root, "appsettings.json")) ? Result.Ok : Result.Fail, "appsettings.json", root);
        var urls = config["Urls"];
        Report(Result.Info, "Listening on", urls ?? "(default)");

        // HTTPS certificate
        var thumb = config["ServerGuard:Https:Thumbprint"];
        if (string.IsNullOrWhiteSpace(thumb))
            Report(environment == "Development" ? Result.Info : Result.Fail, "HTTPS certificate", "no thumbprint configured");
        else
            Check("HTTPS certificate", () =>
            {
                var cert = CertificateStore.LoadFromLocalMachine(thumb);
                var days = (cert.NotAfter - DateTime.Now).TotalDays;
                return (days > 30 ? Result.Ok : days > 0 ? Result.Warn : Result.Fail,
                    $"{cert.Subject}, expires {cert.NotAfter:yyyy-MM-dd} ({days:0} days)");
            });

        // Data directory
        Check("Data folder", () =>
        {
            Directory.CreateDirectory(AppPaths.DataDirectory);
            var probe = Path.Combine(AppPaths.DataDirectory, $".probe-{Guid.NewGuid():N}");
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
            return (Result.Ok, $"{AppPaths.DataDirectory} (writable)");
        });

        // DPAPI (vault + MFA secrets depend on it)
        if (OperatingSystem.IsWindows())
            Check("DPAPI machine key", () =>
            {
                var p = new DpapiMachineKeyProtector();
                var data = "serverguard"u8.ToArray();
                return (p.Unprotect(p.Protect(data)).SequenceEqual(data) ? Result.Ok : Result.Fail, "protect/unprotect round-trip");
            });

        // PowerShell engine + AD module
        using (var ps = new PowerShellExecutor(Options.Create(new PowerShellOptions { MinRunspaces = 1, MaxRunspaces = 1 }), NullLogger<PowerShellExecutor>.Instance))
        {
            await CheckAsync("PowerShell engine", async () =>
            {
                var r = await ps.InvokeAsync(PsCommand.Of("Get-Date"));
                return (r.Success ? Result.Ok : Result.Fail, r.Success ? $"{r.Duration.TotalMilliseconds:0} ms" : string.Join("; ", r.Errors));
            });
            await CheckAsync("Windows PowerShell bridge", async () =>
            {
                // ServerManager / ADDSDeployment (domain wizard) run in an out-of-process powershell.exe 5.1.
                var r = await ps.InvokeAsync(PsCommand.Of("Get-Variable").With("Name", "PSEdition").Switch("ValueOnly").InWindowsPowerShell());
                var ok = r.Success && r.Objects.FirstOrDefault()?.GetValueOrDefault("Value") as string == "Desktop";
                return (ok ? Result.Ok : Result.Fail, ok ? $"powershell.exe 5.1, {r.Duration.TotalMilliseconds:0} ms" : string.Join("; ", r.Errors));
            });
            await CheckAsync("ActiveDirectory module", async () =>
            {
                var r = await ps.InvokeAsync(PsCommand.Of("Get-Module").Switch("ListAvailable").With("Name", "ActiveDirectory"));
                return r.Objects.Count > 0
                    ? (Result.Ok, "available")
                    : (Result.Warn, "not installed - needed for AD management (Install-WindowsFeature RSAT-AD-PowerShell)");
            });
        }

        // Windows Service
        if (OperatingSystem.IsWindows())
        {
            var status = ServiceManager.Status();
            Report(status switch
            {
                null => Result.Warn,
                System.ServiceProcess.ServiceControllerStatus.Running => Result.Ok,
                _ => Result.Fail,
            }, "Windows Service", status?.ToString() ?? "not installed (ServerGuard.exe service install --start)");
        }

        // Health endpoint
        var healthUrl = HealthUrl(urls);
        if (healthUrl is null)
            Report(Result.Info, "Health endpoint", "no HTTPS URL configured");
        else
            await CheckAsync("Health endpoint", async () =>
            {
                // Local diagnostics only: the self-signed certificate is not trusted by this process.
                using var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
                using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
                var sw = Stopwatch.StartNew();
                var body = await http.GetStringAsync(healthUrl);
                return (body.Contains("\"ok\"") ? Result.Ok : Result.Fail, $"{healthUrl} ({sw.ElapsedMilliseconds} ms)");
            });

        // Logs
        var lastLog = Directory.Exists(AppPaths.LogDirectory)
            ? new DirectoryInfo(AppPaths.LogDirectory).GetFiles("serverguard-*.log").OrderByDescending(f => f.LastWriteTime).FirstOrDefault()
            : null;
        Report(Result.Info, "Latest log", lastLog?.FullName ?? "(none yet)");

        Console.WriteLine(new string('-', 60));
        if (_failures == 0) Cli.WriteColored(ConsoleColor.Green, "All critical checks passed.");
        else Cli.WriteColored(ConsoleColor.Red, $"{_failures} check(s) failed.");
        return _failures == 0 ? 0 : 1;
    }

    private static string? HealthUrl(string? urls)
    {
        var https = urls?.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault(u => u.StartsWith("https://", StringComparison.OrdinalIgnoreCase));
        if (https is null) return null;
        var uri = new Uri(https.Replace("://*", "://localhost").Replace("://+", "://localhost").Replace("://0.0.0.0", "://localhost"));
        return $"https://localhost:{uri.Port}/api/health";
    }

    private static void Check(string name, Func<(Result, string)> check)
    {
        try { var (r, d) = check(); Report(r, name, d); }
        catch (Exception ex) { Report(Result.Fail, name, ex.Message); }
    }

    private static async Task CheckAsync(string name, Func<Task<(Result, string)>> check)
    {
        try { var (r, d) = await check(); Report(r, name, d); }
        catch (Exception ex) { Report(Result.Fail, name, ex.GetBaseException().Message); }
    }

    private static void Report(Result result, string name, string detail)
    {
        var (tag, color) = result switch
        {
            Result.Ok => ("[ OK ]", ConsoleColor.Green),
            Result.Warn => ("[WARN]", ConsoleColor.Yellow),
            Result.Fail => ("[FAIL]", ConsoleColor.Red),
            _ => ("[INFO]", ConsoleColor.Gray),
        };
        if (result == Result.Fail) _failures++;
        var old = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.Write(tag);
        Console.ForegroundColor = old;
        Console.WriteLine($" {name,-24} {detail}");
    }
}
