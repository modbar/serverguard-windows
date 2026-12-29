using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using ServerGuard.Agent;
using ServerGuard.Core.Agents;

[assembly: SupportedOSPlatform("windows")]

const string ServiceName = "ServerGuardAgent";
var cmd = args.FirstOrDefault()?.ToLowerInvariant();

switch (cmd)
{
    case "install": return await InstallAsync(args);
    case "uninstall": return Uninstall();
    case "status": return Status();
    case "version" or "--version": Console.WriteLine($"ServerGuard Agent {AgentInfo.Version}"); return 0;
    case "selftest": return SelfTest();
    case "unisolate": return await UnisolateAsync();
    case "install-ui": return ServerGuard.Agent.Install.InstallDialog.Run(args);
    case "help" or "--help" or "-h" or "/?":
        Console.WriteLine("""
            ServerGuard Agent

              ServerGuard.Agent.exe install --server https://SERVER:8443 --key ENROLLMENT-KEY [--thumbprint CERT-THUMBPRINT]
                  Enrolls this computer, copies the agent to Program Files and installs the Windows service.
                  --thumbprint pins the server's self-signed certificate (shown on the Devices page).
              ServerGuard.Agent.exe uninstall      Removes the service, files and enrollment.
              ServerGuard.Agent.exe status         Shows enrollment and service state.
              ServerGuard.Agent.exe unisolate      Emergency: lifts a ServerGuard network isolation on this PC
                                                   (when the server cannot do it). Run as Administrator.
            """);
        return 0;
}

// Default: run as the Windows service (or console for debugging).
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = ServiceName);
if (Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService())
    builder.Services.AddSingleton<IHostLifetime, ServerGuard.Agent.AgentServiceLifetime>();
builder.Services.AddHostedService<AgentWorker>();
await builder.Build().RunAsync();
return 0;

// Checks the bundled native SQLite engine (used to read browser history) loads from the single-file EXE.
static int SelfTest()
{
    try
    {
        using var conn = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=:memory:");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT sqlite_version()";
        Console.WriteLine($"OK sqlite {cmd.ExecuteScalar()}");
        return 0;
    }
    catch (Exception ex)
    {
        Console.WriteLine($"FAIL {ex.GetType().Name}: {ex.Message}");
        return 1;
    }
}

async Task<int> InstallAsync(string[] a)
{
    if (!IsAdmin()) return Fail("Run as Administrator (or as a GPO computer startup script).");
    string? Arg(string name) { var i = Array.FindIndex(a, x => x.Equals(name, StringComparison.OrdinalIgnoreCase)); return i >= 0 && i + 1 < a.Length ? a[i + 1] : null; }
    var server = Arg("--server");
    var key = Arg("--key");
    var thumbprint = Arg("--thumbprint");
    var existing = AgentConfig.Load();

    if (existing is { AgentId: var id } && id != Guid.Empty && (server is null || server == existing.ServerUrl))
    {
        Console.WriteLine($"Already enrolled as {id} with {existing.ServerUrl}; refreshing the service only.");
    }
    else
    {
        if (string.IsNullOrWhiteSpace(server) || string.IsNullOrWhiteSpace(key)) return Fail("--server and --key are required.");
        if (!server.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return Fail("The server URL must start with https://");
        using var client = new ServerClient(server, thumbprint);
        try
        {
            var (os, _) = MetricsCollector.OsInfo();
            var res = await client.EnrollAsync(new EnrollRequest(key, Environment.MachineName, Environment.UserDomainName, os, AgentInfo.Version), CancellationToken.None);
            var config = new AgentConfig { ServerUrl = server, AgentId = res.AgentId, ServerThumbprint = thumbprint, IntervalSeconds = res.IntervalSeconds };
            config.Secret = res.Secret;
            config.Save();
            Console.WriteLine($"Enrolled as {res.AgentId}.");
        }
        catch (HttpRequestException ex) when (client.SeenThumbprint is not null && thumbprint is null && ex.InnerException is System.Security.Authentication.AuthenticationException)
        {
            return Fail($"The server certificate is not trusted (self-signed). Verify it and rerun with --thumbprint {client.SeenThumbprint}");
        }
        catch (HttpRequestException ex) { return Fail(ex.Message); }
    }

    // Copy to Program Files so the service does not depend on a network share or Downloads folder.
    var installDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ServerGuard Agent");
    var target = Path.Combine(installDir, "ServerGuard.Agent.exe");
    var self = Environment.ProcessPath!;
    var serviceExists = ServiceController.GetServices().Any(s => s.ServiceName == ServiceName);
    if (serviceExists) Sc("stop", ServiceName);
    Directory.CreateDirectory(installDir);
    if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase))
    {
        for (var i = 0; ; i++)
        {
            try { File.Copy(self, target, overwrite: true); break; }
            catch (IOException) when (i < 10) { Thread.Sleep(1000); }
        }
    }

    if (!serviceExists)
        Sc("create", ServiceName, "binPath=", $"\"{target}\"", "start=", "auto", "DisplayName=", "ServerGuard Agent");
    else
        Sc("config", ServiceName, "binPath=", $"\"{target}\"", "start=", "auto");
    Sc("description", ServiceName, "Reports health, security and inventory to the ServerGuard server and runs IT commands.");
    Sc("failure", ServiceName, "reset=", "86400", "actions=", "restart/10000/restart/10000/restart/60000");
    Sc("start", ServiceName);
    Console.WriteLine("ServerGuard Agent service installed and started.");
    return 0;
}

int Uninstall()
{
    if (!IsAdmin()) return Fail("Run as Administrator.");
    Sc("stop", ServiceName);
    Sc("delete", ServiceName);
    ServerGuard.Agent.Install.InstallVerb.Unregister();
    try { Directory.Delete(AgentConfig.DataDirectory, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    Console.WriteLine("Service removed. Delete the agent from the ServerGuard Devices page as well.");
    return 0;
}

int Status()
{
    var c = AgentConfig.Load();
    Console.WriteLine(c is null ? "Not enrolled." : $"Enrolled: {c.AgentId}\nServer:   {c.ServerUrl}\nPinned:   {c.ServerThumbprint ?? "(normal certificate validation)"}");
    var svc = ServiceController.GetServices().FirstOrDefault(s => s.ServiceName == ServiceName);
    Console.WriteLine($"Service:  {(svc is null ? "not installed" : svc.Status.ToString())}");
    return 0;
}

static async Task<int> UnisolateAsync()
{
    if (!IsAdmin()) return Fail("Run as Administrator.");
    var r = await new ServerGuard.Agent.Security.Isolation().UnisolateAsync(Guid.Empty, CancellationToken.None);
    Console.WriteLine(r.Output);
    AgentLog.Write($"unisolate run on the PC: {r.Output}");
    return r.Success ? 0 : 1;
}

static bool IsAdmin() => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

static int Fail(string message)
{
    Console.Error.WriteLine("ERROR: " + message);
    return 1;
}

static void Sc(params string[] scArgs)
{
    var psi = new ProcessStartInfo("sc.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
    foreach (var a in scArgs) psi.ArgumentList.Add(a);
    using var p = Process.Start(psi)!;
    p.StandardOutput.ReadToEnd();
    p.WaitForExit(60_000);
    if (scArgs[0] == "stop") Thread.Sleep(3000);
}
