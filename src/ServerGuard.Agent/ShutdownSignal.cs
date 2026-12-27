using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Agents;

namespace ServerGuard.Agent;

/// <summary>Tells a Windows shutdown from someone stopping the agent's service while Windows keeps running.</summary>
[SupportedOSPlatform("windows")]
public static class ShutdownSignal
{
    private const int SmShuttingDown = 0x2000;
    private static volatile bool _shutdown;

    /// <summary>The service control manager said Windows is shutting down.</summary>
    public static void Seen() => _shutdown = true;

    public static string Reason() => _shutdown || GetSystemMetrics(SmShuttingDown) != 0 ? GoodbyeReasons.Shutdown : GoodbyeReasons.Stopped;

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int index);
}

/// <summary>The usual service lifetime, noting when Windows shuts down (so the goodbye says "shutdown", not "stopped").</summary>
[SupportedOSPlatform("windows")]
public sealed class AgentServiceLifetime(
    IHostEnvironment environment, IHostApplicationLifetime applicationLifetime, ILoggerFactory loggerFactory,
    IOptions<HostOptions> optionsAccessor, IOptions<WindowsServiceLifetimeOptions> windowsServiceOptionsAccessor)
    : WindowsServiceLifetime(environment, applicationLifetime, loggerFactory, optionsAccessor, windowsServiceOptionsAccessor)
{
    protected override void OnShutdown()
    {
        ShutdownSignal.Seen();
        base.OnShutdown();
    }
}
