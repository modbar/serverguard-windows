using System.Runtime.Versioning;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace ServerGuard.Deception;

/// <summary>Checks the Security log for the decoy accounts every 30 seconds.</summary>
[SupportedOSPlatform("windows")]
public sealed class HoneyMonitor(HoneyAccountService honey, ILogger<HoneyMonitor> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var hits = await honey.PollAsync(stoppingToken);
                if (hits.Count > 0) logger.LogWarning("Decoy accounts triggered {Count} time(s)", hits.Count);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Decoy account watch failed"); }
            try { await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken); } catch (OperationCanceledException) { break; }
        }
    }
}
