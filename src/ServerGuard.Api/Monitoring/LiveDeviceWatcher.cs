using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Api.Monitoring;

/// <summary>Every 30 seconds: devices that came online or went offline go to the live stream, and the device→branch map is refreshed.</summary>
public sealed class LiveDeviceWatcher(AgentRegistry agents, LiveFeed feed, IServiceProvider services, ILogger<LiveDeviceWatcher> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var join = services.GetService<JoinService>();
        Dictionary<string, bool>? before = null;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        do
        {
            try
            {
                if (join is not null)
                {
                    var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var b in join.Health()) foreach (var m in b.Machines) map.TryAdd(m, b.Name);
                    feed.BranchOf = d => map.GetValueOrDefault(d);
                }
                var list = agents.List();
                var now = list.GroupBy(a => a.MachineName, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Any(a => a.Online), StringComparer.OrdinalIgnoreCase);
                foreach (var e in LiveEvents.DeviceChanges(before, now))
                    feed.Publish(e with { AgentId = list.FirstOrDefault(a => string.Equals(a.MachineName, e.Device, StringComparison.OrdinalIgnoreCase))?.Id });
                before = now;
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Live device watch failed"); }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
