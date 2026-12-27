using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Api.Monitoring;

/// <summary>
/// Every 30 seconds: devices that came online or went offline go to the live stream, and the device→branch map is refreshed.
/// Every 2 minutes, while some agent is silent: ZeroTier says whether those devices are still on (see <see cref="AgentWatch"/>).
/// </summary>
public sealed class LiveDeviceWatcher(
    AgentRegistry agents, LiveFeed feed, AgentLiveness liveness, TimeProvider clock, IServiceProvider services, ILogger<LiveDeviceWatcher> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var join = services.GetService<JoinService>();
        Dictionary<string, bool>? before = null;
        var tick = 0;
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
                if (join is not null && tick++ % 4 == 0) await ZeroTierAsync(join, stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Live device watch failed"); }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private async Task ZeroTierAsync(JoinService join, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var silent = agents.List()
            .Where(a => a.LastSeenUtc is { } s && now - s >= AgentWatch.Silent && now - s < TimeSpan.FromDays(7))
            .Select(a => agents.Get(a.Id)).OfType<AgentRecord>().ToList();
        if (silent.Count == 0) return;
        foreach (var n in join.ZeroTierNetworks())
        {
            IReadOnlyList<ZtMember> members;
            try { members = await join.MembersAsync(n.Id, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogDebug("Agent watch: ZeroTier {Network} skipped ({Error})", n.Name, ex.Message);
                continue;
            }
            foreach (var a in silent)
                if (AgentLiveness.Match(members, a.MachineName, a.Last?.IpAddresses ?? []) is { LastSeen: { } seen })
                    liveness.SeenOnZeroTier(a.Id, n.Name, seen);
        }
    }
}
