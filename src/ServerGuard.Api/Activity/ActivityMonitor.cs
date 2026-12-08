using System.Runtime.Versioning;
using ServerGuard.Core.Activity;
using ServerGuard.Infrastructure.Activity;
using ServerGuard.Infrastructure.Agents;

namespace ServerGuard.Api.Activity;

/// <summary>
/// Server-side activity: file-share access (Security 5145) and DNS lookups, attributed to devices/users through the
/// agents' IP addresses. Also applies the retention period hourly.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ActivityMonitor(
    ActivityStore store, ServerActivityCollectors collectors, AgentRegistry agents, ILogger<ActivityMonitor> logger) : BackgroundService
{
    public string? LastError { get; private set; }
    public DateTimeOffset? LastPoll { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var tick = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (tick % 60 == 0) store.ApplyRetention();
                var s = store.Settings();
                if (s.Enabled)
                {
                    var events = new List<ActivityEvent>();
                    string? error = null;
                    if (s.ShareAccess)
                    {
                        try { events.AddRange(collectors.ReadShareAccess()); }
                        catch (Exception ex) when (ex is System.Diagnostics.Eventing.Reader.EventLogException or UnauthorizedAccessException)
                        { error = $"Security log: {ex.Message}"; }
                    }
                    if (s.Dns)
                    {
                        try { events.AddRange(collectors.ReadDns()); }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { error = $"DNS log: {ex.Message}"; }
                    }
                    if (events.Count > 0) store.Append(Attribute(events));
                    LastError = error;
                    LastPoll = DateTimeOffset.UtcNow;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LastError = ex.Message;
                logger.LogError(ex, "Activity monitor tick failed");
            }
            tick++;
            try { await Task.Delay(TimeSpan.FromSeconds(60), stoppingToken); } catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>Adds the device name (and, for DNS, the signed-in user) from the agent that owns the client IP.</summary>
    private IEnumerable<ActivityEvent> Attribute(List<ActivityEvent> events)
    {
        var byIp = new Dictionary<string, (string Machine, string? User)>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in agents.List())
        {
            var rec = agents.Get(a.Id);
            foreach (var ip in rec?.Last?.IpAddresses ?? [])
                byIp[ip] = (a.MachineName, a.LoggedOnUsers.FirstOrDefault());
            if (a.LastIp is { } last) byIp.TryAdd(last, (a.MachineName, a.LoggedOnUsers.FirstOrDefault()));
        }
        foreach (var e in events)
        {
            if (e.Ip is { } ip && byIp.TryGetValue(ip, out var owner))
                yield return e with { Machine = owner.Machine, User = e.User ?? owner.User };
            else
                yield return e;
        }
    }
}
