using ServerGuard.Core.Agents;

namespace ServerGuard.Agent;

/// <summary>When the agent looks for its server's standby (pure: unit-tested).</summary>
public static class AgentFailover
{
    /// <summary>The server must have failed 3 reports in a row and been silent for 5 minutes; standbys are tried every 2 minutes.</summary>
    public static readonly TimeSpan Silence = TimeSpan.FromMinutes(5), Retry = TimeSpan.FromMinutes(2);

    public static bool ShouldTry(int failures, DateTimeOffset lastSuccess, DateTimeOffset lastTry, DateTimeOffset now) =>
        failures >= 3 && now - lastSuccess >= Silence && now - lastTry >= Retry;

    public static bool Same(string a, string b) =>
        string.Equals(a.TrimEnd('/'), b.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);

    public static bool Same(IReadOnlyList<FailoverServer> a, IReadOnlyList<FailoverServer>? b) =>
        b is not null && a.Count == b.Count && a.Zip(b).All(p => Same(p.First.Url, p.Second.Url)
            && string.Equals(p.First.Thumbprint, p.Second.Thumbprint, StringComparison.OrdinalIgnoreCase));
}
