using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Agents;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Agents;

/// <param name="DeliveredUtc">When the agent picked the command up (null = stored by an older server).</param>
public sealed record CommandLog(AgentCommand Command, CommandResult? Result, DateTimeOffset? DeliveredUtc = null);

/// <summary>Where a command is: waiting (queued), received (the agent has it), done, failed, no-reply (received long ago, no result).</summary>
public static class CommandStatus
{
    public const string Waiting = "waiting";
    public const string Received = "received";
    public const string Done = "done";
    public const string Failed = "failed";
    public const string NoReply = "no-reply";

    /// <summary>The longest command (Defender signature update) may take 15 minutes.</summary>
    public static readonly TimeSpan ReplyWindow = TimeSpan.FromMinutes(20);

    /// <summary>The system file repair (DISM + sfc) runs in the background for up to 2.5 hours.</summary>
    public static readonly TimeSpan LongReplyWindow = TimeSpan.FromHours(3);

    public static TimeSpan WindowFor(string type) => type == AgentCommandTypes.RepairSystem ? LongReplyWindow : ReplyWindow;

    public static string Of(CommandLog log, DateTimeOffset now) => log.Result is { } r
        ? r.Success ? Done : Failed
        : now - (log.DeliveredUtc ?? log.Command.CreatedUtc) > WindowFor(log.Command.Type) ? NoReply : Received;
}

/// <summary>One command as the web shows it, newest first.</summary>
public sealed record CommandView(
    Guid Id, string Type, string? Argument, string? CreatedBy, DateTimeOffset CreatedUtc, DateTimeOffset? DeliveredUtc,
    DateTimeOffset? CompletedUtc, string Status, string? Output);

public sealed class AgentRecord
{
    public Guid Id { get; set; }
    public string MachineName { get; set; } = "";
    public string? Domain { get; set; }
    public string SecretHash { get; set; } = "";
    public DateTimeOffset EnrolledUtc { get; set; }
    public DateTimeOffset? LastSeenUtc { get; set; }
    public string? LastIp { get; set; }
    public AgentReport? Last { get; set; }
    public List<SoftwareItem> Software { get; set; } = [];
    public DateTimeOffset? SoftwareUpdatedUtc { get; set; }
    public HardwareInfo? Hardware { get; set; }
    public DateTimeOffset? HardwareUpdatedUtc { get; set; }
    public List<AgentCommand> Pending { get; set; } = [];
    public List<CommandLog> History { get; set; } = [];
    /// <summary>What the agent did on its own (lowered a program, cleaned temp files), oldest first, last 50.</summary>
    public List<PerformanceAction> Actions { get; set; } = [];
    /// <summary>The agent's last message before its service stopped; cleared by its next report.</summary>
    public AgentFarewell? Goodbye { get; set; }
    /// <summary>Alerts about this device are paused until then (the admin's own maintenance).</summary>
    public DateTimeOffset? QuietUntilUtc { get; set; }
    public string? QuietBy { get; set; }
    /// <summary>Which protections this device has had on, so turning one off is noticed (and one never on is not).</summary>
    public ProtectionMemory Protections { get; set; } = new();
}

public sealed record AgentFarewell(string Reason, DateTimeOffset At);

public sealed class ProtectionMemory
{
    public static readonly IReadOnlyList<string> Profiles = ["Domain", "Private", "Public"];
    public List<string> FirewallOn { get; set; } = [];
    public bool AntivirusOn { get; set; }
    public bool TamperOn { get; set; }

    /// <summary>Remembers what is on in this report. Caller holds the agent lock.</summary>
    public void Update(AgentReport r)
    {
        if (r.FirewallOff is { } off)
            foreach (var p in Profiles)
                if (!off.Contains(p, StringComparer.OrdinalIgnoreCase) && !FirewallOn.Contains(p)) FirewallOn.Add(p);
        if (r.Defender is { } d)
        {
            AntivirusOn |= d.AntivirusEnabled;
            TamperOn |= d.TamperProtected;
        }
    }
}

public sealed record MetricPoint(DateTimeOffset At, double Cpu, double MemoryPercent);

public sealed record AgentSummary(
    Guid Id, string MachineName, string? Domain, bool Online, DateTimeOffset? LastSeenUtc, string? LastIp, string? Os, string? AgentVersion,
    double? CpuPercent, double? MemoryPercent, double? WorstDiskPercent, IReadOnlyList<string> LoggedOnUsers, DefenderStatus? Defender,
    DateTimeOffset? LastUpdateInstalled, bool RebootPending, int PendingCommands, CommandView? LastCommand = null, IsolationState? Isolation = null,
    DateTimeOffset? QuietUntilUtc = null, string? QuietBy = null);

/// <summary>
/// Enrolled agents. Kept in memory (200+ agents report every minute) and flushed to agents.json periodically;
/// per-agent CPU/memory history (24 h) is memory-only.
/// </summary>
public sealed class AgentRegistry(SecretBox secrets, TimeProvider clock, ILogger<AgentRegistry> logger)
{
    public static readonly TimeSpan OnlineWindow = TimeSpan.FromMinutes(5);
    public const int IntervalSeconds = 60;

    private sealed class SettingsDoc { public string? ProtectedKey { get; set; } }

    /// <summary>Set by the standby module: where agents go when this server stops answering, or that it was replaced.</summary>
    public (IReadOnlyList<FailoverServer>? Failover, FailoverServer? MoveTo) Routing { get; set; }

    /// <summary>Set by the time module: the time zone agents enforce (null = leave computers alone).</summary>
    public string? TimeZoneId { get; set; }

    private readonly string _file = JsonFile.PathOf("agents", "agents.json");
    private readonly string _settingsFile = JsonFile.PathOf("agents", "enrollment.json");
    private readonly string _performanceFile = JsonFile.PathOf("agents", "performance.json");
    private PerformancePolicy? _performance;
    private readonly ConcurrentDictionary<Guid, AgentRecord> _agents = new(
        (JsonFile.Load<List<AgentRecord>>(JsonFile.PathOf("agents", "agents.json")) ?? []).ToDictionary(a => a.Id));
    private readonly ConcurrentDictionary<Guid, Queue<MetricPoint>> _history = new();
    private readonly Lock _gate = new();
    private volatile bool _dirty;

    // ---------------- enrollment key ----------------

    public string EnrollmentKey()
    {
        lock (_gate)
        {
            var doc = JsonFile.Load<SettingsDoc>(_settingsFile) ?? new SettingsDoc();
            var key = secrets.Unprotect(doc.ProtectedKey);
            if (key is not null) return key;
            return RotateEnrollmentKeyLocked();
        }
    }

    public string RotateEnrollmentKey()
    {
        lock (_gate) return RotateEnrollmentKeyLocked();
    }

    private string RotateEnrollmentKeyLocked()
    {
        var key = Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
        key = string.Join('-', key.Chunk(6).Select(c => new string(c)));
        JsonFile.Save(_settingsFile, new SettingsDoc { ProtectedKey = secrets.Protect(key) });
        return key;
    }

    public EnrollResponse? Enroll(EnrollRequest req, string? ip)
    {
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(Normalize(req.EnrollmentKey)), Encoding.UTF8.GetBytes(Normalize(EnrollmentKey()))))
            return null;
        var name = (req.MachineName ?? "").Trim();
        if (name.Length is 0 or > 64) return null;

        var secret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        // Re-enrolling the same computer replaces its old identity (e.g. after reinstall).
        foreach (var old in _agents.Values.Where(a => a.MachineName.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList())
            _agents.TryRemove(old.Id, out _);
        var record = new AgentRecord
        {
            Id = Guid.NewGuid(), MachineName = name, Domain = req.Domain, SecretHash = Hash(secret), EnrolledUtc = clock.GetUtcNow(), LastIp = ip,
        };
        _agents[record.Id] = record;
        Flush();
        logger.LogInformation("Agent enrolled: {Machine} ({Id}) from {Ip}", name, record.Id, ip);
        return new EnrollResponse(record.Id, secret, IntervalSeconds);
    }

    private static string Normalize(string? key) => (key ?? "").Trim().ToUpperInvariant();

    public AgentRecord? Authenticate(Guid id, string? secret)
    {
        if (secret is null || !_agents.TryGetValue(id, out var a)) return null;
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Hash(secret)), Encoding.ASCII.GetBytes(a.SecretHash)) ? a : null;
    }

    private static string Hash(string secret) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));

    // ---------------- reports & commands ----------------

    public ReportResponse Accept(AgentRecord agent, AgentReport report, string? ip)
    {
        var now = clock.GetUtcNow();
        lock (agent)
        {
            agent.LastSeenUtc = now;
            agent.LastIp = ip;
            agent.MachineName = string.IsNullOrWhiteSpace(report.MachineName) ? agent.MachineName : report.MachineName;
            agent.Domain = report.Domain;
            if (report.Software is { } sw)
            {
                agent.Software = [.. sw.Take(2000)];
                agent.SoftwareUpdatedUtc = now;
            }
            if (report.Hardware is { } hw)
            {
                agent.Hardware = hw;
                agent.HardwareUpdatedUtc = now;
            }
            agent.Goodbye = null;
            agent.Protections.Update(report);
            agent.Last = report with { Software = null, Hardware = null, Results = [], Activity = null, PerformanceActions = null };
            if (report.PerformanceActions is { Count: > 0 } done)
            {
                agent.Actions.AddRange(done.TakeLast(50));
                if (agent.Actions.Count > 50) agent.Actions.RemoveRange(0, agent.Actions.Count - 50);
                _dirty = true;
            }
            Record(agent, report.Results);
            var commands = agent.Pending.ToList();
            agent.Pending.Clear();
            agent.History.AddRange(commands.Select(c => new CommandLog(c, null, now)));
            if (agent.History.Count > 50) agent.History.RemoveRange(0, agent.History.Count - 50);

            var q = _history.GetOrAdd(agent.Id, _ => new Queue<MetricPoint>());
            lock (q)
            {
                q.Enqueue(new MetricPoint(now, report.CpuPercent,
                    report.MemoryTotalBytes > 0 ? Math.Round(100.0 * report.MemoryUsedBytes / report.MemoryTotalBytes, 1) : 0));
                while (q.Count > 1440) q.Dequeue();
            }
            _dirty = true;
            if (commands.Count > 0) Flush();
            var (failover, moveTo) = Routing;
            return new ReportResponse(commands, IntervalSeconds, Failover: failover, MoveTo: moveTo, TimeZoneId: TimeZoneId, Performance: Performance());
        }
    }

    /// <summary>The agent says its service is stopping (shutdown, or stopped while Windows runs).</summary>
    public void Goodbye(AgentRecord agent, string reason)
    {
        if (!GoodbyeReasons.Valid(reason)) throw new ArgumentException("Unknown reason.", nameof(reason));
        // Only the first goodbye after a report counts: a later one must not push the shutdown hour forward.
        lock (agent) agent.Goodbye ??= new AgentFarewell(reason, clock.GetUtcNow());
        _dirty = true; // flushed within a minute (200 PCs shut down at once at 17:00)
    }

    /// <summary>Pauses this device's alerts for 15 to 480 minutes; 0 ends the pause. False when there is no such agent.</summary>
    public bool SetQuiet(Guid id, int minutes, string user)
    {
        if (minutes != 0 && minutes is < 15 or > 480) throw new ArgumentOutOfRangeException(nameof(minutes), "Pause alerts for 15 to 480 minutes.");
        if (!_agents.TryGetValue(id, out var agent)) return false;
        lock (agent)
        {
            agent.QuietUntilUtc = minutes == 0 ? null : clock.GetUtcNow().AddMinutes(minutes);
            agent.QuietBy = minutes == 0 ? null : user;
        }
        Flush();
        return true;
    }

    /// <summary>An admin accepted that a protection is off on purpose: forget it was on (kind: fw, av or tamper).</summary>
    public void ForgetProtection(Guid id, string kind)
    {
        if (!_agents.TryGetValue(id, out var agent)) return;
        lock (agent)
        {
            var p = agent.Protections;
            if (kind == "fw") p.FirewallOn = p.FirewallOn.Except(agent.Last?.FirewallOff ?? [], StringComparer.OrdinalIgnoreCase).ToList();
            else if (kind == "av") p.AntivirusOn = false;
            else if (kind == "tamper") p.TamperOn = false;
        }
        Flush();
    }

    /// <summary>Results the agent sends straight after running a command (instead of waiting for its next report).</summary>
    public int AcceptResults(AgentRecord agent, IEnumerable<CommandResult> results)
    {
        int n;
        lock (agent)
        {
            agent.LastSeenUtc = clock.GetUtcNow();
            n = Record(agent, results.Take(50));
        }
        if (n > 0) Flush();
        return n;
    }

    /// <summary>Stores results for commands this agent was given; the first result for a command wins. Caller holds the agent lock.</summary>
    private static int Record(AgentRecord agent, IEnumerable<CommandResult> results)
    {
        var n = 0;
        foreach (var result in results)
        {
            var i = agent.History.FindIndex(h => h.Command.Id == result.CommandId);
            if (i < 0 || agent.History[i].Result is not null) continue;
            var output = result.Output ?? "";
            agent.History[i] = agent.History[i] with { Result = result with { Output = output.Length > 2000 ? output[..2000] : output } };
            n++;
        }
        return n;
    }

    /// <summary>Waiting commands first, then the history, newest first.</summary>
    public IReadOnlyList<CommandView> Commands(AgentRecord a)
    {
        var now = clock.GetUtcNow();
        lock (a)
            return [.. a.Pending.AsEnumerable().Reverse().Select(c => new CommandView(c.Id, c.Type, c.Argument, c.CreatedBy, c.CreatedUtc, null, null, CommandStatus.Waiting, null)),
                .. a.History.AsEnumerable().Reverse().Select(h => View(h, now))];
    }

    private static CommandView View(CommandLog h, DateTimeOffset now) => new(h.Command.Id, h.Command.Type, h.Command.Argument, h.Command.CreatedBy,
        h.Command.CreatedUtc, h.DeliveredUtc, h.Result?.CompletedUtc, CommandStatus.Of(h, now), h.Result?.Output);

    /// <param name="fromResetJob">Only ResetJoinService queues reset-and-join / retry-join (MCP, the API's command list and others may not).</param>
    public AgentCommand Queue(Guid id, string type, string? argument, string actor, bool fromResetJob = false)
    {
        if (!AgentCommandTypes.All.Contains(type)) throw new ArgumentException($"Unknown command '{type}'.");
        if (!fromResetJob && !ServerGuard.Core.Join.ResetJoinRules.AllowedOnGenericEndpoint(type))
            throw new ArgumentException("Use Reset and join on the device page.");
        if (type == AgentCommandTypes.CloseProgram && !CloseProgramArgument.TryParse(argument, out _, out _))
            throw new ArgumentException("Choose the program to close.");
        if (!_agents.TryGetValue(id, out var agent)) throw new KeyNotFoundException("Agent not found.");
        if (!AgentFeatures.Supports(agent.Last?.AgentVersion, type))
            throw new ArgumentException($"Update the agent on this device first (needs {AgentFeatures.MinimumFor(type)} or later).");
        if (type == AgentCommandTypes.Isolate && IsolationAllowList.Decode(argument).Count == 0)
            throw new ArgumentException("No ServerGuard server address to keep reachable.");
        var max = type == AgentCommandTypes.Isolate ? 4000 : 250; // the allow list can be long
        var cmd = new AgentCommand(Guid.NewGuid(), type, argument?.Trim() is { Length: > 0 } a ? a[..Math.Min(max, a.Length)] : null, clock.GetUtcNow(), actor);
        lock (agent) agent.Pending.Add(cmd);
        Flush();
        return cmd;
    }

    /// <summary>The automatic actions of one agent, newest first.</summary>
    public IReadOnlyList<PerformanceAction> Actions(AgentRecord a)
    {
        lock (a) return [.. a.Actions.AsEnumerable().Reverse()];
    }

    // ---------------- performance policy ----------------

    /// <summary>What agents may do on their own about slow computers (defaults until an admin saves it).</summary>
    public PerformancePolicy Performance()
    {
        lock (_gate) return _performance ??= (JsonFile.Load<PerformancePolicy>(_performanceFile) ?? new PerformancePolicy()).Normalized();
    }

    public PerformancePolicy SavePerformance(PerformancePolicy policy)
    {
        var p = policy.Normalized();
        lock (_gate)
        {
            JsonFile.Save(_performanceFile, p);
            _performance = p;
        }
        return p;
    }

    public bool Remove(Guid id)
    {
        var ok = _agents.TryRemove(id, out _);
        _history.TryRemove(id, out _);
        if (ok) Flush();
        return ok;
    }

    public AgentRecord? Get(Guid id) => _agents.GetValueOrDefault(id);

    public IReadOnlyList<MetricPoint> History(Guid id)
    {
        if (!_history.TryGetValue(id, out var q)) return [];
        lock (q) return [.. q];
    }

    public bool IsOnline(AgentRecord a) => a.LastSeenUtc is { } s && clock.GetUtcNow() - s < OnlineWindow;

    public IReadOnlyList<AgentSummary> List() => _agents.Values.Select(Summarize)
        .OrderBy(a => a.MachineName, StringComparer.OrdinalIgnoreCase).ToList();

    public AgentSummary Summarize(AgentRecord a)
    {
        var r = a.Last;
        return new AgentSummary(a.Id, a.MachineName, a.Domain, IsOnline(a), a.LastSeenUtc, a.LastIp, r is null ? null : $"{r.Os} {r.OsBuild}".Trim(),
            r?.AgentVersion, r?.CpuPercent,
            r is { MemoryTotalBytes: > 0 } ? Math.Round(100.0 * r.MemoryUsedBytes / r.MemoryTotalBytes, 1) : null,
            r?.Disks.Where(d => d.TotalBytes > 0).Select(d => Math.Round(100.0 * (d.TotalBytes - d.FreeBytes) / d.TotalBytes, 1)).DefaultIfEmpty().Max(),
            r?.LoggedOnUsers ?? [], r?.Defender, r?.LastUpdateInstalled, r?.RebootPending ?? false, a.Pending.Count, LastCommand(a), r?.Isolation,
            a.QuietUntilUtc > clock.GetUtcNow() ? a.QuietUntilUtc : null, a.QuietUntilUtc > clock.GetUtcNow() ? a.QuietBy : null);
    }

    private CommandView? LastCommand(AgentRecord a)
    {
        lock (a)
        {
            if (a.Pending.Count > 0)
            {
                var c = a.Pending[^1];
                return new CommandView(c.Id, c.Type, c.Argument, c.CreatedBy, c.CreatedUtc, null, null, CommandStatus.Waiting, null);
            }
            return a.History.Count > 0 ? View(a.History[^1], clock.GetUtcNow()) : null;
        }
    }

    /// <summary>Persists the registry if anything changed (called on a timer and on shutdown).</summary>
    public void FlushIfDirty()
    {
        if (_dirty) Flush();
    }

    private void Flush()
    {
        lock (_gate)
        {
            _dirty = false;
            try { JsonFile.Save(_file, _agents.Values.ToList()); }
            catch (IOException ex) { logger.LogWarning(ex, "Could not save agents.json"); _dirty = true; }
        }
    }
}
