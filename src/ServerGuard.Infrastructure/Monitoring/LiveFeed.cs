using System.Net;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;

namespace ServerGuard.Infrastructure.Monitoring;

public static class LiveKinds
{
    public const string Security = "security";
    public const string Account = "account";
    public const string Device = "device";
    public const string Admin = "admin";
    /// <summary>Things ServerGuard did by itself (auto-block, schedules), from the audit log.</summary>
    public const string System = "system";
}

public static class LiveSeverity
{
    public const string Info = "info";
    public const string Warning = "warning";
    public const string Critical = "critical";
}

/// <summary>One line of the dashboard's live stream.</summary>
/// <param name="Ip">An address the viewer may block (attacker side), never an admin's own address.</param>
/// <param name="AgentId">The device with an agent this is about (scan, remove threats, isolate).</param>
/// <param name="Link">ServerGuard page with the details.</param>
public sealed record LiveEvent(
    string Kind, string Severity, string Title, string? Detail = null, string? Device = null, string? User = null,
    string? Ip = null, Guid? AgentId = null, string? Link = null)
{
    public long Seq { get; init; }
    /// <summary>This run of the service: a stream id from before a restart is not resumed (see <see cref="LiveFeed.ResumeFrom"/>).</summary>
    public string Epoch { get; init; } = "";
    /// <summary>The Server-Sent Events id: epoch and sequence.</summary>
    public string Id => $"{Epoch}:{Seq}";
    public DateTimeOffset At { get; init; }
    public string? Branch { get; init; }
    /// <summary>Who may see it: the policy of the page it comes from.</summary>
    public string Policy { get; init; } = Policies.ViewDashboard;
}

/// <summary>
/// The newest events in memory (a ring), for the live stream. Publishing never waits on viewers: each viewer reads at its own
/// pace with <see cref="After"/> and sleeps in <see cref="WaitAsync"/>.
/// </summary>
public sealed class LiveFeed(TimeProvider clock, int capacity = 2000)
{
    private readonly Lock _gate = new();
    private readonly Queue<LiveEvent> _ring = new();
    private long _seq;
    private TaskCompletionSource _signal = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Changes each time the service starts, so a browser resuming with an old id gets a fresh start instead of silence.</summary>
    public string Epoch { get; } = Guid.NewGuid().ToString("N")[..8];

    /// <summary>The sequence to resume after, or -1 for a fresh start (no id, another run of the service, or an id from the future).</summary>
    public long ResumeFrom(string? lastEventId)
    {
        if (lastEventId is null) return -1;
        var i = lastEventId.LastIndexOf(':');
        if (i <= 0 || lastEventId[..i] != Epoch || !long.TryParse(lastEventId[(i + 1)..], out var seq) || seq < 0) return -1;
        return seq > LastSeq ? -1 : seq;
    }

    /// <summary>The branch a device belongs to (set by the API from the branch list); null = none.</summary>
    public Func<string, string?>? BranchOf { get; set; }

    public long LastSeq
    {
        get { lock (_gate) return _seq; }
    }

    public LiveEvent Publish(LiveEvent e)
    {
        string? branch = null;
        if (e.Branch is null && e.Device is { Length: > 0 } d)
        {
            try { branch = BranchOf?.Invoke(d); }
            catch (InvalidOperationException) { }
        }
        TaskCompletionSource wake;
        LiveEvent stored;
        lock (_gate)
        {
            stored = e with { Seq = ++_seq, Epoch = Epoch, At = clock.GetUtcNow(), Branch = e.Branch ?? branch };
            _ring.Enqueue(stored);
            while (_ring.Count > capacity) _ring.Dequeue();
            wake = _signal;
            _signal = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        wake.TrySetResult();
        return stored;
    }

    public IReadOnlyList<LiveEvent> After(long seq)
    {
        lock (_gate) return [.. _ring.Where(e => e.Seq > seq)];
    }

    public IReadOnlyList<LiveEvent> Recent(TimeSpan span)
    {
        var from = clock.GetUtcNow() - span;
        lock (_gate) return [.. _ring.Where(e => e.At >= from)];
    }

    /// <summary>Completes when there is an event newer than <paramref name="after"/>.</summary>
    public Task WaitAsync(long after, CancellationToken ct)
    {
        Task t;
        lock (_gate)
        {
            if (_seq > after) return Task.CompletedTask;
            t = _signal.Task;
        }
        return t.WaitAsync(ct);
    }
}

/// <summary>Turns what ServerGuard sees into live events (pure: unit-tested).</summary>
public static class LiveEvents
{
    public static bool Visible(LiveEvent e, IReadOnlyCollection<string> allowedPolicies) => allowedPolicies.Contains(e.Policy);

    private static string? AsIp(string? s) =>
        s is { Length: > 0 } && IPAddress.TryParse(s, out var ip) && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) ? s : null;

    private static string Sev(Severity s) => s switch { Severity.Critical => LiveSeverity.Critical, Severity.Warning => LiveSeverity.Warning, _ => LiveSeverity.Info };

    /// <summary>Alert keys whose source address is an attacker (detections, honey accounts, decoy files): only these offer Block.</summary>
    private static readonly string[] AttackerKeys = ["det:", "honey:", "canary:"];

    public static LiveEvent FromAlert(Alert a, bool resolved)
    {
        Guid? agent = a.Key.StartsWith("defender-threat:", StringComparison.Ordinal) && Guid.TryParse(a.Key["defender-threat:".Length..], out var g) ? g : null;
        // A switch, the firewall or a backup job is not something to block or isolate: only attacker alerts carry an address,
        // and only device alerts carry a device.
        var ip = AttackerKeys.Any(k => a.Key.StartsWith(k, StringComparison.Ordinal)) ? AsIp(a.Source) : null;
        var device = agent is not null ? a.Source : null;
        var link = agent is not null ? "/devices" : a.Category == "security" ? "/security" : "/";
        return resolved
            ? new LiveEvent(LiveKinds.Security, LiveSeverity.Info, $"✅ Resolved: {a.Title}", null, device, Link: link)
            : new LiveEvent(LiveKinds.Security, Sev(a.Severity), a.Title, a.Detail, device, Ip: ip, AgentId: agent, Link: link);
    }

    public static LiveEvent FromAudit(AuditEvent evt)
    {
        var system = evt.Actor == "ServerGuard";
        return new LiveEvent(system ? LiveKinds.System : LiveKinds.Admin, evt.Success ? LiveSeverity.Info : LiveSeverity.Warning,
            $"{evt.Actor}: {evt.Action}{(evt.Target is { Length: > 0 } t ? " " + t : "")}", evt.Details, User: system ? null : evt.Actor, Link: "/audit")
        { Policy = Policies.ViewAudit };
    }

    private static string Who(string? s) => string.IsNullOrWhiteSpace(s) || s == "-" ? "?" : s;

    /// <summary>
    /// Account events from the domain controllers' Security log. Failed sign-ins are grouped per user and address, so a
    /// password-guessing burst is one line with a count. Service tickets and other noisy events are left out.
    /// </summary>
    /// <summary>More users than this from one address in one read is a password spray: one line for all of them.</summary>
    private const int SprayUsers = 5;

    /// <summary>More lockouts than this in one read become one line.</summary>
    private const int ManyLockouts = 5;

    public static IReadOnlyList<LiveEvent> FromSecEvents(IEnumerable<SecEvent> batch)
    {
        var list = batch.ToList();
        var outp = new List<LiveEvent>();
        foreach (var byIp in list.Where(e => e.EventId is 4625 or 4771).GroupBy(e => e.SourceIp ?? ""))
        {
            var users = byIp.GroupBy(e => (e.TargetUser ?? "").ToLowerInvariant()).ToList();
            var from = AsIp(byIp.Key) is { } addr ? " from " + addr : "";
            if (users.Count > SprayUsers)
            {
                outp.Add(new LiveEvent(LiveKinds.Account, LiveSeverity.Critical, $"{byIp.Count()} failed sign-ins for {users.Count} users{from} (password spray?)",
                    string.Join(", ", users.Take(10).Select(u => Who(u.First().TargetUser))) + (users.Count > 10 ? ", …" : ""), Link: "/security")
                { Policy = Policies.ViewAudit });
                continue;
            }
            foreach (var g in users)
            {
                var first = g.First();
                var n = g.Count();
                outp.Add(new LiveEvent(LiveKinds.Account, LiveSeverity.Warning, $"{n} failed sign-in{(n == 1 ? "" : "s")} for {Who(first.TargetUser)}{from}",
                    null, g.Select(e => e.Workstation).FirstOrDefault(w => !string.IsNullOrWhiteSpace(w) && w != "-"), first.TargetUser, Link: "/security")
                { Policy = Policies.ViewAudit });
            }
        }
        var lockouts = list.Where(e => e.EventId == 4740).ToList();
        if (lockouts.Count > ManyLockouts)
            outp.Add(new LiveEvent(LiveKinds.Account, LiveSeverity.Critical, $"{lockouts.Count} accounts locked out",
                string.Join(", ", lockouts.Take(10).Select(e => Who(e.TargetUser))) + (lockouts.Count > 10 ? ", …" : ""), Link: "/users")
            { Policy = Policies.ViewAudit });
        foreach (var e in list.Where(e => e.EventId != 4740 || lockouts.Count <= ManyLockouts))
        {
            var ev = e.EventId switch
            {
                4740 => new LiveEvent(LiveKinds.Account, LiveSeverity.Warning, $"Account {Who(e.TargetUser)} locked out",
                    e.Workstation is { Length: > 0 } w ? $"Caller: {w}" : null, User: e.TargetUser, Link: "/users"),
                4720 => new LiveEvent(LiveKinds.Account, LiveSeverity.Info, $"New user {Who(e.TargetUser)} created by {Who(e.SubjectUser)}", User: e.TargetUser, Link: "/users"),
                4728 or 4732 or 4756 => new LiveEvent(LiveKinds.Account, LiveSeverity.Warning,
                    $"{Who(e.TargetUser)} added to {Who(e.GroupName)} by {Who(e.SubjectUser)}", User: e.TargetUser, Link: "/groups"),
                1102 => new LiveEvent(LiveKinds.Account, LiveSeverity.Critical, $"Security event log cleared by {Who(e.SubjectUser)}", User: e.SubjectUser, Link: "/security"),
                _ => null,
            };
            if (ev is not null) outp.Add(ev with { Policy = Policies.ViewAudit });
        }
        return outp;
    }

    /// <summary>Devices that came online, went offline or appeared since the last look (null before = first look: nothing).</summary>
    public static IReadOnlyList<LiveEvent> DeviceChanges(IReadOnlyDictionary<string, bool>? before, IReadOnlyDictionary<string, bool> now)
    {
        if (before is null) return [];
        var outp = new List<LiveEvent>();
        foreach (var (device, online) in now)
        {
            if (!before.TryGetValue(device, out var was))
                outp.Add(new LiveEvent(LiveKinds.Device, LiveSeverity.Info, $"{device}: new device reporting", Device: device, Link: "/devices"));
            else if (was != online)
                outp.Add(online
                    ? new LiveEvent(LiveKinds.Device, LiveSeverity.Info, $"{device} came online", Device: device, Link: "/devices")
                    : new LiveEvent(LiveKinds.Device, LiveSeverity.Warning, $"{device} went offline", Device: device, Link: "/devices"));
        }
        return outp;
    }
}
