using System.Collections.Concurrent;
using ServerGuard.Core.Auditing;

namespace ServerGuard.Api.Operations;

public enum OperationStatus { Running, Succeeded, Failed }

/// <summary>A long-running server operation (AD DS role install, forest promotion...). Progress is polled by the UI.</summary>
public sealed class Operation(string kind, string actor, string? target)
{
    private readonly List<string> _log = [];

    public Guid Id { get; } = Guid.NewGuid();
    public string Kind { get; } = kind;
    public string Actor { get; } = actor;
    public string? Target { get; } = target;
    public DateTimeOffset StartedUtc { get; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? FinishedUtc { get; internal set; }
    public OperationStatus Status { get; internal set; } = OperationStatus.Running;
    public bool RebootRequired { get; set; }

    public void Log(string line)
    {
        lock (_log) _log.Add($"[{DateTimeOffset.Now:HH:mm:ss}] {line}");
    }

    public object Snapshot()
    {
        lock (_log)
            return new { Id, Kind, Actor, Target, StartedUtc, FinishedUtc, Status = Status.ToString().ToLowerInvariant(), RebootRequired, Log = _log.ToArray() };
    }
}

public sealed class OperationTracker(IAuditLog audit, ILogger<OperationTracker> logger)
{
    private readonly ConcurrentDictionary<Guid, Operation> _ops = new();
    private readonly Lock _gate = new();

    public Operation? Get(Guid id) => _ops.GetValueOrDefault(id);

    public IReadOnlyList<Operation> Recent() => [.. _ops.Values.OrderByDescending(o => o.StartedUtc).Take(20)];

    /// <summary>Starts work in the background. Only one operation runs at a time (they all change the server role).</summary>
    public Operation Start(string kind, string actor, string? ip, string? target, Func<Operation, CancellationToken, Task<bool>> work)
    {
        Operation op;
        lock (_gate)
        {
            var running = _ops.Values.FirstOrDefault(o => o.Status == OperationStatus.Running);
            if (running is not null)
                throw new InvalidOperationException($"Another operation is still running ({running.Kind}).");
            op = new Operation(kind, actor, target);
            _ops[op.Id] = op;
        }

        _ = Task.Run(async () =>
        {
            var ok = false;
            try
            {
                op.Log($"Started by {actor}");
                ok = await work(op, CancellationToken.None);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Operation {Kind} failed", kind);
                op.Log("ERROR: " + ex.Message);
            }
            op.Status = ok ? OperationStatus.Succeeded : OperationStatus.Failed;
            op.FinishedUtc = DateTimeOffset.UtcNow;
            op.Log(ok ? "Completed successfully." : "Failed.");
            await audit.AppendAsync(new AuditEvent(actor, kind, target, $"operation {op.Id}", ok, ip));
        });
        return op;
    }
}
