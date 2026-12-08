using ServerGuard.Core.Auditing;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Infrastructure.Auditing;

/// <summary>Writes to the tamper-evident audit log (database), then forwards a copy to syslog (Sophos / SIEM) when enabled.</summary>
public sealed class ForwardingAuditLog(IAuditLog inner, Notifier notifier) : IAuditLog
{
    public async Task<AuditEntry> AppendAsync(AuditEvent evt, CancellationToken ct = default)
    {
        var entry = await inner.AppendAsync(evt, ct);
        _ = notifier.ForwardAuditAsync($"audit #{entry.Sequence} {(evt.Success ? "OK" : "FAILED")} {evt.Actor} {evt.Action} {evt.Target} {evt.Details} ip={evt.SourceIp}");
        return entry;
    }

    public Task<IReadOnlyList<AuditEntry>> ReadAsync(long fromSequence = 1, int take = 500, CancellationToken ct = default) => inner.ReadAsync(fromSequence, take, ct);

    public Task<ChainVerification> VerifyAsync(CancellationToken ct = default) => inner.VerifyAsync(ct);
}
