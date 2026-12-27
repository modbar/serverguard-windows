using ServerGuard.Core.Auditing;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Infrastructure.Auditing;

/// <summary>Shows every audit entry in the dashboard's live stream (visible to people who may read the audit log).</summary>
public sealed class LiveAuditLog(IAuditLog inner, LiveFeed feed) : IAuditLog
{
    public async Task<AuditEntry> AppendAsync(AuditEvent evt, CancellationToken ct = default)
    {
        var entry = await inner.AppendAsync(evt, ct);
        feed.Publish(LiveEvents.FromAudit(evt));
        return entry;
    }

    public Task<IReadOnlyList<AuditEntry>> ReadAsync(long fromSequence = 1, int take = 500, CancellationToken ct = default) => inner.ReadAsync(fromSequence, take, ct);

    public Task<ChainVerification> VerifyAsync(CancellationToken ct = default) => inner.VerifyAsync(ct);
}
