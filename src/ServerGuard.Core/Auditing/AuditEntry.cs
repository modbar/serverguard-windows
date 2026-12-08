using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ServerGuard.Core.Auditing;

/// <summary>
/// One audit record. Records form a hash chain: each Hash covers its own fields plus the previous Hash,
/// so deleting, reordering or editing any past record breaks verification from that point onward.
/// </summary>
public sealed record AuditEntry
{
    public required long Sequence { get; init; }
    public required DateTimeOffset TimestampUtc { get; init; }
    public required string Actor { get; init; }
    public required string Action { get; init; }
    public string? Target { get; init; }
    public string? Details { get; init; }
    public required bool Success { get; init; }
    public string? SourceIp { get; init; }
    public required string PreviousHash { get; init; }
    public string Hash { get; init; } = string.Empty;

    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    public string ComputeHash()
    {
        var canonical = JsonSerializer.Serialize(new object?[]
        {
            Sequence, TimestampUtc.ToUniversalTime().ToString("O"), Actor, Action, Target, Details, Success, SourceIp, PreviousHash,
        });
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    public AuditEntry Seal() => this with { Hash = ComputeHash() };
}

public sealed record AuditEvent(string Actor, string Action, string? Target, string? Details, bool Success, string? SourceIp = null);

public sealed record ChainVerification(bool IsValid, long? BrokenAtSequence, string? Reason);

public static class AuditChain
{
    public static AuditEntry Next(AuditEntry? previous, AuditEvent evt, DateTimeOffset now) => new AuditEntry
    {
        Sequence = (previous?.Sequence ?? 0) + 1,
        TimestampUtc = now,
        Actor = evt.Actor,
        Action = evt.Action,
        Target = evt.Target,
        Details = evt.Details,
        Success = evt.Success,
        SourceIp = evt.SourceIp,
        PreviousHash = previous?.Hash ?? AuditEntry.GenesisHash,
    }.Seal();

    public static ChainVerification Verify(IEnumerable<AuditEntry> entries)
    {
        AuditEntry? prev = null;
        foreach (var e in entries)
        {
            var expectedSeq = (prev?.Sequence ?? 0) + 1;
            if (e.Sequence != expectedSeq)
                return new(false, e.Sequence, $"Sequence gap: expected {expectedSeq}.");
            if (e.PreviousHash != (prev?.Hash ?? AuditEntry.GenesisHash))
                return new(false, e.Sequence, "Previous-hash link broken.");
            if (e.Hash != e.ComputeHash())
                return new(false, e.Sequence, "Record content was modified.");
            prev = e;
        }
        return new(true, null, null);
    }
}

public interface IAuditLog
{
    Task<AuditEntry> AppendAsync(AuditEvent evt, CancellationToken ct = default);
    Task<IReadOnlyList<AuditEntry>> ReadAsync(long fromSequence = 1, int take = 500, CancellationToken ct = default);
    Task<ChainVerification> VerifyAsync(CancellationToken ct = default);
}
