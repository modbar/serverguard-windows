namespace ServerGuard.Core.Security;

public sealed record MfaRecord(string User, byte[] Secret, bool Confirmed, DateTimeOffset CreatedUtc);

/// <summary>Stores per-admin TOTP secrets (encrypted at rest).</summary>
public interface IMfaStore
{
    Task<MfaRecord?> GetAsync(string user, CancellationToken ct = default);
    Task SaveAsync(MfaRecord record, CancellationToken ct = default);
    Task DeleteAsync(string user, CancellationToken ct = default);
}
