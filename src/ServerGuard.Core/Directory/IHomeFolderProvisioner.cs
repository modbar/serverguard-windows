namespace ServerGuard.Core.Directory;

/// <summary>Creates a private home folder for a user who was just created, when IT turned that on.</summary>
public interface IHomeFolderProvisioner
{
    /// <summary>
    /// Null when auto-create is off; otherwise one line starting with "ok:" or "failed:".
    /// Never throws (except on cancellation): a home folder problem must not fail creating the user.
    /// </summary>
    Task<string?> ProvisionNewUserAsync(string sam, CancellationToken ct = default);
}
