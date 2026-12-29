using ServerGuard.Core.Join;
using ServerGuard.Infrastructure.Join;

namespace ServerGuard.Software;

/// <summary>The Software catalog as the source of the reset kit's installers (AnyDesk, ZeroTier).</summary>
public sealed class SoftwareResetKitPackages(Func<IReadOnlyList<SoftwarePackage>> packages) : IResetKitPackages
{
    public SoftwareResetKitPackages(SoftwareCatalog catalog) : this(catalog.Packages) { }

    public ResetKitInstaller? Find(Guid packageId, string role) =>
        packages().FirstOrDefault(p => p.Id == packageId && p.Ready) is { } p
            ? new ResetKitInstaller(role, p.Id, p.FileName, p.Sha256, p.Kind, p.InstallArgs)
            : null;
}
