using System.Runtime.Versioning;
using System.Security.Cryptography;
using ServerGuard.Core.Crypto;

namespace ServerGuard.Infrastructure.Crypto;

/// <summary>
/// Wraps the vault master key with Windows DPAPI (LocalMachine scope).
/// The vault file itself must be ACL'd to the ServerGuard service account (gMSA) + SYSTEM only.
/// If this machine is lost, the offline Recovery Key is the only way back — by design.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiMachineKeyProtector : IMachineKeyProtector
{
    private static readonly byte[] Entropy = "ServerGuard.Vault.v1"u8.ToArray();

    public byte[] Protect(byte[] data) => ProtectedData.Protect(data, Entropy, DataProtectionScope.LocalMachine);

    public byte[] Unprotect(byte[] data) => ProtectedData.Unprotect(data, Entropy, DataProtectionScope.LocalMachine);

    /// <summary>DPAPI blobs start with version 1 and the DPAPI provider GUID {df9d8cd0-1501-11d1-8c7a-00c04fc297eb}.</summary>
    private static readonly byte[] Header = [0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97, 0xEB];

    public bool MayBeProtected(ReadOnlySpan<byte> data) => data.StartsWith(Header);
}
