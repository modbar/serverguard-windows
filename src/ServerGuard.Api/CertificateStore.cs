using System.Security.Cryptography.X509Certificates;

namespace ServerGuard.Api;

internal static class CertificateStore
{
    public static X509Certificate2 LoadFromLocalMachine(string thumbprint)
    {
        var clean = thumbprint.Replace(" ", "").Trim();
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, clean, validOnly: false);
        if (found.Count == 0)
            throw new InvalidOperationException($"HTTPS certificate {clean} was not found in LocalMachine\\My.");
        var cert = found[0];
        if (!cert.HasPrivateKey)
            throw new InvalidOperationException($"HTTPS certificate {clean} has no private key.");
        return cert;
    }
}
