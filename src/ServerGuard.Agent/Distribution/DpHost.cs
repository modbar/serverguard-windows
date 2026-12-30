using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ServerGuard.Core.Distribution;

namespace ServerGuard.Agent.Distribution;

/// <summary>Windows side of the distribution point: self-signed certificate (clients pin its thumbprint), http.sys binding,
/// one inbound firewall rule limited to the branch's subnets, the folder for SYSTEM and Administrators only.</summary>
[SupportedOSPlatform("windows")]
public sealed class DpHost : IDpHost
{
    /// <summary>Fixed application id for the http.sys certificate binding.</summary>
    public const string AppId = "{6f3c2b8e-5d1a-4c7e-9b2f-8a4d6e1c3b70}";
    public const string RuleName = "ServerGuard-DP";
    private static string Subject => $"CN=ServerGuard DP {Environment.MachineName}";
    private DpServer? _server;

    public static string[] BindArgs(int port, string thumbprint) =>
        ["http", "add", "sslcert", $"ipport=0.0.0.0:{port}", $"certhash={thumbprint}", $"appid={AppId}"];

    public static string[] UnbindArgs(int port) => ["http", "delete", "sslcert", $"ipport=0.0.0.0:{port}"];

    public static string[] FirewallArgs(int port, IReadOnlyList<string> subnets) =>
        ["advfirewall", "firewall", "add", "rule", $"name={RuleName}", "dir=in", "action=allow", "protocol=TCP", $"localport={port}",
         $"remoteip={string.Join(',', subnets)}"];

    public static string[] FirewallDeleteArgs() => ["advfirewall", "firewall", "delete", "rule", $"name={RuleName}"];

    private static string Netsh => Path.Combine(Environment.SystemDirectory, "netsh.exe");

    public string EnsureCertificate()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        var existing = store.Certificates.Find(X509FindType.FindBySubjectDistinguishedName, Subject, false).OfType<X509Certificate2>()
            .Where(c => c.HasPrivateKey && c.NotAfter > DateTime.Now.AddDays(30)).OrderByDescending(c => c.NotAfter).FirstOrDefault();
        if (existing is not null) return existing.Thumbprint;
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest(Subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var made = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddYears(5));
        using var cert = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), null,
            X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
        store.Add(cert);
        return cert.Thumbprint;
    }

    public async Task<string?> ApplyAsync(int port, IReadOnlyList<string> subnets, string thumbprint, string folder, CancellationToken ct)
    {
        await Probes.RunAsync(Netsh, UnbindArgs(port), TimeSpan.FromMinutes(1), ct);
        var (bound, bindOut) = await Probes.RunAsync(Netsh, BindArgs(port, thumbprint), TimeSpan.FromMinutes(1), ct);
        if (!bound) return $"Could not bind the certificate to port {port}: {bindOut.Trim()}";
        await Probes.RunAsync(Netsh, FirewallDeleteArgs(), TimeSpan.FromMinutes(1), ct);
        var (opened, fwOut) = await Probes.RunAsync(Netsh, FirewallArgs(port, subnets), TimeSpan.FromMinutes(1), ct);
        if (!opened) return $"Could not open port {port} in the firewall: {fwOut.Trim()}";
        Directory.CreateDirectory(folder);
        var (aclOk, acl) = await Probes.RunAsync("icacls.exe", [folder, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
            TimeSpan.FromMinutes(1), ct);
        return aclOk ? null : $"Could not protect {folder}: {acl.Trim()}";
    }

    public async Task RemoveAsync(int port, string? folder, CancellationToken ct)
    {
        await Probes.RunAsync(Netsh, UnbindArgs(port), TimeSpan.FromMinutes(1), ct);
        await Probes.RunAsync(Netsh, FirewallDeleteArgs(), TimeSpan.FromMinutes(1), ct);
        if (folder is null) return;
        try { if (Directory.Exists(folder)) Directory.Delete(folder, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        foreach (var c in store.Certificates.Find(X509FindType.FindBySubjectDistinguishedName, Subject, false)) store.Remove(c);
    }

    public void StartServer(string prefix, DpStore store, Func<DpAgentSettings?> settings, Func<Core.Backup.BranchBackupStore?> backup)
    {
        if (_server?.IsRunning == true && _server.Prefix == prefix) return;
        _server?.Dispose();
        _server = new DpServer(settings, store, TimeProvider.System, backup: backup);
        _server.Start(prefix);
    }

    public void StopServer()
    {
        _server?.Dispose();
        _server = null;
    }

    public long FreeBytes(string folder) => new DriveInfo(Path.GetPathRoot(folder)!).AvailableFreeSpace;
}
