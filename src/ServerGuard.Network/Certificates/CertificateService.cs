using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Software;

namespace ServerGuard.Network.Certificates;

public sealed record EnterpriseCa(string Name, string? Host, string? Thumbprint, DateTimeOffset? Expires);

public sealed record WatchedCert(string Source, string Subject, string? Issuer, DateTimeOffset NotAfter, int DaysLeft, string? Thumbprint, string? Error = null);

public sealed record WifiProfile(string Ssid, string Method, string NpsServerName, string? CaThumbprint, bool Wpa3 = false);

public sealed record CertSettings(IReadOnlyList<string>? Endpoints = null, int WarnDays = 30, bool AutoEnrollDeployed = false, WifiProfile? Wifi = null, DateTimeOffset? WifiDeployedUtc = null);

public sealed record CertOverview(
    bool CaInstalledHere, IReadOnlyList<EnterpriseCa> Cas, CertSettings Settings, IReadOnlyList<WatchedCert> Certificates, Guid? GpoId, string? Error);

public sealed record AutoEnrollRequest(bool Computers, bool Users);

/// <summary>
/// AD Certificate Services: installs an Enterprise Root CA (optional), turns on certificate auto-enrollment for computers
/// and users (GPO), deploys a WPA2/WPA3-Enterprise (802.1X) Wi-Fi profile that signs in with the domain account (PEAP) or
/// the computer certificate (EAP-TLS) against NPS, and warns before any certificate expires: this server's certificates,
/// the CA itself, and any HTTPS endpoint you list (mail, firewall, NAS, web sites).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class CertificateService(IPowerShellExecutor ps, DomainService domain, GpoService gpo, AlertService alerts, ILogger<CertificateService> logger)
{
    public const string GpoName = "ServerGuard Certificates and Wi-Fi";
    private const string Ad = "ActiveDirectory";

    private sealed class State
    {
        public CertSettings Settings { get; set; } = new();
        public Guid? GpoId { get; set; }
        public List<WatchedCert> Last { get; set; } = [];
    }

    private readonly string _file = JsonFile.PathOf("network", "certificates.json");
    private State Load() => JsonFile.Load<State>(_file) ?? new State();
    private void Save(State s) => JsonFile.Save(_file, s);

    public CertSettings SaveSettings(CertSettings s)
    {
        if (s.WarnDays is < 1 or > 180) throw new ArgumentException("Warn 1 to 180 days before expiry.");
        var eps = (s.Endpoints ?? []).Select(e => e.Trim()).Where(e => e.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var e in eps) _ = ParseEndpoint(e);
        var st = Load();
        st.Settings = st.Settings with { Endpoints = eps, WarnDays = s.WarnDays };
        Save(st);
        return st.Settings;
    }

    /// <summary>"mail.contoso.com", "10.0.0.1:4444", "https://nas:5001/x" → host + port (pure, unit-tested).</summary>
    public static (string Host, int Port) ParseEndpoint(string e)
    {
        var s = e.Trim();
        if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) s = s[8..];
        s = s.Split('/')[0];
        var m = Endpoint().Match(s);
        if (!m.Success) throw new ArgumentException($"'{e}' is not a host name or host:port.");
        return (m.Groups[1].Value, m.Groups[2].Success ? int.Parse(m.Groups[2].Value) : 443);
    }

    [GeneratedRegex(@"^([A-Za-z0-9][A-Za-z0-9\-\.]{0,252})(?::(\d{1,5}))?$")]
    private static partial Regex Endpoint();

    // ---------------- CA ----------------

    public async Task<IReadOnlyList<EnterpriseCa>> CasAsync(CancellationToken ct)
    {
        var root = await ps.InvokeAsync(PsCommand.Of("Get-ADRootDSE").FromModule(Ad), ct);
        root.EnsureSuccess();
        var config = root.Objects.FirstOrDefault()?.Str("configurationNamingContext") ?? throw new InvalidOperationException("Cannot read the AD configuration.");
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("SearchBase", $"CN=Enrollment Services,CN=Public Key Services,CN=Services,{config}")
            .With("Filter", "*").With("SearchScope", "OneLevel").With("Properties", new[] { "cACertificate", "dNSHostName", "displayName" }), ct);
        if (!r.Success) return [];
        return [.. r.Objects.Select(o =>
        {
            string? thumb = null;
            DateTimeOffset? exp = null;
            if (o.GetValueOrDefault("cACertificate") is { } raw && FirstBytes(raw) is { } bytes)
            {
                try
                {
                    using var c = X509CertificateLoader.LoadCertificate(bytes);
                    thumb = c.Thumbprint;
                    exp = c.NotAfter.ToUniversalTime();
                }
                catch (System.Security.Cryptography.CryptographicException) { }
            }
            return new EnterpriseCa(o.Str("displayName") ?? o.Req("Name"), o.Str("dNSHostName"), thumb, exp);
        })];
    }

    private static byte[]? FirstBytes(object raw) => raw switch
    {
        byte[] b => b,
        System.Collections.IEnumerable e => e.Cast<object>().FirstOrDefault() as byte[],
        _ => null,
    };

    public static bool CaInstalledHere()
    {
        using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration");
        return k?.GetValue("Active") is string { Length: > 0 };
    }

    /// <summary>Installs AD CS as an Enterprise Root CA on this server (SHA-256, RSA 4096, 10 years). Takes a few minutes.</summary>
    public async Task InstallCaAsync(string commonName, CancellationToken ct)
    {
        var name = DirectoryValidation.ObjectName(commonName, "CA name");
        if (CaInstalledHere()) throw new InvalidOperationException("A certification authority is already installed on this server.");
        if ((await CasAsync(ct)).Count > 0) throw new InvalidOperationException("The forest already has an enterprise CA: use it (one CA is enough for most companies).");
        (await ps.InvokeAsync(PsCommand.Of("Install-WindowsFeature").FromModule("ServerManager").With("Name", "ADCS-Cert-Authority").Switch("IncludeManagementTools")
            .WithTimeout(TimeSpan.FromMinutes(15)), ct)).EnsureSuccess();
        (await ps.InvokeAsync(PsCommand.Of("Install-AdcsCertificationAuthority").FromModule("ADCSDeployment").With("CAType", "EnterpriseRootCa").With("CACommonName", name)
            .With("CryptoProviderName", "RSA#Microsoft Software Key Storage Provider").With("KeyLength", 4096).With("HashAlgorithmName", "SHA256")
            .With("ValidityPeriod", "Years").With("ValidityPeriodUnits", 10).Switch("Force").WithTimeout(TimeSpan.FromMinutes(15)), ct)).EnsureSuccess();
        logger.LogInformation("Enterprise root CA {Name} installed", name);
    }

    // ---------------- GPO: auto-enrollment + Wi-Fi ----------------

    private async Task<(Guid Id, string Sysvol, DomainInfo Info)> GpoAsync(CancellationToken ct)
    {
        var info = await domain.GetDomainInfoAsync(ct);
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters");
        var sysvolRoot = key?.GetValue("SysVol") as string ?? throw new InvalidOperationException("This server is not a domain controller (no SYSVOL).");
        var existing = (await gpo.ListAsync(ct)).FirstOrDefault(g => g.Name.Equals(GpoName, StringComparison.OrdinalIgnoreCase));
        var id = existing?.Id ?? await gpo.CreateAsync(new NewGpoRequest(GpoName, "Certificate auto-enrollment and the company Wi-Fi (802.1X). Managed by ServerGuard.", null), ct);
        var links = (await gpo.GetLinksAsync(ct)).GetValueOrDefault(id) ?? [];
        if (!links.Any(l => l.TargetDn.Equals(info.DistinguishedName, StringComparison.OrdinalIgnoreCase)))
            await gpo.LinkAsync(id, new LinkRequest(info.DistinguishedName, true, false), ct);
        var st = Load();
        st.GpoId = id;
        Save(st);
        return (id, Path.Combine(sysvolRoot, info.DnsRoot), info);
    }

    public async Task DeployAutoEnrollAsync(AutoEnrollRequest r, CancellationToken ct)
    {
        if (!r.Computers && !r.Users) throw new ArgumentException("Choose computers, users or both.");
        var (id, _, _) = await GpoAsync(ct);
        // AEPolicy 7 = enroll, renew expired, update pending, remove revoked.
        if (r.Computers) await SetReg(id, @"HKLM\Software\Policies\Microsoft\Cryptography\AutoEnrollment", "AEPolicy", 7, ct);
        if (r.Users) await SetReg(id, @"HKCU\Software\Policies\Microsoft\Cryptography\AutoEnrollment", "AEPolicy", 7, ct);
        var st = Load();
        st.Settings = st.Settings with { AutoEnrollDeployed = true };
        Save(st);
    }

    private async Task SetReg(Guid id, string key, string name, int value, CancellationToken ct) =>
        (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id).With("Key", key)
            .With("ValueName", name).With("Type", "DWord").With("Value", value), ct)).EnsureSuccess();

    /// <summary>The WLAN profile XML (WPA2/WPA3-Enterprise, PEAP-MSCHAPv2 with Windows sign-in or EAP-TLS with the computer certificate). Pure, unit-tested.</summary>
    public static string WlanProfileXml(WifiProfile w)
    {
        var ssid = w.Ssid.Trim();
        if (ssid.Length is < 1 or > 32) throw new ArgumentException("SSID must be 1 to 32 characters.");
        if (w.Method is not ("peap" or "eap-tls")) throw new ArgumentException("Method must be peap or eap-tls.");
        var server = DirectoryValidation.DomainName(w.NpsServerName);
        var thumb = Regex.Replace(w.CaThumbprint ?? "", "[^0-9A-Fa-f]", "");
        if (thumb.Length != 40) throw new ArgumentException("Choose the CA certificate (its SHA-1 thumbprint).");
        var root = string.Join(' ', Enumerable.Range(0, 20).Select(i => thumb.Substring(i * 2, 2).ToLowerInvariant()));
        XNamespace p = "http://www.microsoft.com/networking/WLAN/profile/v1", onex = "http://www.microsoft.com/networking/OneX/v1",
            host = "http://www.microsoft.com/provisioning/EapHostConfig", common = "http://www.microsoft.com/provisioning/EapCommon",
            baseEap = "http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1";
        XElement validation(XNamespace ns) => new(ns + "ServerValidation", new XElement(ns + "DisableUserPromptForServerValidation", "true"),
            new XElement(ns + "ServerNames", server), new XElement(ns + "TrustedRootCA", root));
        XElement inner;
        int type;
        if (w.Method == "peap")
        {
            type = 25;
            XNamespace peap = "http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1", peap2 = "http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2",
                chap = "http://www.microsoft.com/provisioning/MsChapV2ConnectionPropertiesV1";
            inner = new XElement(peap + "EapType", validation(peap), new XElement(peap + "FastReconnect", "true"), new XElement(peap + "InnerEapOptional", "false"),
                new XElement(baseEap + "Eap", new XElement(baseEap + "Type", 26), new XElement(chap + "EapType", new XElement(chap + "UseWinLogonCredentials", "true"))),
                new XElement(peap + "EnableQuarantineChecks", "false"), new XElement(peap + "RequireCryptoBinding", "false"),
                new XElement(peap + "PeapExtensions", new XElement(peap2 + "PerformServerValidation", "true"), new XElement(peap2 + "AcceptServerName", "true")));
        }
        else
        {
            type = 13;
            XNamespace tls = "http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV1", tls2 = "http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV2";
            inner = new XElement(tls + "EapType",
                new XElement(tls + "CredentialsSource", new XElement(tls + "CertificateStore", new XElement(tls + "SimpleCertSelection", "true"))),
                validation(tls), new XElement(tls + "DifferentUsername", "false"),
                new XElement(tls2 + "PerformServerValidation", "true"), new XElement(tls2 + "AcceptServerName", "true"));
        }
        var doc = new XElement(p + "WLANProfile",
            new XElement(p + "name", ssid),
            new XElement(p + "SSIDConfig", new XElement(p + "SSID", new XElement(p + "name", ssid))),
            new XElement(p + "connectionType", "ESS"), new XElement(p + "connectionMode", "auto"),
            new XElement(p + "MSM", new XElement(p + "security",
                new XElement(p + "authEncryption", new XElement(p + "authentication", w.Wpa3 ? "WPA3ENT" : "WPA2"), new XElement(p + "encryption", "AES"), new XElement(p + "useOneX", "true")),
                new XElement(onex + "OneX", new XElement(onex + "authMode", w.Method == "peap" ? "machineOrUser" : "machine"),
                    new XElement(onex + "EAPConfig", new XElement(host + "EapHostConfig",
                        new XElement(host + "EapMethod", new XElement(common + "Type", type), new XElement(common + "VendorId", 0), new XElement(common + "VendorType", 0), new XElement(common + "AuthorId", 0)),
                        new XElement(host + "Config", new XElement(baseEap + "Eap", new XElement(baseEap + "Type", type), inner))))))));
        return "<?xml version=\"1.0\"?>\r\n" + doc.ToString();
    }

    /// <summary>Copies the profile to NETLOGON and adds a computer startup script that installs it (netsh wlan add profile ... user=all).</summary>
    public async Task DeployWifiAsync(WifiProfile w, CancellationToken ct)
    {
        var xml = WlanProfileXml(w);
        var (id, sysvol, info) = await GpoAsync(ct);
        var folder = Path.Combine(sysvol, "scripts", "ServerGuard");
        Directory.CreateDirectory(folder);
        var safe = Regex.Replace(w.Ssid, @"[^A-Za-z0-9\-_]", "_");
        await File.WriteAllTextAsync(Path.Combine(folder, $"wifi-{safe}.xml"), xml, new UTF8Encoding(false), ct);
        var cmd = $"@echo off\r\nnetsh wlan add profile filename=\"\\\\{info.DnsRoot}\\NETLOGON\\ServerGuard\\wifi-{safe}.xml\" user=all >nul 2>&1\r\nexit /b 0\r\n";
        await File.WriteAllTextAsync(Path.Combine(folder, "wifi.cmd"), cmd, Encoding.ASCII, ct);

        var gpoFolder = Path.Combine(sysvol, "Policies", $"{{{id.ToString().ToUpperInvariant()}}}");
        Directory.CreateDirectory(Path.Combine(gpoFolder, "Machine", "Scripts", "Startup"));
        Directory.CreateDirectory(Path.Combine(gpoFolder, "Machine", "Scripts", "Shutdown"));
        await File.WriteAllTextAsync(Path.Combine(gpoFolder, "Machine", "Scripts", "scripts.ini"),
            $"\r\n[Startup]\r\n0CmdLine=\\\\{info.DnsRoot}\\NETLOGON\\ServerGuard\\wifi.cmd\r\n0Parameters=\r\n", new UnicodeEncoding(false, true), ct);
        var gpoDn = $"CN={{{id.ToString().ToUpperInvariant()}}},CN=Policies,CN=System,{info.DistinguishedName}";
        var read = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("Identity", gpoDn).With("Properties", new[] { "versionNumber", "gPCMachineExtensionNames" }), ct);
        read.EnsureSuccess();
        var obj = read.Objects.FirstOrDefault() ?? throw new InvalidOperationException($"GPO object not found in AD: {gpoDn}");
        var version = AgentRollout.NextMachineVersion(int.TryParse(obj.GetValueOrDefault("versionNumber")?.ToString(), out var v) ? v : 0);
        var extensions = AgentRollout.MergeExtensionNames(obj.GetValueOrDefault("gPCMachineExtensionNames")?.ToString(), AgentRollout.ScriptsCse);
        (await ps.InvokeAsync(PsCommand.Of("Set-ADObject").FromModule(Ad).With("Identity", gpoDn)
            .With("Replace", new System.Collections.Hashtable { ["versionNumber"] = version, ["gPCMachineExtensionNames"] = extensions }), ct)).EnsureSuccess();
        await File.WriteAllTextAsync(Path.Combine(gpoFolder, "GPT.INI"), $"[General]\r\nVersion={version}\r\ndisplayName={GpoName}\r\n", Encoding.ASCII, ct);

        var st = Load();
        st.Settings = st.Settings with { Wifi = w with { Ssid = w.Ssid.Trim() }, WifiDeployedUtc = DateTimeOffset.UtcNow };
        Save(st);
    }

    // ---------------- expiry watch ----------------

    public static async Task<WatchedCert> ProbeAsync(string endpoint, DateTimeOffset now, CancellationToken ct)
    {
        var (host, port) = ParseEndpoint(endpoint);
        try
        {
            using var tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(10));
            await tcp.ConnectAsync(host, port, cts.Token);
            X509Certificate2? cert = null;
            await using var ssl = new SslStream(tcp.GetStream(), false, (_, c, _, _) => { if (c is not null) cert = new X509Certificate2(c); return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, cts.Token);
            if (cert is null) throw new InvalidOperationException("No certificate.");
            using (cert)
            {
                var after = new DateTimeOffset(cert.NotAfter.ToUniversalTime());
                return new WatchedCert($"{host}:{port}", cert.GetNameInfo(X509NameType.SimpleName, false), cert.GetNameInfo(X509NameType.SimpleName, true), after,
                    (int)Math.Floor((after - now).TotalDays), cert.Thumbprint);
            }
        }
        catch (Exception ex) when (ex is SocketException or IOException or OperationCanceledException or System.Security.Authentication.AuthenticationException or InvalidOperationException)
        {
            return new WatchedCert($"{host}:{port}", "?", null, DateTimeOffset.MinValue, int.MaxValue, null, ex.Message);
        }
    }

    /// <summary>This server's own certificates (LocalMachine\My and WebHosting) that are still in use (not expired over a year ago).</summary>
    public static IReadOnlyList<WatchedCert> LocalCertificates(DateTimeOffset now)
    {
        var list = new List<WatchedCert>();
        foreach (var name in new[] { "My", "WebHosting" })
        {
            try
            {
                using var store = new X509Store(name, StoreLocation.LocalMachine);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var c in store.Certificates)
                {
                    var after = new DateTimeOffset(c.NotAfter.ToUniversalTime());
                    if (after < now.AddDays(-365)) continue;
                    list.Add(new WatchedCert($"{Environment.MachineName} ({name})", c.GetNameInfo(X509NameType.SimpleName, false), c.GetNameInfo(X509NameType.SimpleName, true),
                        after, (int)Math.Floor((after - now).TotalDays), c.Thumbprint));
                    c.Dispose();
                }
            }
            catch (System.Security.Cryptography.CryptographicException) { }
        }
        return list;
    }

    public async Task<IReadOnlyList<WatchedCert>> CheckAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var st = Load();
        var list = LocalCertificates(now).ToList();
        try
        {
            foreach (var ca in await CasAsync(ct))
                if (ca.Expires is { } e) list.Add(new WatchedCert($"CA: {ca.Host}", ca.Name, ca.Name, e, (int)Math.Floor((e - now).TotalDays), ca.Thumbprint));
        }
        catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException) { logger.LogDebug(ex, "CA lookup failed"); }
        foreach (var ep in st.Settings.Endpoints ?? []) list.Add(await ProbeAsync(ep, now, ct));

        var active = new HashSet<string>();
        foreach (var c in list.Where(c => c.Error is null && c.DaysLeft <= st.Settings.WarnDays))
        {
            var key = $"cert:{c.Thumbprint ?? c.Source}";
            active.Add(key);
            alerts.Raise(key, c.DaysLeft <= 7 ? Severity.Critical : Severity.Warning, "certificates",
                c.DaysLeft < 0 ? $"Certificate EXPIRED: {c.Subject} ({c.Source})" : $"Certificate expires in {c.DaysLeft} day(s): {c.Subject} ({c.Source})",
                $"Valid until {c.NotAfter:yyyy-MM-dd}. Issuer: {c.Issuer}", c.Source);
        }
        alerts.ResolveOthers("cert:", active);
        st = Load();
        st.Last = list;
        Save(st);
        return list;
    }

    public async Task<CertOverview> OverviewAsync(CancellationToken ct)
    {
        var st = Load();
        try { return new CertOverview(CaInstalledHere(), await CasAsync(ct), st.Settings, st.Last, st.GpoId, null); }
        catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException)
        {
            return new CertOverview(CaInstalledHere(), [], st.Settings, st.Last, st.GpoId, ex.Message.Contains("'ActiveDirectory'", StringComparison.OrdinalIgnoreCase)
                ? "Active Directory tools are not available here: run ServerGuard on a domain controller (or install RSAT AD tools)." : ex.Message);
        }
    }
}

/// <summary>Checks certificate expiry every 12 hours.</summary>
[SupportedOSPlatform("windows")]
public sealed class CertificateWatcher(CertificateService s, ILogger<CertificateWatcher> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
        using var timer = new PeriodicTimer(TimeSpan.FromHours(12));
        do
        {
            try { await s.CheckAsync(stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Certificate check failed"); }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
