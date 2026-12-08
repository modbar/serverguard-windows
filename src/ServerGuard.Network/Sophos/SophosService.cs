using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Security;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Network.Snmp;

namespace ServerGuard.Network.Sophos;

public sealed record SophosSettings(
    bool Enabled = false, string? Host = null, int Port = 4444, string? User = null, string? Password = null, string? CertThumbprint = null,
    bool SyncBlocklist = true, bool ReceiveSyslog = false, int SyslogPort = 5514, Guid? SnmpDeviceId = null);

public sealed record SophosStatus(
    SophosSettings Settings, bool Connected, string? Error, DateTimeOffset? LastSyncUtc, int BlockedOnFirewall, IReadOnlyList<string> SyncErrors,
    IReadOnlyList<VpnTunnel> Tunnels, IReadOnlyList<InterfaceState> Links, int LogCount);

public sealed record VpnTunnel(string Name, string Status);

public sealed record FirewallLog(DateTimeOffset At, string Source, string? Type, string? Component, string? SubType, string? Status, string? SrcIp, string? DstIp, string? User, string Message);

/// <summary>
/// Sophos Firewall (SFOS) integration through its XML API (https://FIREWALL:4444/webconsole/APIController):
/// mirrors ServerGuard's IP blocklist (attack sources found on the servers) into the IP host group
/// "ServerGuard-Blocked" so the firewall drops them for the whole network; receives the firewall's syslog (IPS, ATP,
/// antivirus, VPN events) and shows VPN tunnels and WAN links (SNMP). The API account needs only the "IP host" permissions.
/// </summary>
public sealed partial class SophosService(FirewallService firewall, NetworkMonitor network, AlertService alerts, SecretBox secrets, TimeProvider clock, ILogger<SophosService> logger)
{
    public const string BlockGroup = "ServerGuard-Blocked";
    public const string HostPrefix = "SG-Block-";
    /// <summary>SFOS MIB: IPsec tunnel names and status (inactive 0 / active 1 / partially active 2).</summary>
    public const string VpnNameOid = "1.3.6.1.4.1.2604.5.1.6.1.1.1.1.2", VpnStatusOid = "1.3.6.1.4.1.2604.5.1.6.1.1.1.1.9";

    private readonly string _file = JsonFile.PathOf("network", "sophos.json");
    private readonly string _stateFile = JsonFile.PathOf("network", "sophos-state.json");
    private readonly Lock _logGate = new();
    private readonly LinkedList<FirewallLog> _logs = new();

    private sealed class State
    {
        public List<string> Pushed { get; set; } = [];
        public DateTimeOffset? LastSyncUtc { get; set; }
        public List<string> Errors { get; set; } = [];
        public bool GroupCreated { get; set; }
    }

    private State LoadState() => JsonFile.Load<State>(_stateFile) ?? new State();

    public SophosSettings Settings()
    {
        var s = JsonFile.Load<SophosSettings>(_file) ?? new SophosSettings();
        return s with { Password = secrets.Unprotect(s.Password) };
    }

    public SophosSettings Masked() => Settings() is var s ? s with { Password = string.IsNullOrEmpty(s.Password) ? null : "********" } : null!;

    public SophosSettings Save(SophosSettings s)
    {
        var current = Settings();
        if (s.Enabled)
        {
            if (string.IsNullOrWhiteSpace(s.Host) || !Regex.IsMatch(s.Host.Trim(), @"^[A-Za-z0-9][A-Za-z0-9\-\.:]{0,252}$")) throw new ArgumentException("Write the firewall's IP address or host name.");
            if (string.IsNullOrWhiteSpace(s.User)) throw new ArgumentException("Write the API user name.");
        }
        if (s.Port is < 1 or > 65535 || s.SyslogPort is < 1 or > 65535) throw new ArgumentException("Bad port.");
        var pw = string.IsNullOrEmpty(s.Password) || s.Password == "********" ? current.Password : s.Password;
        var clean = s with { Host = s.Host?.Trim(), User = s.User?.Trim(), CertThumbprint = s.CertThumbprint?.Replace(" ", "").ToUpperInvariant() is { Length: > 0 } t ? t : null };
        JsonFile.Save(_file, clean with { Password = secrets.Protect(pw) });
        return clean with { Password = pw is null ? null : "********" };
    }

    // ---------------- XML API ----------------

    /// <summary>Builds an API request; every value is XML-escaped by XElement (pure, unit-tested).</summary>
    public static string RequestXml(string user, string password, XElement body) =>
        new XElement("Request", new XAttribute("APIVersion", "1905.1"),
            new XElement("Login", new XElement("Username", user), new XElement("Password", password)), body).ToString(SaveOptions.DisableFormatting);

    public static XElement AddHost(string ip) => new("Set", new XAttribute("operation", "add"),
        new XElement("IPHost", new XElement("Name", HostPrefix + ip), new XElement("IPFamily", ip.Contains(':') ? "IPv6" : "IPv4"),
            new XElement("HostType", "IP"), new XElement("IPAddress", ip), new XElement("HostGroupList", new XElement("HostGroup", BlockGroup))));

    public static XElement RemoveHost(string ip) => new("Remove", new XElement("IPHost", new XElement("Name", HostPrefix + ip)));

    public static XElement AddGroup() => new("Set", new XAttribute("operation", "add"),
        new XElement("IPHostGroup", new XElement("Name", BlockGroup), new XElement("Description", "Attack sources blocked by ServerGuard. Use in a DROP rule."), new XElement("IPFamily", "IPv4")));

    /// <summary>Reads the API answer: login result and every status code/message (pure, unit-tested).</summary>
    public static (bool LoginOk, IReadOnlyList<(int Code, string Text)> Statuses) ParseResponse(string xml)
    {
        var doc = XDocument.Parse(xml);
        var login = doc.Descendants("Login").FirstOrDefault()?.Element("status")?.Value;
        var statuses = doc.Descendants("Status").Select(s => (int.TryParse(s.Attribute("code")?.Value, out var c) ? c : 0, s.Value.Trim())).ToList();
        return (login?.Contains("Successful", StringComparison.OrdinalIgnoreCase) == true, statuses);
    }

    private HttpClient Client(SophosSettings s)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(10),
            SslOptions = new SslClientAuthenticationOptions
            {
                // The firewall's admin certificate is usually self-signed: accept a valid chain, or the pinned thumbprint.
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                    errors == SslPolicyErrors.None
                    || cert is not null && s.CertThumbprint is { } pin && Convert.ToHexString(SHA1.HashData(cert.GetRawCertData())) == pin
                    || cert is not null && s.CertThumbprint is { } pin256 && Convert.ToHexString(SHA256.HashData(cert.GetRawCertData())) == pin256,
            },
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
    }

    private async Task<(bool LoginOk, IReadOnlyList<(int Code, string Text)> Statuses)> CallAsync(SophosSettings s, XElement body, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(s.Host) || string.IsNullOrEmpty(s.User) || string.IsNullOrEmpty(s.Password)) throw new InvalidOperationException("Sophos is not configured.");
        using var http = Client(s);
        var form = new FormUrlEncodedContent([new KeyValuePair<string, string>("reqxml", RequestXml(s.User, s.Password, body))]);
        string text;
        try
        {
            using var res = await http.PostAsync($"https://{s.Host}:{s.Port}/webconsole/APIController", form, ct);
            text = await res.Content.ReadAsStringAsync(ct);
        }
        catch (HttpRequestException ex) when (ex.InnerException is System.Security.Authentication.AuthenticationException)
        {
            throw new InvalidOperationException("The firewall's certificate is not trusted: paste its thumbprint (SHA-1 or SHA-256) in the settings, or install a trusted certificate on the firewall.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or SocketException)
        {
            throw new InvalidOperationException($"Cannot reach https://{s.Host}:{s.Port}: {ex.Message}. On the firewall: Administration > Device access > allow HTTPS (or API) from the ServerGuard server, and Backup & firmware > API > enable the API and add the server's IP.");
        }
        var r = ParseResponse(text);
        if (!r.LoginOk) throw new InvalidOperationException("The firewall refused the API login (" + string.Join("; ", r.Statuses.Select(x => x.Text)) + "). Check the user, password, and that the server's IP is allowed under Backup & firmware > API.");
        return r;
    }

    public async Task<string> TestAsync(CancellationToken ct)
    {
        var s = Settings();
        await CallAsync(s, new XElement("Get", new XElement("IPHostGroup", new XElement("Filter", new XElement("key", new XAttribute("name", "Name"), new XAttribute("criteria", "="), BlockGroup)))), ct);
        return "ok";
    }

    // ---------------- blocklist sync ----------------

    /// <summary>What to add and remove so the firewall matches ServerGuard's blocklist (pure, unit-tested).</summary>
    public static (IReadOnlyList<string> Add, IReadOnlyList<string> Remove) Diff(IEnumerable<string> wanted, IEnumerable<string> pushed)
    {
        var w = wanted.Where(ip => IPAddress.TryParse(ip, out _)).ToHashSet(StringComparer.OrdinalIgnoreCase); // single IPs only (ranges stay on Windows Firewall)
        var p = pushed.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return ([.. w.Except(p).Order()], [.. p.Except(w).Order()]);
    }

    public async Task<int> SyncAsync(CancellationToken ct)
    {
        var s = Settings();
        if (!s.Enabled || !s.SyncBlocklist) return 0;
        var st = LoadState();
        var now = clock.GetUtcNow();
        var wanted = firewall.List().Where(b => b.ExpiresUtc is null || b.ExpiresUtc > now).Select(b => b.Ip).ToList();
        var (add, remove) = Diff(wanted, st.Pushed);
        st.Errors.Clear();
        try
        {
            if (!st.GroupCreated && add.Count > 0)
            {
                var g = await CallAsync(s, AddGroup(), ct);
                // 200 = created; 502 = already exists.
                st.GroupCreated = g.Statuses.Any(x => x.Code is 200 or 502) || g.Statuses.Count == 0;
            }
            foreach (var ip in add)
            {
                var r = await CallAsync(s, AddHost(ip), ct);
                if (r.Statuses.Any(x => x.Code is 200 or 502)) st.Pushed.Add(ip);
                else st.Errors.Add($"{ip}: {string.Join("; ", r.Statuses.Select(x => x.Text))}");
            }
            foreach (var ip in remove)
            {
                var r = await CallAsync(s, RemoveHost(ip), ct);
                if (r.Statuses.Any(x => x.Code is 200 or 541) || r.Statuses.Any(x => x.Text.Contains("not", StringComparison.OrdinalIgnoreCase))) st.Pushed.RemoveAll(x => x.Equals(ip, StringComparison.OrdinalIgnoreCase));
                else st.Errors.Add($"{ip}: {string.Join("; ", r.Statuses.Select(x => x.Text))}");
            }
            alerts.Resolve("sophos:sync");
        }
        catch (InvalidOperationException ex)
        {
            st.Errors.Add(ex.Message);
            alerts.Raise("sophos:sync", Severity.Warning, "network", "Sophos: could not update the blocked IP list", ex.Message, s.Host);
        }
        st.LastSyncUtc = now;
        JsonFile.Save(_stateFile, st);
        if (add.Count + remove.Count > 0) logger.LogInformation("Sophos blocklist: +{Add} -{Remove}", add.Count, remove.Count);
        return add.Count + remove.Count;
    }

    // ---------------- syslog ----------------

    /// <summary>SFOS syslog lines are key="value" pairs (device_name, log_type, log_component, src_ip...). Pure, unit-tested.</summary>
    public static FirewallLog ParseSyslog(string line, string source, DateTimeOffset now)
    {
        var kv = KeyValue().Matches(line).ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value, StringComparer.OrdinalIgnoreCase);
        string? V(params string[] keys) => keys.Select(k => kv.GetValueOrDefault(k)).FirstOrDefault(v => !string.IsNullOrEmpty(v));
        var message = V("message", "log_subtype") ?? (line.Length > 500 ? line[..500] : line);
        return new FirewallLog(now, source, V("log_type"), V("log_component"), V("log_subtype"), V("status"), V("src_ip"), V("dst_ip"), V("user_name", "user"), message);
    }

    [GeneratedRegex(@"(\w+)=(?:""([^""]*)""|(\S+))")]
    private static partial Regex KeyValue();

    /// <summary>Firewall events worth an alert: intrusion prevention, advanced threat protection, malware, VPN down.</summary>
    public static (Severity Severity, string Title)? AlertFor(FirewallLog l)
    {
        var type = l.Type ?? "";
        if (type.Equals("IDP", StringComparison.OrdinalIgnoreCase) || type.Contains("Intrusion", StringComparison.OrdinalIgnoreCase))
            return (Severity.Warning, $"Sophos IPS: {l.Message} ({l.SrcIp} → {l.DstIp})");
        if (type.Equals("ATP", StringComparison.OrdinalIgnoreCase) || type.Contains("Advanced Threat", StringComparison.OrdinalIgnoreCase))
            return (Severity.Critical, $"Sophos ATP: a computer contacted a known threat ({l.SrcIp}): {l.Message}");
        if (type.Contains("Anti-Virus", StringComparison.OrdinalIgnoreCase) || type.Contains("Antivirus", StringComparison.OrdinalIgnoreCase) || type.Contains("Sandstorm", StringComparison.OrdinalIgnoreCase))
            return (Severity.Warning, $"Sophos malware: {l.Message} ({l.User ?? l.SrcIp})");
        if ((l.Component ?? "").Contains("IPSec", StringComparison.OrdinalIgnoreCase) && (l.Message.Contains("down", StringComparison.OrdinalIgnoreCase) || l.Status?.Contains("fail", StringComparison.OrdinalIgnoreCase) == true))
            return (Severity.Warning, $"Sophos VPN: {l.Message}");
        return null;
    }

    public void Record(FirewallLog log)
    {
        lock (_logGate)
        {
            _logs.AddFirst(log);
            while (_logs.Count > 5000) _logs.RemoveLast();
        }
        if (AlertFor(log) is { } a)
            alerts.Raise($"sophos:{log.Type}:{log.SrcIp}:{log.Message.GetHashCode():X}", a.Severity, "network", a.Title, null, log.Source);
    }

    public IReadOnlyList<FirewallLog> Logs(string? q, int take = 500)
    {
        lock (_logGate)
            return [.. _logs.Where(l => string.IsNullOrWhiteSpace(q) || $"{l.Type} {l.Component} {l.SrcIp} {l.DstIp} {l.User} {l.Message}".Contains(q, StringComparison.OrdinalIgnoreCase)).Take(take)];
    }

    public SophosStatus Status()
    {
        var s = Masked();
        var st = LoadState();
        var view = s.SnmpDeviceId is { } id ? network.Overview().FirstOrDefault(v => v.Device.Id == id) : null;
        int count;
        lock (_logGate) count = _logs.Count;
        return new SophosStatus(s, s.Enabled && st.Errors.Count == 0 && st.LastSyncUtc is not null, st.Errors.FirstOrDefault(), st.LastSyncUtc, st.Pushed.Count, st.Errors,
            _tunnels, view?.State?.Interfaces ?? [], count);
    }

    private IReadOnlyList<VpnTunnel> _tunnels = [];

    /// <summary>VPN tunnels from the firewall's SNMP (SFOS MIB), when the firewall is also added as an SNMP device.</summary>
    public async Task RefreshTunnelsAsync(CancellationToken ct)
    {
        var s = Settings();
        if (s.SnmpDeviceId is not { } id || network.Devices().FirstOrDefault(d => d.Id == id) is not { } dev) return;
        var community = secrets.Unprotect(dev.Community);
        if (community is null) return;
        try
        {
            var names = await SnmpClient.WalkAsync(dev.Host, community, VpnNameOid, dev.Version, dev.Port, 200, ct: ct);
            var status = (await SnmpClient.WalkAsync(dev.Host, community, VpnStatusOid, dev.Version, dev.Port, 200, ct: ct))
                .ToDictionary(v => v.Oid[(VpnStatusOid.Length + 1)..], v => v.Long);
            _tunnels = [.. names.Select(n => new VpnTunnel(n.Text ?? "?", status.GetValueOrDefault(n.Oid[(VpnNameOid.Length + 1)..]) switch { 1 => "up", 2 => "partial", 0 => "down", _ => "unknown" }))];
        }
        catch (SnmpException ex) { logger.LogDebug(ex, "Sophos VPN SNMP read failed"); }
    }
}

/// <summary>Syncs the blocklist every minute, refreshes VPN tunnels, and (optional) listens for the firewall's syslog over UDP.</summary>
public sealed class SophosWorker(SophosService sophos, ILogger<SophosWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _ = Task.Run(() => ListenAsync(stoppingToken), stoppingToken);
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            try { await sophos.SyncAsync(stoppingToken); await sophos.RefreshTunnelsAsync(stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Sophos sync failed"); }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    /// <summary>Accepts syslog only from the configured firewall address; restarts when the settings change.</summary>
    private async Task ListenAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var s = sophos.Settings();
            if (!s.Enabled || !s.ReceiveSyslog || string.IsNullOrEmpty(s.Host))
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
                continue;
            }
            var allowed = IPAddress.TryParse(s.Host, out var ip) ? [ip] : await Dns.GetHostAddressesAsync(s.Host, ct);
            try
            {
                using var udp = new UdpClient(s.SyslogPort);
                logger.LogInformation("Listening for Sophos syslog on UDP {Port}", s.SyslogPort);
                var restartAt = DateTime.UtcNow.AddMinutes(5);
                while (!ct.IsCancellationRequested && DateTime.UtcNow < restartAt)
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(TimeSpan.FromSeconds(30));
                    UdpReceiveResult r;
                    try { r = await udp.ReceiveAsync(cts.Token); }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested) { continue; }
                    var from = r.RemoteEndPoint.Address.IsIPv4MappedToIPv6 ? r.RemoteEndPoint.Address.MapToIPv4() : r.RemoteEndPoint.Address;
                    if (!allowed.Any(a => a.Equals(from))) continue;
                    var line = Encoding.UTF8.GetString(r.Buffer);
                    sophos.Record(SophosService.ParseSyslog(line, from.ToString(), DateTimeOffset.UtcNow));
                }
            }
            catch (SocketException ex)
            {
                logger.LogWarning(ex, "Cannot listen on UDP {Port} for Sophos syslog", s.SyslogPort);
                await Task.Delay(TimeSpan.FromMinutes(1), ct);
            }
        }
    }
}
