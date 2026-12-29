using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Join;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Join;

public sealed class Branch
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Prefix { get; set; } = "";
    public string? OuDn { get; set; }
    public bool UseZeroTier { get; set; }
    /// <summary>"hq" (same network as the DC), "vpn" (site-to-site VPN, e.g. Sophos IPsec) or "zerotier". Null on branches saved
    /// before 1.6.0: derived from UseZeroTier.</summary>
    public string? Connection { get; set; }
    /// <summary>The branch's IP networks (CIDR), used to tell which devices belong to it.</summary>
    public List<string> Subnets { get; set; } = [];
    /// <summary>ZeroTier networks this branch may use, in order of preference (empty = all). When one is full (free plan
    /// limit), join commands use the next one.</summary>
    public List<Guid> ZeroTierNetworks { get; set; } = [];
    /// <summary>VPN branches: the firewall/router that builds the tunnel (for the guide and alert hints). Null = Sophos (1.6.0).</summary>
    public string? VpnDevice { get; set; }
    /// <summary>Non-ZeroTier branches: also offer the ZeroTier command for laptops that leave the branch.</summary>
    public bool RoamingZeroTier { get; set; }
    public int NextNumber { get; set; } = 1;
    public string ProtectedKey { get; set; } = "";
    public DateTimeOffset CreatedUtc { get; set; }

    public string EffectiveConnection => Connection ?? (UseZeroTier ? BranchConnections.ZeroTier : BranchConnections.Hq);
    public string? EffectiveVpnDevice => EffectiveConnection == BranchConnections.Vpn ? VpnDevice ?? VpnDevices.Sophos : null;
}

public static class BranchConnections
{
    /// <summary>Same network as the server.</summary>
    public const string Hq = "hq";
    /// <summary>Internal routed network: another VLAN, floor or building over the company's own links (fiber, MPLS, radio).</summary>
    public const string Lan = "lan";
    /// <summary>Site-to-site VPN between two firewalls/routers (Sophos, MikroTik, OPNsense, pfSense, FortiGate, WireGuard...).</summary>
    public const string Vpn = "vpn";
    public const string ZeroTier = "zerotier";

    public static string Normalize(string? c, bool useZeroTier) => c switch
    {
        Hq or Lan or Vpn or ZeroTier => c,
        null or "" => useZeroTier ? ZeroTier : Hq,
        _ => throw new ArgumentException("Connection must be hq, lan, vpn or zerotier."),
    };
}

public static class VpnDevices
{
    public const string Sophos = "sophos";
    public static readonly string[] All = [Sophos, "mikrotik", "opnsense", "pfsense", "fortigate", "wireguard", "other"];

    public static string? Normalize(string connection, string? device)
    {
        if (connection != BranchConnections.Vpn) return null;
        var d = (device ?? "").Trim().ToLowerInvariant();
        if (d.Length == 0) return Sophos;
        return All.Contains(d) ? d : throw new ArgumentException($"VPN device must be one of: {string.Join(", ", All)}.");
    }

    /// <summary>Where to look when a VPN branch goes silent.</summary>
    public static string Hint(string? device) => device switch
    {
        "mikrotik" => "Check the tunnel on both MikroTik routers (IP > IPsec > Active Peers / Installed SAs, or WireGuard > Peers: last handshake) and the branch internet.",
        "opnsense" => "Check the tunnel on OPNsense (VPN > IPsec > Status Overview, or VPN > WireGuard > Status) and the branch internet.",
        "pfsense" => "Check the tunnel on pfSense (Status > IPsec, or Status > WireGuard) and the branch internet.",
        "fortigate" => "Check the tunnel on the FortiGate (Dashboard > Network > IPsec, or VPN > IPsec Tunnels) and the branch internet.",
        "wireguard" => "Check the WireGuard peers on both ends (latest handshake under 2 minutes) and the branch internet.",
        "other" => "Check the site-to-site VPN on both ends and the branch internet.",
        _ => "Check the site-to-site VPN on the branch and head-office Sophos (Site-to-site VPN > IPsec: connection status) and the branch internet.",
    };
}

public sealed record BranchView(Guid Id, string Name, string Prefix, string? OuDn, bool UseZeroTier, int NextNumber, string Key, int Joined, string NextName,
    string Connection, IReadOnlyList<string> Subnets, int Devices, int Online, DateTimeOffset? LastSeen,
    IReadOnlyList<Guid> ZeroTierNetworks, string? VpnDevice, bool RoamingZeroTier);

public sealed record BranchRequest(string Name, string Prefix, string? OuDn, bool CreateOu, bool UseZeroTier, string? Connection = null, IReadOnlyList<string>? Subnets = null,
    IReadOnlyList<Guid>? ZeroTierNetworks = null, string? VpnDevice = null, bool RoamingZeroTier = false);

public sealed record BranchHealth(Guid BranchId, string Name, string Connection, int Devices, int Online, DateTimeOffset? LastSeen, IReadOnlyList<string> Machines,
    string? VpnDevice = null);

public enum JoinStatus { Provisioned, Completed, Failed }

public sealed class JoinRecord
{
    public Guid Id { get; set; }
    public Guid BranchId { get; set; }
    public string Branch { get; set; } = "";
    public string ComputerName { get; set; } = "";
    public string? PreviousName { get; set; }
    public string? Os { get; set; }
    public string? Serial { get; set; }
    public List<string> Macs { get; set; } = [];
    public string? ZeroTierNodeId { get; set; }
    public string? ZeroTierNetworkId { get; set; }
    public string? Ip { get; set; }
    public JoinStatus Status { get; set; }
    public string? Message { get; set; }
    public DateTimeOffset RequestedUtc { get; set; }
    public DateTimeOffset? CompletedUtc { get; set; }
}

/// <summary>The single-network settings file of 1.2-1.7 (join/zerotier.json): migrated into <see cref="ZeroTierNetwork"/> entries.</summary>
public sealed class ZeroTierSettings
{
    public string Mode { get; set; } = "none";
    public string? NetworkId { get; set; }
    public string? ControllerUrl { get; set; }
    public string? ProtectedToken { get; set; }
    public string? ServerAddress { get; set; }
    public List<string> RejectedNodes { get; set; } = [];
}

/// <summary>
/// One ZeroTier network. Several can be used side by side: more devices than one free account allows (each network can
/// belong to a different account, with its own token), or separate networks per region/branch group.
/// </summary>
public sealed class ZeroTierNetwork
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    /// <summary>"manual" (network ID only: devices approved on my.zerotier.com, no token, works on the free plan);
    /// "central" (my.zerotier.com API) or "selfHosted" (controller API).</summary>
    public string Mode { get; set; } = "manual";
    public string NetworkId { get; set; } = "";
    public string? ControllerUrl { get; set; }
    /// <summary>Self-hosted controllers only (authtoken.secret). Central networks use the token of their account
    /// (<see cref="AccountId"/>); 1.17 kept it here and it is moved into an account on first read.</summary>
    public string? ProtectedToken { get; set; }
    /// <summary>The ZeroTier Central account ("central" mode) whose API token manages this network.</summary>
    public Guid? AccountId { get; set; }
    /// <summary>This server's address on this network; empty = detect the local adapter of this network.</summary>
    public string? ServerAddress { get; set; }
    /// <summary>Device limit of the plan (e.g. the free plan); join commands move on to the next network when it is reached.</summary>
    public int? MaxDevices { get; set; }
    public List<string> RejectedNodes { get; set; } = [];
}

public sealed record ZeroTierNetworkView(Guid Id, string Name, string Mode, string NetworkId, string? ControllerUrl, bool HasToken, string? ServerAddress,
    int? MaxDevices, int Used, Guid? AccountId = null);

/// <param name="AccountId">Central mode: the account whose token manages the network. Without it, a <paramref name="Token"/>
/// reuses the account that has the same token or creates one.</param>
public sealed record ZeroTierNetworkUpdate(string? Name, string Mode, string? NetworkId, string? ControllerUrl, string? Token, string? ServerAddress, int? MaxDevices = null,
    Guid? AccountId = null);

public sealed record ZtNetworkStatus(Guid Id, string Name, string NetworkId, bool AdapterFound, string? Alias, string? Address, string? NetworkCategory, ZtServerHealth? Health);

public sealed record ServerZeroTierStatus(bool Installed, bool IsDomainController, string? Domain, string? DomainError, IReadOnlyList<ZtNetworkStatus> Networks);

/// <summary>A ZeroTier join command for one network of a branch.</summary>
public sealed record ZtJoinOption(Guid Id, string Name, string NetworkId, string? Command, string? Problem, int Used, int? Max, bool Full, bool Manual);

public sealed class JoinDeniedException(string message) : Exception(message);

/// <summary>Creates the computer account and the offline domain join file (djoin /provision) for a new PC.</summary>
public interface IOfflineJoinProvisioner
{
    Task<byte[]> ProvisionAsync(string domain, string computerName, string? ouDn, bool reuse, CancellationToken ct);
}

[SupportedOSPlatform("windows")]
public sealed class DjoinProvisioner(ILogger<DjoinProvisioner> logger) : IOfflineJoinProvisioner
{
    public async Task<byte[]> ProvisionAsync(string domain, string computerName, string? ouDn, bool reuse, CancellationToken ct)
    {
        // The file holds the new machine account's password: written to the service's protected data folder, read, deleted.
        var dir = JsonFile.PathOf("join", "tmp");
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".odj");
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "djoin.exe"))
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
        };
        foreach (var a in new[] { "/provision", "/domain", domain, "/machine", computerName, "/savefile", file }) psi.ArgumentList.Add(a);
        if (!string.IsNullOrEmpty(ouDn)) { psi.ArgumentList.Add("/machineou"); psi.ArgumentList.Add(ouDn); }
        if (reuse) psi.ArgumentList.Add("/reuse");
        try
        {
            using var p = Process.Start(psi) ?? throw new InvalidOperationException("djoin.exe could not be started.");
            var output = await p.StandardOutput.ReadToEndAsync(ct) + await p.StandardError.ReadToEndAsync(ct);
            await p.WaitForExitAsync(ct);
            if (p.ExitCode != 0 || !File.Exists(file))
            {
                logger.LogWarning("djoin /provision {Machine} failed ({Code}): {Output}", computerName, p.ExitCode, output);
                throw new InvalidOperationException($"djoin /provision failed for {computerName}: {output.Trim()}");
            }
            return await File.ReadAllBytesAsync(file, ct);
        }
        finally
        {
            try { if (File.Exists(file)) File.Delete(file); } catch (IOException) { }
        }
    }
}

/// <summary>
/// Branches (name prefix, OU, join key, connection type), join requests from ServerGuard.Join.exe, the join history and the
/// ZeroTier controller (devices waiting for approval).
/// </summary>
public sealed partial class JoinService(
    SecretBox secrets, DirectoryService directory, DomainService domain, AgentRegistry agents, IOfflineJoinProvisioner provisioner,
    TimeProvider clock, ILogger<JoinService> logger, Func<ZeroTierNetwork, IZeroTierController?>? controllerFactory = null,
    Func<string, ZeroTierCentral>? centralFactory = null)
{
    private readonly string _branchesFile = JsonFile.PathOf("join", "branches.json");
    private readonly string _historyFile = JsonFile.PathOf("join", "history.json");
    private readonly string _ztFile = JsonFile.PathOf("join", "zerotier.json");
    private readonly string _ztNetworksFile = JsonFile.PathOf("join", "zerotier-networks.json");
    private readonly string _ztAccountsFile = JsonFile.PathOf("join", "zerotier-accounts.json");
    private readonly SemaphoreSlim _gate = new(1, 1);

    // ---------------- branches ----------------

    private List<Branch> LoadBranches() => JsonFile.Load<List<Branch>>(_branchesFile) ?? [];
    public IReadOnlyList<JoinRecord> History() => JsonFile.Load<List<JoinRecord>>(_historyFile) ?? [];

    public IReadOnlyList<BranchView> Branches()
    {
        var history = History();
        var health = Health(LoadBranches(), history).ToDictionary(h => h.BranchId);
        return LoadBranches().OrderBy(b => b.Name, StringComparer.CurrentCultureIgnoreCase).Select(b => View(b, history, health.GetValueOrDefault(b.Id))).ToList();
    }

    private BranchView View(Branch b, IReadOnlyList<JoinRecord> history, BranchHealth? h = null) =>
        new(b.Id, b.Name, b.Prefix, b.OuDn, b.EffectiveConnection == BranchConnections.ZeroTier, b.NextNumber, secrets.Unprotect(b.ProtectedKey) ?? "",
            history.Count(r => r.BranchId == b.Id && r.Status == JoinStatus.Completed), JoinNaming.Format(b.Prefix, b.NextNumber),
            b.EffectiveConnection, b.Subnets, h?.Devices ?? 0, h?.Online ?? 0, h?.LastSeen, b.ZeroTierNetworks, b.EffectiveVpnDevice, b.RoamingZeroTier);

    /// <summary>"192.168.2.0/24", "192.168.2.1/24" → "192.168.2.0/24".</summary>
    public static List<string> CleanSubnets(IEnumerable<string>? input)
    {
        var list = new List<string>();
        foreach (var raw in input ?? [])
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var text = raw.Trim().Contains('/') ? raw.Trim() : raw.Trim() + "/24";
            var slash = text.IndexOf('/');
            if (!IPAddress.TryParse(text[..slash], out var ip) || !int.TryParse(text[(slash + 1)..], out var bits) || bits is < 8 or > 32
                || ip.AddressFamily != AddressFamily.InterNetwork)
                throw new ArgumentException($"'{raw}' is not an IPv4 network (example: 192.168.2.0/24).");
            var net = new IPNetwork(Mask(ip, bits), bits).ToString();
            if (!list.Contains(net)) list.Add(net);
        }
        return list;
    }

    private static IPAddress Mask(IPAddress ip, int bits)
    {
        var b = ip.GetAddressBytes();
        for (var i = 0; i < 4; i++)
        {
            var keep = Math.Clamp(bits - i * 8, 0, 8);
            b[i] &= (byte)(0xFF << (8 - keep));
        }
        return new IPAddress(b);
    }

    public static bool InSubnets(string? ip, IEnumerable<string> subnets) =>
        ip is not null && IPAddress.TryParse(ip, out var a) && subnets.Any(s => IPNetwork.TryParse(s, out var n) && n.Contains(a));

    /// <summary>Last report time of each named agent (machines without a report are skipped).</summary>
    public IReadOnlyList<DateTimeOffset> LastSeenOf(IEnumerable<string> machines)
    {
        var set = new HashSet<string>(machines, StringComparer.OrdinalIgnoreCase);
        return agents.List().Where(a => set.Contains(a.MachineName) && a.LastSeenUtc is not null).Select(a => a.LastSeenUtc!.Value).ToList();
    }

    /// <summary>
    /// Devices of each branch: agents whose address is in the branch's networks, or computers joined through the branch.
    /// Used for the branch status and the "branch unreachable" alert (all its devices silent = VPN/ZeroTier/internet down).
    /// </summary>
    public IReadOnlyList<BranchHealth> Health() => Health(LoadBranches(), History());

    private IReadOnlyList<BranchHealth> Health(IReadOnlyList<Branch> branches, IReadOnlyList<JoinRecord> history)
    {
        var agentList = agents.List();
        var result = new List<BranchHealth>();
        foreach (var b in branches)
        {
            var joined = new HashSet<string>(history.Where(r => r.BranchId == b.Id && r.Status == JoinStatus.Completed).Select(r => r.ComputerName), StringComparer.OrdinalIgnoreCase);
            var members = agentList.Where(a => joined.Contains(a.MachineName)
                || InSubnets(a.LastIp, b.Subnets) || (agents.Get(a.Id)?.Last?.IpAddresses ?? []).Any(ip => InSubnets(ip, b.Subnets))).ToList();
            result.Add(new BranchHealth(b.Id, b.Name, b.EffectiveConnection, members.Count, members.Count(a => a.Online),
                members.Max(a => a.LastSeenUtc), members.Select(a => a.MachineName).Order().ToList(), b.EffectiveVpnDevice));
        }
        return result;
    }

    public async Task<BranchView> CreateBranchAsync(BranchRequest req, CancellationToken ct)
    {
        var name = (req.Name ?? "").Trim();
        if (name.Length is 0 or > 64) throw new ArgumentException("Branch name is required (max 64 characters).");
        var prefix = JoinNaming.ValidatePrefix(req.Prefix);
        await _gate.WaitAsync(ct);
        try
        {
            var list = LoadBranches();
            if (list.Any(b => b.Prefix == prefix)) throw new ArgumentException($"Prefix {prefix} is already used by another branch.");
            var ou = CheckOu(req.OuDn);
            var connection = BranchConnections.Normalize(req.Connection, req.UseZeroTier); // validate everything before touching AD
            var subnets = CleanSubnets(req.Subnets);
            var device = VpnDevices.Normalize(connection, req.VpnDevice);
            var ztNets = CheckNetworks(req.ZeroTierNetworks);
            if (req.CreateOu) ou = await directory.CreateOuAsync(new NewOuRequest(name, ou, "ServerGuard branch computers"), ct);
            var b = new Branch
            {
                Name = name, Prefix = prefix, OuDn = ou, Connection = connection, UseZeroTier = connection == BranchConnections.ZeroTier,
                Subnets = subnets, ProtectedKey = secrets.Protect(NewKey(prefix))!, CreatedUtc = clock.GetUtcNow(),
                VpnDevice = device, ZeroTierNetworks = ztNets, RoamingZeroTier = req.RoamingZeroTier && connection != BranchConnections.ZeroTier,
            };
            list.Add(b);
            JsonFile.Save(_branchesFile, list);
            return View(b, History());
        }
        finally { _gate.Release(); }
    }

    public async Task<BranchView> UpdateBranchAsync(Guid id, BranchRequest req, CancellationToken ct)
    {
        var prefix = JoinNaming.ValidatePrefix(req.Prefix);
        await _gate.WaitAsync(ct);
        try
        {
            var list = LoadBranches();
            var b = list.FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Branch not found.");
            if (list.Any(x => x.Id != id && x.Prefix == prefix)) throw new ArgumentException($"Prefix {prefix} is already used by another branch.");
            var name = (req.Name ?? "").Trim();
            if (name.Length is 0 or > 64) throw new ArgumentException("Branch name is required (max 64 characters).");
            if (prefix != b.Prefix) b.NextNumber = 1;
            b.Name = name;
            b.Prefix = prefix;
            var parentOrOu = CheckOu(req.OuDn);
            var connection = BranchConnections.Normalize(req.Connection, req.UseZeroTier);
            var subnets = CleanSubnets(req.Subnets);
            var device = VpnDevices.Normalize(connection, req.VpnDevice);
            var ztNets = CheckNetworks(req.ZeroTierNetworks);
            b.OuDn = req.CreateOu ? await directory.CreateOuAsync(new NewOuRequest(name, parentOrOu, "ServerGuard branch computers"), ct) : parentOrOu;
            b.Connection = connection;
            b.UseZeroTier = connection == BranchConnections.ZeroTier;
            b.Subnets = subnets;
            b.VpnDevice = device;
            b.ZeroTierNetworks = ztNets;
            b.RoamingZeroTier = req.RoamingZeroTier && connection != BranchConnections.ZeroTier;
            JsonFile.Save(_branchesFile, list);
            return View(b, History());
        }
        finally { _gate.Release(); }
    }

    public bool DeleteBranch(Guid id)
    {
        var list = LoadBranches();
        var removed = list.RemoveAll(b => b.Id == id) > 0;
        if (removed) JsonFile.Save(_branchesFile, list);
        return removed;
    }

    public BranchView RotateKey(Guid id)
    {
        var list = LoadBranches();
        var b = list.FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Branch not found.");
        b.ProtectedKey = secrets.Protect(NewKey(b.Prefix))!;
        JsonFile.Save(_branchesFile, list);
        return View(b, History());
    }

    /// <summary>
    /// Branch PCs must never land in (or under) "Domain Controllers": the Default Domain Controllers Policy applies there,
    /// and it only lets administrators sign in locally (users get refused) and hardens the PC as if it were a DC.
    /// </summary>
    private static string? CheckOu(string? ouDn)
    {
        if (string.IsNullOrWhiteSpace(ouDn)) return null;
        if (ouDn.Contains("OU=Domain Controllers,", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Branch computers cannot go into the Domain Controllers OU (its policy blocks normal users from signing in). Choose the domain root or your own OU.");
        return ouDn.Trim();
    }

    private List<Guid> CheckNetworks(IReadOnlyList<Guid>? ids)
    {
        var known = ZeroTierNetworks().Select(n => n.Id).ToHashSet();
        var list = (ids ?? []).Distinct().ToList();
        if (list.Any(id => !known.Contains(id)))
            throw new ArgumentException("Unknown ZeroTier network (it may have been deleted): refresh the page.");
        return list;
    }

    private static string NewKey(string prefix)
    {
        var hex = Convert.ToHexString(RandomNumberGenerator.GetBytes(10));
        return $"{prefix}-{hex[..5]}-{hex[5..10]}-{hex[10..15]}-{hex[15..]}";
    }

    /// <summary>Reset-and-join jobs (set at startup): their one-time tokens are accepted in place of a branch key.</summary>
    public ResetJoinService? Resets { get; set; }

    private (Branch? Branch, ResetJob? Job) FindByKeyOrToken(string? key)
    {
        if (JoinTokens.IsToken(key))
        {
            var job = Resets?.JobForToken(key);
            return job is null ? (null, null) : (LoadBranches().FirstOrDefault(b => b.Id == job.BranchId), job);
        }
        return (FindByKey(key), null);
    }

    /// <summary>The branch's next computer name, reserved now (the counter moves on) for a PC that will join later.</summary>
    public async Task<string> ReserveNameAsync(Guid branchId, CancellationToken ct)
    {
        var existing = (await directory.GetComputersAsync(ct)).Select(c => c.Name).ToList();
        await _gate.WaitAsync(ct);
        try
        {
            var branches = LoadBranches();
            var b = branches.FirstOrDefault(x => x.Id == branchId) ?? throw new KeyNotFoundException("Branch not found.");
            var reserved = Resets?.Jobs().Where(j => ResetJobStates.IsOpen(j.State)).Select(j => j.NewName) ?? [];
            (var name, var number) = JoinNaming.Next(b.Prefix, b.NextNumber, existing.Concat(reserved));
            b.NextNumber = number + 1;
            JsonFile.Save(_branchesFile, branches);
            return name;
        }
        finally { _gate.Release(); }
    }

    /// <summary>
    /// The ZeroTier network a reset PC joins again: the one it joined through this server if it is one of the branch's (its
    /// identity is kept, so it is already approved), else the branch's first network with room. Null when the branch does not
    /// use ZeroTier and the PC did not have it.
    /// </summary>
    public string? ResetZeroTierNetwork(Guid branchId, string computerName, bool hadZeroTier)
    {
        var b = LoadBranches().FirstOrDefault(x => x.Id == branchId) ?? throw new KeyNotFoundException("Branch not found.");
        if (b.EffectiveConnection != BranchConnections.ZeroTier && !hadZeroTier) return null;
        var all = ZeroTierNetworks();
        var nets = b.ZeroTierNetworks.Count > 0 ? b.ZeroTierNetworks.Select(id => all.FirstOrDefault(n => n.Id == id)).OfType<ZeroTierNetwork>().ToList() : all.ToList();
        var history = History();
        var current = history.LastOrDefault(r => r.Status == JoinStatus.Completed && r.ComputerName.Equals(computerName, StringComparison.OrdinalIgnoreCase)
            && r.ZeroTierNetworkId is not null)?.ZeroTierNetworkId;
        if (current is not null && nets.Any(n => n.NetworkId == current)) return current;
        return nets.FirstOrDefault(n => n.MaxDevices is not { } max || UsedFromHistory(n, history) < max)?.NetworkId;
    }

    private Branch? FindByKey(string? key)
    {
        var k = Encoding.UTF8.GetBytes((key ?? "").Trim().ToUpperInvariant());
        Branch? found = null;
        foreach (var b in LoadBranches()) // compare against every branch (no early exit) in constant time
            if (CryptographicOperations.FixedTimeEquals(k, Encoding.UTF8.GetBytes((secrets.Unprotect(b.ProtectedKey) ?? "").ToUpperInvariant()))) found = b;
        return found;
    }

    // ---------------- join requests (from ServerGuard.Join.exe) ----------------

    /// <param name="serverAddress">The address the PC used to reach this server (also its DNS server when this is a DC).</param>
    public async Task<JoinResponse> RequestAsync(JoinRequest req, string? clientIp, string agentServerUrl, string? serverAddress, string? thumbprint, CancellationToken ct)
    {
        var (branch, job) = FindByKeyOrToken(req.Key);
        if (branch is null) throw new JoinDeniedException("Invalid join key.");
        if (req.Edition is { } ed && (ed.Contains("Core", StringComparison.OrdinalIgnoreCase) || ed.Contains("Home", StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException($"Windows {ed} (Home) cannot join a domain. Upgrade to Pro/Enterprise first.");

        var info = await domain.GetDomainInfoAsync(ct);
        await _gate.WaitAsync(ct);
        try
        {
            var history = JsonFile.Load<List<JoinRecord>>(_historyFile) ?? [];
            var now = clock.GetUtcNow();
            // The same PC asking again (tool re-run, reboot before apply): give it the same name again.
            var previous = history.LastOrDefault(r => r.BranchId == branch.Id && r.Status == JoinStatus.Provisioned
                && now - r.RequestedUtc < TimeSpan.FromHours(24) && SameDevice(r, req));
            string name;
            var branches = LoadBranches();
            var b = branches.First(x => x.Id == branch.Id);
            if (job is not null)
            {
                // Reset and join: the name was reserved (or kept) when the reset was asked for; retries of the same job reuse the account.
                name = job.NewName;
                previous ??= history.LastOrDefault(r => r.Id == job.JoinRequestId);
            }
            else if (previous is not null) name = previous.ComputerName;
            else
            {
                var existing = (await directory.GetComputersAsync(ct)).Select(c => c.Name);
                (name, var number) = JoinNaming.Next(b.Prefix, b.NextNumber, existing);
                b.NextNumber = number + 1;
            }

            CheckOu(b.OuDn); // a branch saved by an older version may still point into Domain Controllers
            var keep = job?.KeepName == true; // existing computer account: same name, stays in its OU and groups
            var blob = await provisioner.ProvisionAsync(info.DnsRoot, name, keep ? null : b.OuDn, reuse: keep || previous is not null, ct);
            JsonFile.Save(_branchesFile, branches);

            var record = previous ?? new JoinRecord { Id = Guid.NewGuid(), BranchId = b.Id };
            record.Branch = b.Name;
            record.ComputerName = name;
            record.PreviousName = Clip(req.CurrentName, 64);
            record.Os = Clip(req.Os, 128);
            record.Serial = Clip(req.Serial, 64);
            record.Macs = req.Macs.Take(8).Select(m => Clip(m, 32)!).ToList();
            record.ZeroTierNodeId = ZeroTierIds.IsNodeId(req.ZeroTierNodeId) ? req.ZeroTierNodeId : null;
            var nwid = req.ZeroTierNetworkId?.Trim().ToLowerInvariant();
            record.ZeroTierNetworkId = ZeroTierIds.IsNetworkId(nwid) ? nwid
                : record.ZeroTierNodeId is not null && ZeroTierNetworks() is [var only] ? only.NetworkId : null; // join tool < 1.8.0
            
            record.Ip = clientIp;
            record.Status = JoinStatus.Provisioned;
            record.Message = null;
            record.RequestedUtc = now;
            if (previous is null) history.Add(record);
            if (history.Count > 2000) history.RemoveRange(0, history.Count - 2000);
            JsonFile.Save(_historyFile, history);
            if (job is not null) Resets?.OnJoinProvisioned(job.Id, record.Id);

            var dns = new List<string>();
            if (serverAddress is not null && IPAddress.TryParse(serverAddress, out var sa) && !IPAddress.IsLoopback(sa)
                && info.DomainControllers.Any(dc => dc.HostName.StartsWith(Environment.MachineName + ".", StringComparison.OrdinalIgnoreCase)))
                dns.Add(sa.ToString()); // this server is a DC: the address the PC reached it on is also its DNS server
            // Other DCs only when the PC can reach them directly (same subnet): a branch PC on ZeroTier cannot reach the
            // head office LAN address, and an unreachable DNS server makes lookups fail or fall through to the internet.
            var reachableOnly = dns.Count > 0;
            dns.AddRange(info.DomainControllers.Select(dc => dc.IPv4Address).OfType<string>()
                .Where(ip => !dns.Contains(ip) && (!reachableOnly || SameSubnet(ip, clientIp))));

            logger.LogInformation("Join provisioned: {Name} in {Ou} for branch {Branch} (was {Old}, from {Ip})", name, b.OuDn, b.Name, req.CurrentName, clientIp);
            return new JoinResponse(record.Id, name, info.DnsRoot, b.OuDn, Convert.ToBase64String(blob), dns,
                agentServerUrl, agents.EnrollmentKey(), thumbprint);
        }
        finally { _gate.Release(); }
    }

    public async Task<JoinRecord> CompleteAsync(JoinCompletion c, CancellationToken ct)
    {
        var (branch, job) = FindByKeyOrToken(c.Key);
        if (branch is null) throw new JoinDeniedException("Invalid join key.");
        JoinRecord record;
        await _gate.WaitAsync(ct);
        try
        {
            var history = JsonFile.Load<List<JoinRecord>>(_historyFile) ?? [];
            record = history.FirstOrDefault(r => r.Id == c.RequestId && r.BranchId == branch.Id) ?? throw new KeyNotFoundException("Join request not found.");
            if (job is not null && job.JoinRequestId != record.Id) throw new JoinDeniedException("This join request does not belong to the token's reset.");
            record.Status = c.Success ? JoinStatus.Completed : JoinStatus.Failed;
            record.Message = Clip(c.Message, 1000);
            record.CompletedUtc = clock.GetUtcNow();
            JsonFile.Save(_historyFile, history);
        }
        finally { _gate.Release(); }
        if (job is not null) Resets?.OnJoinCompleted(job.Id, c.Success, c.Message);

        // Label the PC in the ZeroTier controller with its new computer name.
        if (c.Success && record.ZeroTierNodeId is { } node && ZeroTierNetworks().FirstOrDefault(n => n.NetworkId == record.ZeroTierNetworkId) is { } zt
            && Controller(zt) is { } ctl)
        {
            try { await ctl.SetNameAsync(zt.NetworkId, node, record.ComputerName, ct); }
            catch (ZeroTierException ex) { logger.LogInformation("Could not rename ZeroTier member {Node}: {Error}", node, ex.Message); }
        }
        return record;
    }

    private static bool SameDevice(JoinRecord r, JoinRequest req)
    {
        static bool Real(string? s) => s is { Length: > 3 } && !s.Contains("O.E.M", StringComparison.OrdinalIgnoreCase)
            && !s.Contains("Default", StringComparison.OrdinalIgnoreCase) && !s.Contains("Serial Number", StringComparison.OrdinalIgnoreCase)
            && s.Any(char.IsLetterOrDigit) && s.Distinct().Count() > 1;
        if (Real(r.Serial) && Real(req.Serial) && string.Equals(r.Serial, req.Serial, StringComparison.OrdinalIgnoreCase)) return true;
        return req.Macs.Any(m => r.Macs.Contains(m, StringComparer.OrdinalIgnoreCase));
    }

    /// <summary>Same /24 (IPv4) — the common branch/office LAN size; good enough to tell "reachable directly".</summary>
    public static bool SameSubnet(string a, string? b) =>
        b is not null && IPAddress.TryParse(a, out var x) && IPAddress.TryParse(b, out var y)
        && x.AddressFamily == AddressFamily.InterNetwork && y.AddressFamily == AddressFamily.InterNetwork
        && x.GetAddressBytes().AsSpan(0, 3).SequenceEqual(y.GetAddressBytes().AsSpan(0, 3));

    private static string? Clip(string? s, int max) => s is null ? null : s.Length <= max ? s.Trim() : s[..max].Trim();

    // ---------------- ZeroTier (one or more networks) ----------------

    private static readonly SemaphoreSlim ZtGate = new(1, 1);

    /// <summary>All ZeroTier networks; the single network of 1.2-1.7 (join/zerotier.json) is migrated on first read.</summary>
    public IReadOnlyList<ZeroTierNetwork> ZeroTierNetworks()
    {
        if (JsonFile.Load<List<ZeroTierNetwork>>(_ztNetworksFile) is { } list) return MigrateTokensToAccounts(list);
        var legacy = JsonFile.Load<ZeroTierSettings>(_ztFile);
        var migrated = new List<ZeroTierNetwork>();
        if (legacy is { Mode: "manual" or "central" or "selfHosted", NetworkId: { } id } && ZeroTierIds.IsNetworkId(id))
        {
            migrated.Add(new ZeroTierNetwork
            {
                Name = "ZeroTier", Mode = legacy.Mode, NetworkId = id, ControllerUrl = legacy.ControllerUrl, ProtectedToken = legacy.ProtectedToken,
                ServerAddress = legacy.ServerAddress, RejectedNodes = legacy.RejectedNodes,
            });
            // Joins recorded before 1.8.0 all used this network.
            var history = JsonFile.Load<List<JoinRecord>>(_historyFile) ?? [];
            foreach (var r in history.Where(r => r.ZeroTierNodeId is not null && r.ZeroTierNetworkId is null)) r.ZeroTierNetworkId = id;
            JsonFile.Save(_historyFile, history);
        }
        JsonFile.Save(_ztNetworksFile, migrated);
        return MigrateTokensToAccounts(migrated);
    }

    public ZeroTierNetwork Network(Guid id) => ZeroTierNetworks().FirstOrDefault(n => n.Id == id) ?? throw new KeyNotFoundException("ZeroTier network not found.");

    public IReadOnlyList<ZeroTierNetworkView> ZeroTierViews()
    {
        var history = History();
        return ZeroTierNetworks().Select(n => View(n, history)).ToList();
    }

    private ZeroTierNetworkView View(ZeroTierNetwork n, IReadOnlyList<JoinRecord> history) =>
        new(n.Id, n.Name, n.Mode, n.NetworkId, n.ControllerUrl, HasToken(n), n.ServerAddress, n.MaxDevices, UsedFromHistory(n, history),
            n.Mode == "central" ? n.AccountId : null);

    /// <summary>Devices joined through ServerGuard on this network, plus this server when it is a member.</summary>
    private int UsedFromHistory(ZeroTierNetwork n, IReadOnlyList<JoinRecord> history) =>
        history.Where(r => r.Status == JoinStatus.Completed && r.ZeroTierNetworkId == n.NetworkId)
            .Select(r => r.ZeroTierNodeId ?? r.ComputerName).Distinct(StringComparer.OrdinalIgnoreCase).Count()
        + (ServerZeroTierAddress(n) is not null ? 1 : 0);

    public async Task<ZeroTierNetworkView> SaveZeroTierNetworkAsync(Guid? id, ZeroTierNetworkUpdate u, CancellationToken ct)
    {
        var mode = u.Mode is "manual" or "central" or "selfHosted" ? u.Mode : throw new ArgumentException("Mode must be manual, central or selfHosted.");
        var nwid = (u.NetworkId ?? "").Trim().ToLowerInvariant();
        if (!ZeroTierIds.IsNetworkId(nwid)) throw new ArgumentException("The network ID must be 16 hex characters (from ZeroTier).");
        string? url = null;
        if (mode == "selfHosted")
        {
            if (!Uri.TryCreate(u.ControllerUrl?.Trim(), UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
                throw new ArgumentException("Controller URL must look like http://controller:9993");
            url = uri.ToString().TrimEnd('/');
        }
        var address = u.ServerAddress?.Trim();
        if (!string.IsNullOrEmpty(address) && !IPAddress.TryParse(address, out _)) throw new ArgumentException("Server ZeroTier address must be an IP address.");
        if (u.MaxDevices is < 1 or > 100000) throw new ArgumentException("Device limit must be empty or a positive number.");

        await ZtGate.WaitAsync(ct);
        try
        {
            var list = ZeroTierNetworks().ToList();
            var n = id is { } x ? list.FirstOrDefault(m => m.Id == x) ?? throw new KeyNotFoundException("ZeroTier network not found.") : new ZeroTierNetwork();
            if (list.Any(m => m.Id != n.Id && m.NetworkId == nwid)) throw new ArgumentException($"The network {nwid} is already added.");
            if (n.NetworkId != nwid) n.RejectedNodes = [];
            var name = (u.Name ?? "").Trim();
            n.Name = name.Length == 0 ? $"ZeroTier {list.Count + (id is null ? 1 : 0)}" : name.Length > 64 ? name[..64] : name;
            n.Mode = mode;
            n.NetworkId = nwid;
            n.ControllerUrl = url;
            var accounts = ZeroTierAccounts().ToList();
            if (mode == "central")
            {
                n.AccountId = AccountFor(accounts, u.AccountId, u.Token, n.AccountId, n.Name);
                n.ProtectedToken = null; // the account holds the token
            }
            else
            {
                n.AccountId = null;
                if (mode == "selfHosted" && !string.IsNullOrWhiteSpace(u.Token)) n.ProtectedToken = secrets.Protect(u.Token.Trim());
                if (mode == "manual") n.ProtectedToken = null; // manual approval: no API access is kept
            }
            n.ServerAddress = string.IsNullOrEmpty(address) ? null : address;
            n.MaxDevices = u.MaxDevices;
            if (id is null) list.Add(n);
            JsonFile.Save(_ztNetworksFile, list);
            JsonFile.Save(_ztAccountsFile, accounts);
            return View(n, History());
        }
        finally { ZtGate.Release(); }
    }

    public async Task<bool> DeleteZeroTierNetworkAsync(Guid id, CancellationToken ct)
    {
        await ZtGate.WaitAsync(ct);
        try
        {
            var list = ZeroTierNetworks().ToList();
            if (list.RemoveAll(n => n.Id == id) == 0) return false;
            JsonFile.Save(_ztNetworksFile, list);
        }
        finally { ZtGate.Release(); }
        await _gate.WaitAsync(ct);
        try
        {
            var branches = LoadBranches();
            foreach (var b in branches) b.ZeroTierNetworks.Remove(id);
            JsonFile.Save(_branchesFile, branches);
        }
        finally { _gate.Release(); }
        return true;
    }

    private IZeroTierController? Controller(ZeroTierNetwork n)
    {
        if (n.Mode == "manual") return null;
        if (controllerFactory is not null) return controllerFactory(n);
        var token = Token(n);
        if (token is null) return null;
        return n.Mode switch
        {
            "central" => Central(token),
            "selfHosted" when n.ControllerUrl is { } url => new ZeroTierSelfHosted(url, token),
            _ => null,
        };
    }

    private (ZeroTierNetwork Network, IZeroTierController Controller) RequireController(Guid id)
    {
        var n = Network(id);
        if (n.Mode == "manual")
            throw new InvalidOperationException($"ZeroTier approval for {n.Name} is manual: approve devices on my.zerotier.com (Network > Members > Auth), or add an API token.");
        return Controller(n) is { } c ? (n, c) : throw new InvalidOperationException($"The API token of {n.Name} is missing (Join devices > ZeroTier).");
    }

    public async Task<ZtNetwork> TestZeroTierAsync(Guid id, CancellationToken ct)
    {
        var (n, c) = RequireController(id);
        return await c.GetNetworkAsync(n.NetworkId, ct);
    }

    public async Task<IReadOnlyList<ZtMember>> MembersAsync(Guid id, CancellationToken ct)
    {
        var (n, c) = RequireController(id);
        var members = await c.ListMembersAsync(n.NetworkId, ct);
        return members.Where(m => !n.RejectedNodes.Contains(m.NodeId)).OrderBy(m => m.Authorized).ThenByDescending(m => m.LastSeen).ToList();
    }

    public async Task ApproveAsync(Guid id, string nodeId, CancellationToken ct)
    {
        if (!ZeroTierIds.IsNodeId(nodeId)) throw new ArgumentException("Invalid ZeroTier node ID.");
        var (n, c) = RequireController(id);
        await c.AuthorizeAsync(n.NetworkId, nodeId, true, "joining", ct);
    }

    public async Task RejectAsync(Guid id, string nodeId, CancellationToken ct)
    {
        if (!ZeroTierIds.IsNodeId(nodeId)) throw new ArgumentException("Invalid ZeroTier node ID.");
        var (n, c) = RequireController(id);
        await c.AuthorizeAsync(n.NetworkId, nodeId, false, null, ct);
        await ZtGate.WaitAsync(ct);
        try
        {
            var list = ZeroTierNetworks().ToList();
            if (list.FirstOrDefault(x => x.Id == id) is { } stored && !stored.RejectedNodes.Contains(nodeId)) stored.RejectedNodes.Add(nodeId);
            JsonFile.Save(_ztNetworksFile, list);
        }
        finally { ZtGate.Release(); }
    }

    /// <summary>
    /// ZeroTier join commands for a branch: its networks in order (all networks when none is chosen). The first one that has a
    /// server address and is not full is the recommended one; full networks (free plan limit) are skipped.
    /// </summary>
    public async Task<IReadOnlyList<ZtJoinOption>> ZeroTierOptionsAsync(Guid branchId, Func<string, string> command, CancellationToken ct)
    {
        var b = LoadBranches().FirstOrDefault(x => x.Id == branchId) ?? throw new KeyNotFoundException("Branch not found.");
        var all = ZeroTierNetworks();
        var nets = b.ZeroTierNetworks.Count > 0 ? b.ZeroTierNetworks.Select(id => all.FirstOrDefault(n => n.Id == id)).OfType<ZeroTierNetwork>().ToList() : all.ToList();
        var history = History();
        var result = new List<ZtJoinOption>();
        foreach (var n in nets)
        {
            var used = UsedFromHistory(n, history);
            if (Controller(n) is { } c)
            {
                // The controller knows every member (also ones added by hand): more exact than our own history.
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(TimeSpan.FromSeconds(8));
                    used = Math.Max(used, (await c.ListMembersAsync(n.NetworkId, cts.Token)).Count(m => m.Authorized));
                }
                catch (Exception ex) when (ex is ZeroTierException or OperationCanceledException or HttpRequestException) { }
            }
            var full = n.MaxDevices is { } max && used >= max;
            var address = ServerZeroTierAddress(n);
            result.Add(new ZtJoinOption(n.Id, n.Name, n.NetworkId, address is null ? null : command(address) + $" --zerotier {n.NetworkId}",
                address is null ? "serverNotOnZeroTier" : full ? "full" : null, used, n.MaxDevices, full, n.Mode == "manual"));
        }
        return result;
    }

    /// <summary>
    /// This server's office-network address (what PCs in a VPN branch reach over the site-to-site tunnel): its IPv4 as a
    /// domain controller in AD, else the first non-ZeroTier address with a default gateway.
    /// </summary>
    public async Task<string?> ServerLanAddressAsync(CancellationToken ct)
    {
        try
        {
            var info = await domain.GetDomainInfoAsync(ct);
            var me = info.DomainControllers.FirstOrDefault(dc => dc.HostName.StartsWith(Environment.MachineName + ".", StringComparison.OrdinalIgnoreCase));
            if (me?.IPv4Address is { Length: > 0 } ip) return ip;
        }
        catch (Exception ex) when (ex is Core.Execution.PowerShellExecutionException or DirectoryValidationException or InvalidOperationException) { }
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && !n.Description.Contains("ZeroTier", StringComparison.OrdinalIgnoreCase)
                        && n.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork))
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address))?.Address.ToString();
    }

    /// <summary>The address branch PCs use to reach this server on a ZeroTier network (setting, else this network's local adapter).</summary>
    public string? ServerZeroTierAddress(ZeroTierNetwork n) => n.ServerAddress ?? ZeroTierNic(n.NetworkId)?.Address;

    private sealed record ZtNic(string Alias, string? Address, int? Index, string? NetworkId);

    /// <summary>Every ZeroTier adapter on this server. Its alias contains "[network id]" (PowerShell would read the brackets as a
    /// wildcard, so callers use the index).</summary>
    private static List<ZtNic> ZeroTierNics()
    {
        var list = new List<ZtNic>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!nic.Description.Contains("ZeroTier", StringComparison.OrdinalIgnoreCase) && !nic.Name.Contains("ZeroTier", StringComparison.OrdinalIgnoreCase)) continue;
            var props = nic.GetIPProperties();
            var ip = props.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString();
            int? index = null;
            try { index = props.GetIPv4Properties()?.Index; } catch (NetworkInformationException) { }
            list.Add(new ZtNic(nic.Name, ip, index, NetworkIdOf(nic.Name)));
        }
        return list;
    }

    /// <summary>"ZeroTier One [8056c2e21c5e7a01]" → "8056c2e21c5e7a01".</summary>
    public static string? NetworkIdOf(string alias)
    {
        var open = alias.LastIndexOf('[');
        var close = alias.LastIndexOf(']');
        if (open < 0 || close <= open) return null;
        var id = alias[(open + 1)..close].Trim().ToLowerInvariant();
        return ZeroTierIds.IsNetworkId(id) ? id : null;
    }

    /// <summary>This network's adapter; when adapters carry no network ID in their name and there is only one, that one.</summary>
    private static ZtNic? ZeroTierNic(string networkId)
    {
        var nics = ZeroTierNics();
        return nics.FirstOrDefault(n => n.NetworkId == networkId) ?? (nics is [{ NetworkId: null } only] ? only : null);
    }

    public async Task<ServerZeroTierStatus> ServerStatusAsync(CancellationToken ct)
    {
        string? dom = null, err = null;
        var isDc = false;
        try
        {
            var info = await domain.GetDomainInfoAsync(ct);
            dom = info.DnsRoot;
            isDc = info.DomainControllers.Any(dc => dc.HostName.StartsWith(Environment.MachineName + ".", StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex) when (ex is Core.Execution.PowerShellExecutionException or DirectoryValidationException or InvalidOperationException) { err = ex.Message; }
        var health = OperatingSystem.IsWindows() ? await ZeroTierHealthAsync(ct) : [];
        var nets = new List<ZtNetworkStatus>();
        foreach (var n in ZeroTierNetworks())
        {
            var nic = ZeroTierNic(n.NetworkId);
            nets.Add(new ZtNetworkStatus(n.Id, n.Name, n.NetworkId, nic is not null, nic?.Alias, n.ServerAddress ?? nic?.Address,
                nic?.Index is { } index ? await CategoryAsync(index, ct) : null, health.GetValueOrDefault(n.NetworkId)));
        }
        return new ServerZeroTierStatus(OperatingSystem.IsWindows() && ZeroTierLocal.Installed, isDc, dom, err, nets);
    }

    private async Task<string?> CategoryAsync(int index, CancellationToken ct)
    {
        var r = await domain.RunAsync(Core.Execution.PsCommand.Of("Get-NetConnectionProfile").FromModule("NetConnection").With("InterfaceIndex", index), ct);
        return r.Success ? r.Objects.FirstOrDefault()?.GetValueOrDefault("NetworkCategory")?.ToString() switch
        {
            "0" => "Public", "1" => "Private", "2" => "DomainAuthenticated", var other => other, // CIM returns the enum as a number
        } : null;
    }

    /// <summary>Health of ZeroTier on this server, per configured network ID.</summary>
    public async Task<Dictionary<string, ZtServerHealth>> ZeroTierHealthAsync(CancellationToken ct)
    {
        var result = new Dictionary<string, ZtServerHealth>();
        if (!OperatingSystem.IsWindows()) return result;
        foreach (var n in ZeroTierNetworks()) result[n.NetworkId] = await ZeroTierLocal.CheckAsync(n.NetworkId, clock, ct);
        return result;
    }

    /// <summary>ZeroTier adapters start as "Public", where the ServerGuard firewall rule (Domain/Private) does not apply. Fixes all of them.</summary>
    public async Task<int> SetZeroTierPrivateAsync(CancellationToken ct)
    {
        var nics = ZeroTierNics().Where(n => n.Index is not null).ToList();
        if (nics.Count == 0) throw new InvalidOperationException("No ZeroTier adapter on this server. Install ZeroTier One here and join the network first.");
        var changed = 0;
        foreach (var nic in nics)
        {
            if (await CategoryAsync(nic.Index!.Value, ct) != "Public") continue;
            var r = await domain.RunAsync(Core.Execution.PsCommand.Of("Set-NetConnectionProfile").FromModule("NetConnection")
                .With("InterfaceIndex", nic.Index.Value).With("NetworkCategory", "Private"), ct);
            if (!r.Success) throw new InvalidOperationException(string.Join("; ", r.Errors));
            changed++;
        }
        return changed;
    }
}
