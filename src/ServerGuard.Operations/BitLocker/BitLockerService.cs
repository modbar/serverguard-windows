using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Operations;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Operations.BitLocker;

public sealed record BitLockerSettings(bool AutoEncrypt = false, bool EncryptDataDrives = true, bool IncludeServers = false);

public sealed record BitLockerEnableRequest(IReadOnlyList<string> TargetDns);

public sealed record BitLockerEncryptRequest(IReadOnlyList<Guid> AgentIds);

public static class BitLockerStatuses
{
    public const string Encrypted = "encrypted";
    public const string Encrypting = "encrypting";
    public const string Requested = "requested";
    public const string Suspended = "suspended";
    public const string KeyMissing = "keyMissing";
    public const string NotEncrypted = "notEncrypted";
    public const string NoTpm = "noTpm";
    public const string Error = "error";
    public const string Unknown = "unknown";
}

public sealed record BitLockerRow(
    Guid AgentId, string Machine, bool Online, string? Os, bool IsServer, bool? TpmReady, BitLockerVolume? System, int DataEncrypted, int DataTotal,
    IReadOnlyList<string> KeyIds, bool? KeysInAd, bool Requested, string? LastError, DateTimeOffset? ReportedUtc, string Status);

public sealed record BitLockerOverview(
    bool PolicyDeployed, IReadOnlyList<string> LinkedTo, BitLockerSettings Settings, int Devices, int Encrypted, int Encrypting, int NotEncrypted, int NoTpm,
    int KeyMissing, IReadOnlyList<BitLockerRow> Rows, string? AdError);

public sealed record RecoveryKey(string Computer, string KeyId, string Password, DateTimeOffset? Created);

/// <summary>
/// BitLocker across the agents: a policy that lets computers back up their recovery keys to Active Directory, the order to
/// encrypt (all workstations automatically, or picked computers), the state of every drive, and the recovery key when a
/// PC asks for it (searchable by the key ID shown on the blue recovery screen; every view is audited).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class BitLockerService(IPowerShellExecutor ps, AgentRegistry agents, AlertService alerts, TimeProvider clock)
{
    public const string GpoName = "ServerGuard BitLocker";
    public const string PolicyKey = @"HKLM\SOFTWARE\Policies\Microsoft\FVE";
    private const string Ad = "ActiveDirectory";

    /// <summary>
    /// Recovery keys (48-digit password and key package) go to AD for system and fixed data drives; XTS-AES 256 for internal
    /// drives, AES-CBC 256 for removable ones (readable on older Windows). Encryption is NOT blocked when the AD backup fails:
    /// the agent backs the key up itself and the dashboard shows any computer whose key is not in AD.
    /// </summary>
    public static readonly IReadOnlyList<(string Name, int Value)> PolicyValues =
    [
        ("OSRecovery", 1), ("OSManageDRA", 1), ("OSRecoveryPassword", 2), ("OSRecoveryKey", 2), ("OSHideRecoveryPage", 0),
        ("OSActiveDirectoryBackup", 1), ("OSActiveDirectoryInfoToStore", 1), ("OSRequireActiveDirectoryBackup", 0),
        ("FDVRecovery", 1), ("FDVManageDRA", 1), ("FDVRecoveryPassword", 2), ("FDVRecoveryKey", 2), ("FDVHideRecoveryPage", 0),
        ("FDVActiveDirectoryBackup", 1), ("FDVActiveDirectoryInfoToStore", 1), ("FDVRequireActiveDirectoryBackup", 0),
        ("EncryptionMethodWithXtsOs", 7), ("EncryptionMethodWithXtsFdv", 7), ("EncryptionMethodWithXtsRdv", 4),
    ];

    private sealed class State
    {
        public Guid? GpoId { get; set; }
        public List<string> LinkedTo { get; set; } = [];
        public BitLockerSettings Settings { get; set; } = new();
        public Dictionary<string, DateTimeOffset> Requested { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, Device> Devices { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    public sealed class Device
    {
        public AgentBitLockerReport? Report { get; set; }
        public DateTimeOffset? ReportedUtc { get; set; }
    }

    private readonly string _file = JsonFile.PathOf("operations", "bitlocker.json");
    private readonly Lock _gate = new();
    private State? _state;
    private State St => _state ??= Normalize(JsonFile.Load<State>(_file) ?? new State());

    private static State Normalize(State s)
    {
        s.Requested = new(s.Requested, StringComparer.OrdinalIgnoreCase);
        s.Devices = new(s.Devices, StringComparer.OrdinalIgnoreCase);
        return s;
    }

    private void Save() => JsonFile.Save(_file, St);

    public static bool IsServerOs(string? os) => os?.Contains("Server", StringComparison.OrdinalIgnoreCase) == true;

    // ---------------- agent side ----------------

    public AgentBitLockerOrders Orders(string machine, string? os)
    {
        lock (_gate)
        {
            var s = St;
            if (s.GpoId is null) return new AgentBitLockerOrders(false, false); // no AD backup policy yet: never encrypt
            var system = s.Requested.ContainsKey(machine) || (s.Settings.AutoEncrypt && (s.Settings.IncludeServers || !IsServerOs(os)));
            return new AgentBitLockerOrders(system, system && s.Settings.EncryptDataDrives);
        }
    }

    public void Accept(string machine, AgentBitLockerReport report)
    {
        lock (_gate)
        {
            var s = St;
            s.Devices[machine] = new Device { Report = report, ReportedUtc = clock.GetUtcNow() };
            // The request is done once the system drive is no longer plain.
            if (report.Volumes.FirstOrDefault(v => v.Type == "OperatingSystem") is { Status: not "FullyDecrypted" }) s.Requested.Remove(machine);
            Save();
        }
        var key = $"bitlocker-failed:{machine.ToUpperInvariant()}";
        if (report.LastError is { } e) alerts.Raise(key, Severity.Warning, "security", $"BitLocker problem on {machine}", e, machine);
        else alerts.Resolve(key);
    }

    // ---------------- dashboard ----------------

    /// <summary>The single status of a computer, most urgent first (pure, unit-tested).</summary>
    public static string Classify(AgentBitLockerReport? r, bool requested, bool? keysInAd)
    {
        if (r is null) return requested ? BitLockerStatuses.Requested : BitLockerStatuses.Unknown;
        var system = r.Volumes.FirstOrDefault(v => v.Type == "OperatingSystem");
        if (system is null) return BitLockerStatuses.Unknown;
        if (system.Status is "EncryptionInProgress" || r.Encrypting) return BitLockerStatuses.Encrypting;
        if (system.Status == "FullyDecrypted")
        {
            if (r.LastError is not null) return BitLockerStatuses.Error;
            if (!r.TpmPresent || !r.TpmReady) return BitLockerStatuses.NoTpm;
            return requested ? BitLockerStatuses.Requested : BitLockerStatuses.NotEncrypted;
        }
        if (keysInAd == false) return BitLockerStatuses.KeyMissing;
        if (system.Protection != "On") return BitLockerStatuses.Suspended;
        return BitLockerStatuses.Encrypted;
    }

    /// <summary>Coverage for the security assessment (no AD lookup): workstations reporting, and how many have the system drive protected.</summary>
    public (int Reporting, int Protected) Coverage()
    {
        lock (_gate)
        {
            var list = agents.List().Where(a => !IsServerOs(a.Os)).Select(a => St.Devices.GetValueOrDefault(a.MachineName)?.Report).OfType<AgentBitLockerReport>().ToList();
            return (list.Count, list.Count(r => r.Volumes.Any(v => v.Type == "OperatingSystem" && v.Status == "FullyEncrypted" && v.Protection == "On")));
        }
    }

    public async Task<BitLockerOverview> OverviewAsync(CancellationToken ct)
    {
        Dictionary<string, HashSet<string>>? index = null;
        string? adError = null;
        try { index = await EscrowIndexAsync(ct); }
        catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException) { adError = ex.Message; }

        State snapshot;
        lock (_gate) snapshot = new State
        {
            GpoId = St.GpoId, LinkedTo = [.. St.LinkedTo], Settings = St.Settings,
            Requested = new(St.Requested, StringComparer.OrdinalIgnoreCase), Devices = new(St.Devices, StringComparer.OrdinalIgnoreCase),
        };
        var rows = agents.List().Select(a =>
        {
            var r = snapshot.Devices.GetValueOrDefault(a.MachineName)?.Report;
            var keys = r?.Volumes.Where(v => !v.Removable).SelectMany(v => v.RecoveryKeyIds).Distinct(StringComparer.OrdinalIgnoreCase).ToList() ?? [];
            bool? inAd = index is null || keys.Count == 0 ? null
                : index.TryGetValue(a.MachineName.ToUpperInvariant(), out var set) && keys.All(set.Contains);
            var requested = snapshot.Requested.ContainsKey(a.MachineName);
            var data = r?.Volumes.Where(v => v.Type == "Data" && !v.Removable).ToList() ?? [];
            return new BitLockerRow(a.Id, a.MachineName, a.Online, a.Os, IsServerOs(a.Os), r is null ? null : r.TpmPresent && r.TpmReady,
                r?.Volumes.FirstOrDefault(v => v.Type == "OperatingSystem"), data.Count(v => v.Status != "FullyDecrypted"), data.Count, keys, inAd, requested,
                r?.LastError, snapshot.Devices.GetValueOrDefault(a.MachineName)?.ReportedUtc, Classify(r, requested, inAd));
        }).OrderBy(r => Array.IndexOf(Order, r.Status)).ThenBy(r => r.Machine, StringComparer.OrdinalIgnoreCase).ToList();
        return new BitLockerOverview(snapshot.GpoId is not null, snapshot.LinkedTo, snapshot.Settings, rows.Count,
            rows.Count(r => r.Status == BitLockerStatuses.Encrypted), rows.Count(r => r.Status == BitLockerStatuses.Encrypting),
            rows.Count(r => r.Status is BitLockerStatuses.NotEncrypted or BitLockerStatuses.Requested or BitLockerStatuses.Error),
            rows.Count(r => r.Status == BitLockerStatuses.NoTpm), rows.Count(r => r.Status == BitLockerStatuses.KeyMissing), rows, adError);
    }

    private static readonly string[] Order =
    [
        BitLockerStatuses.KeyMissing, BitLockerStatuses.Error, BitLockerStatuses.Suspended, BitLockerStatuses.NotEncrypted, BitLockerStatuses.Requested,
        BitLockerStatuses.Encrypting, BitLockerStatuses.NoTpm, BitLockerStatuses.Unknown, BitLockerStatuses.Encrypted,
    ];

    public BitLockerSettings SaveSettings(BitLockerSettings s)
    {
        lock (_gate)
        {
            if (s.AutoEncrypt && St.GpoId is null)
                throw new InvalidOperationException("Deploy the BitLocker policy first, so every recovery key can be backed up to Active Directory.");
            St.Settings = s;
            Save();
            return s;
        }
    }

    public int RequestEncrypt(BitLockerEncryptRequest req)
    {
        lock (_gate)
        {
            if (St.GpoId is null) throw new InvalidOperationException("Deploy the BitLocker policy first, so every recovery key can be backed up to Active Directory.");
            var n = 0;
            foreach (var id in (req.AgentIds ?? []).Distinct())
                if (agents.Get(id) is { } a) { St.Requested[a.MachineName] = clock.GetUtcNow(); n++; }
            Save();
            return n;
        }
    }

    /// <summary>Creates/updates the "ServerGuard BitLocker" policy (AD backup of recovery keys, strong encryption) and links it.</summary>
    public async Task<BitLockerOverview> EnableAsync(BitLockerEnableRequest req, CancellationToken ct)
    {
        var targets = (req.TargetDns ?? []).Select(t => t.Trim()).Where(t => t.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (targets.Count == 0) throw new ArgumentException("Choose at least one OU with computers (or the whole domain).");
        var domainDn = await DomainDnAsync(ct);
        targets = targets.Select(t => t.Equals("domain", StringComparison.OrdinalIgnoreCase) ? domainDn : DirectoryValidation.DistinguishedName(t)).ToList();

        var gpo = await ps.InvokeAsync(PsCommand.Of("Get-GPO").FromModule("GroupPolicy").With("Name", GpoName), ct);
        var id = gpo.Success && gpo.Objects.FirstOrDefault() is { } g && Guid.TryParse(g.Str("Id"), out var gid) ? gid : (Guid?)null;
        if (id is null)
        {
            var created = await ps.InvokeAsync(PsCommand.Of("New-GPO").FromModule("GroupPolicy").With("Name", GpoName)
                .With("Comment", "ServerGuard: BitLocker recovery keys are backed up to Active Directory; XTS-AES 256."), ct);
            created.EnsureSuccess();
            id = Guid.Parse(created.Objects[0].Req("Id"));
        }
        foreach (var (name, value) in PolicyValues)
            (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id.Value).With("Key", PolicyKey)
                .With("ValueName", name).With("Type", "DWord").With("Value", value), ct)).EnsureSuccess();
        var linked = new List<string>();
        foreach (var t in targets)
        {
            var link = await ps.InvokeAsync(PsCommand.Of("New-GPLink").FromModule("GroupPolicy").With("Guid", id.Value).With("Target", t).With("LinkEnabled", "Yes"), ct);
            if (!link.Success && !string.Join(" ", link.Errors).Contains("already linked", StringComparison.OrdinalIgnoreCase)) link.EnsureSuccess();
            linked.Add(t);
        }
        lock (_gate)
        {
            St.GpoId = id;
            foreach (var t in linked.Where(t => !St.LinkedTo.Contains(t, StringComparer.OrdinalIgnoreCase))) St.LinkedTo.Add(t);
            Save();
        }
        return await OverviewAsync(ct);
    }

    // ---------------- recovery keys in AD ----------------

    private async Task<string> DomainDnAsync(CancellationToken ct)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADDomain").FromModule(Ad), ct);
        r.EnsureSuccess();
        return r.Objects.FirstOrDefault()?.Str("DistinguishedName") ?? throw new InvalidOperationException("Cannot read the domain.");
    }

    /// <summary>"2026-12-07T10:00:00-00:00{4B5C...}" → "4B5C...". </summary>
    public static string? KeyIdOf(string? name)
    {
        if (name is null) return null;
        var open = name.IndexOf('{');
        var close = name.IndexOf('}', open + 1);
        return open >= 0 && close > open ? name[(open + 1)..close].ToUpperInvariant() : null;
    }

    /// <summary>"CN=...{id},CN=PC01,OU=..." → "PC01" (recovery objects live under their computer object).</summary>
    public static string? ComputerOf(string? dn)
    {
        if (dn is null) return null;
        var parts = SplitDn().Split(dn);
        return parts.Length > 1 && parts[1].StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? parts[1][3..].Replace("\\,", ",") : null;
    }

    [GeneratedRegex(@"(?<!\\),")]
    private static partial Regex SplitDn();

    /// <summary>Computer (upper case) → recovery key IDs stored in AD. One query, no passwords read.</summary>
    private async Task<Dictionary<string, HashSet<string>>> EscrowIndexAsync(CancellationToken ct)
    {
        var domainDn = await DomainDnAsync(ct);
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("SearchBase", domainDn)
            .With("LDAPFilter", "(objectClass=msFVE-RecoveryInformation)"), ct);
        r.EnsureSuccess();
        var index = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var o in r.Objects)
            if (ComputerOf(o.Str("DistinguishedName")) is { } pc && KeyIdOf(o.Str("Name")) is { } id)
            {
                if (!index.TryGetValue(pc.ToUpperInvariant(), out var set)) index[pc.ToUpperInvariant()] = set = new(StringComparer.OrdinalIgnoreCase);
                set.Add(id);
            }
        return index;
    }

    private static readonly string[] KeyProps = ["msFVE-RecoveryPassword", "whenCreated"];

    private static RecoveryKey? ToKey(IReadOnlyDictionary<string, object?> o) =>
        o.Str("msFVE-RecoveryPassword") is { } pw && KeyIdOf(o.Str("Name")) is { } id
            ? new RecoveryKey(ComputerOf(o.Str("DistinguishedName")) ?? "?", id, pw, o.Date("whenCreated")) : null;

    public async Task<IReadOnlyList<RecoveryKey>> KeysAsync(string computer, CancellationToken ct)
    {
        var name = DirectoryValidation.ComputerName(computer);
        var c = await ps.InvokeAsync(PsCommand.Of("Get-ADComputer").FromModule(Ad).With("Identity", name), ct);
        c.EnsureSuccess();
        var dn = c.Objects.FirstOrDefault()?.Str("DistinguishedName") ?? throw new KeyNotFoundException($"Computer {name} not found in Active Directory.");
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("SearchBase", dn)
            .With("LDAPFilter", "(objectClass=msFVE-RecoveryInformation)").With("Properties", KeyProps), ct);
        r.EnsureSuccess();
        var keys = r.Objects.Select(ToKey).OfType<RecoveryKey>().OrderByDescending(k => k.Created).ToList();
        return keys.Count > 0 ? keys : throw new KeyNotFoundException($"No BitLocker recovery key of {name} is stored in Active Directory.");
    }

    [GeneratedRegex("^[0-9A-F]{8}(-[0-9A-F-]{0,27})?$", RegexOptions.IgnoreCase)]
    private static partial Regex KeyIdPrefixRx();

    /// <summary>The key a locked PC asks for: its recovery screen shows "Recovery key ID: 4B5C1D2E..." (first 8 characters are enough).</summary>
    public async Task<IReadOnlyList<RecoveryKey>> FindAsync(string keyId, CancellationToken ct)
    {
        var id = (keyId ?? "").Trim().Trim('{', '}');
        if (!KeyIdPrefixRx().IsMatch(id)) throw new ArgumentException("Type the first 8 characters of the recovery key ID shown on the PC (e.g. 4B5C1D2E).");
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("SearchBase", await DomainDnAsync(ct))
            .With("LDAPFilter", $"(&(objectClass=msFVE-RecoveryInformation)(name=*{{{id.ToUpperInvariant()}*))").With("Properties", KeyProps), ct);
        r.EnsureSuccess();
        var keys = r.Objects.Select(ToKey).OfType<RecoveryKey>().ToList();
        return keys.Count > 0 ? keys : throw new KeyNotFoundException($"No recovery key with ID {id} in Active Directory.");
    }
}
