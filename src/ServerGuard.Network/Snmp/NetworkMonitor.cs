using System.Text.RegularExpressions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Network.Snmp;

public static class DeviceKinds
{
    public const string Switch = "switch", Firewall = "firewall", Ups = "ups", Nas = "nas", Printer = "printer", Other = "other";
    public static readonly IReadOnlySet<string> All = new HashSet<string> { Switch, Firewall, Ups, Nas, Printer, Other };
}

public sealed record NetworkDevice(
    Guid Id, string Name, string Host, string Kind, string? Community, int Version = 2, int Port = 161, bool Enabled = true,
    IReadOnlyList<string>? WatchInterfaces = null, int TonerWarnPercent = 10, string? Branch = null);

public sealed record NetworkDeviceRequest(
    string Name, string Host, string Kind, string? Community, int Version = 2, int Port = 161, bool Enabled = true,
    IReadOnlyList<string>? WatchInterfaces = null, int TonerWarnPercent = 10, string? Branch = null);

public sealed record InterfaceState(int Index, string Name, bool AdminUp, bool OperUp, double? InMbps, double? OutMbps, long? InOctets, long? OutOctets);
public sealed record Supply(string Name, int? Percent, long? Level, long? Max);
public sealed record StorageUse(string Name, double TotalGb, double UsedGb, double Percent);

public sealed record DeviceState(
    Guid Id, bool Reachable, DateTimeOffset? LastPollUtc, DateTimeOffset? LastOkUtc, string? Error, int Failures,
    string? SysName, string? SysDescr, long? UptimeSeconds,
    IReadOnlyList<InterfaceState> Interfaces,
    // UPS
    string? UpsStatus = null, int? BatteryPercent = null, int? RuntimeMinutes = null, bool? OnBattery = null,
    // printer
    IReadOnlyList<Supply>? Supplies = null, long? PageCount = null, string? PrinterStatus = null,
    // NAS / storage
    IReadOnlyList<StorageUse>? Storage = null, string? SystemStatus = null, int? TemperatureC = null, IReadOnlyList<string>? DiskProblems = null);

public sealed record DeviceView(NetworkDevice Device, DeviceState? State, IReadOnlyList<string> Problems);

/// <summary>
/// Polls network devices over SNMP (read-only v1/v2c) every 2 minutes: switches and firewalls (interfaces, traffic),
/// UPS (on battery, charge, runtime; RFC 1628 and APC), NAS (Synology status, disks, RAID, volumes) and printers
/// (toner/ink levels, page count; Printer-MIB, works with HP, Kyocera, Canon, Ricoh, Brother...). Raises alerts.
/// </summary>
public sealed partial class NetworkMonitor(AlertService alerts, SecretBox secrets, TimeProvider clock, ILogger<NetworkMonitor> logger)
{
    // ---- OIDs ----
    public const string SysDescr = "1.3.6.1.2.1.1.1.0", SysUpTime = "1.3.6.1.2.1.1.3.0", SysName = "1.3.6.1.2.1.1.5.0";
    public const string IfDescr = "1.3.6.1.2.1.2.2.1.2", IfAdmin = "1.3.6.1.2.1.2.2.1.7", IfOper = "1.3.6.1.2.1.2.2.1.8";
    public const string IfName = "1.3.6.1.2.1.31.1.1.1.1", IfHcIn = "1.3.6.1.2.1.31.1.1.1.6", IfHcOut = "1.3.6.1.2.1.31.1.1.1.10";
    public const string UpsBatteryStatus = "1.3.6.1.2.1.33.1.2.1.0", UpsMinutes = "1.3.6.1.2.1.33.1.2.3.0", UpsCharge = "1.3.6.1.2.1.33.1.2.4.0", UpsSource = "1.3.6.1.2.1.33.1.4.1.0";
    public const string ApcCapacity = "1.3.6.1.4.1.318.1.1.1.2.2.1.0", ApcRuntime = "1.3.6.1.4.1.318.1.1.1.2.2.3.0", ApcOutput = "1.3.6.1.4.1.318.1.1.1.4.1.1.0", ApcBattery = "1.3.6.1.4.1.318.1.1.1.2.1.1.0";
    public const string SupplyDescr = "1.3.6.1.2.1.43.11.1.1.6", SupplyMax = "1.3.6.1.2.1.43.11.1.1.8", SupplyLevel = "1.3.6.1.2.1.43.11.1.1.9";
    public const string PageCountOid = "1.3.6.1.2.1.43.10.2.1.4.1.1", HrPrinterStatus = "1.3.6.1.2.1.25.3.5.1.1", HrDeviceStatus = "1.3.6.1.2.1.25.3.2.1.5";
    public const string HrStorageDescr = "1.3.6.1.2.1.25.2.3.1.3", HrStorageUnits = "1.3.6.1.2.1.25.2.3.1.4", HrStorageSize = "1.3.6.1.2.1.25.2.3.1.5", HrStorageUsed = "1.3.6.1.2.1.25.2.3.1.6";
    public const string SynoSystem = "1.3.6.1.4.1.6574.1.1.0", SynoTemp = "1.3.6.1.4.1.6574.1.2.0", SynoDiskStatus = "1.3.6.1.4.1.6574.2.1.1.5", SynoDiskName = "1.3.6.1.4.1.6574.2.1.1.2",
        SynoRaidName = "1.3.6.1.4.1.6574.3.1.1.2", SynoRaidStatus = "1.3.6.1.4.1.6574.3.1.1.3";

    private readonly string _devicesFile = JsonFile.PathOf("network", "devices.json");
    private readonly string _stateFile = JsonFile.PathOf("network", "state.json");
    private readonly Lock _gate = new();
    private Dictionary<Guid, DeviceState>? _state;

    private Dictionary<Guid, DeviceState> States => _state ??= (JsonFile.Load<List<DeviceState>>(_stateFile) ?? []).ToDictionary(s => s.Id);

    public IReadOnlyList<NetworkDevice> Devices() => JsonFile.Load<List<NetworkDevice>>(_devicesFile) ?? [];

    private string? Community(NetworkDevice d) => secrets.Unprotect(d.Community);

    public IReadOnlyList<DeviceView> Overview()
    {
        lock (_gate)
            return [.. Devices().Select(d => new DeviceView(d with { Community = d.Community is null ? null : "********" }, States.GetValueOrDefault(d.Id),
                States.GetValueOrDefault(d.Id) is { } s ? Problems(d, s) : []))];
    }

    public static NetworkDevice Validate(Guid id, NetworkDeviceRequest r, string? keepCommunity)
    {
        var name = r.Name?.Trim() ?? "";
        if (name.Length is < 1 or > 80) throw new ArgumentException("Write a name.");
        var host = r.Host?.Trim() ?? "";
        if (!HostRegex().IsMatch(host)) throw new ArgumentException("Write the device's IP address or host name.");
        if (!DeviceKinds.All.Contains(r.Kind)) throw new ArgumentException("Unknown device type.");
        if (r.Version is not (1 or 2)) throw new ArgumentException("SNMP version must be 1 or 2c.");
        if (r.Port is < 1 or > 65535) throw new ArgumentException("Bad port.");
        if (r.TonerWarnPercent is < 1 or > 50) throw new ArgumentException("Toner warning must be 1 to 50%.");
        var community = string.IsNullOrEmpty(r.Community) || r.Community == "********" ? keepCommunity : r.Community.Trim();
        if (string.IsNullOrEmpty(community)) throw new ArgumentException("Write the SNMP community (read-only).");
        var watch = (r.WatchInterfaces ?? []).Select(w => w.Trim()).Where(w => w.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(100).ToList();
        return new NetworkDevice(id, name, host, r.Kind, community, r.Version, r.Port, r.Enabled, watch, r.TonerWarnPercent, r.Branch?.Trim() is { Length: > 0 } b ? b : null);
    }

    [GeneratedRegex(@"^[A-Za-z0-9]([A-Za-z0-9\-\.:]{0,252}[A-Za-z0-9])?$")]
    private static partial Regex HostRegex();

    public NetworkDevice Save(Guid? id, NetworkDeviceRequest r)
    {
        lock (_gate)
        {
            var list = Devices().ToList();
            var i = id is null ? -1 : list.FindIndex(d => d.Id == id);
            if (id is not null && i < 0) throw new KeyNotFoundException("Device not found.");
            var keep = i >= 0 ? Community(list[i]) : null;
            var d = Validate(id ?? Guid.NewGuid(), r, keep);
            var stored = d with { Community = secrets.Protect(d.Community) };
            if (i >= 0) list[i] = stored; else list.Add(stored);
            JsonFile.Save(_devicesFile, list);
            return d with { Community = "********" };
        }
    }

    public bool Delete(Guid id)
    {
        lock (_gate)
        {
            var list = Devices().ToList();
            if (list.RemoveAll(d => d.Id == id) == 0) return false;
            JsonFile.Save(_devicesFile, list);
            States.Remove(id);
            JsonFile.Save(_stateFile, States.Values.ToList());
        }
        alerts.ResolveOthers($"net:{id}:", new HashSet<string>());
        return true;
    }

    /// <summary>Problems worth an alert (pure, unit-tested).</summary>
    public static IReadOnlyList<string> Problems(NetworkDevice d, DeviceState s)
    {
        var p = new List<string>();
        if (!s.Reachable && s.Failures >= 2) { p.Add("unreachable"); return p; }
        if (s.OnBattery == true) p.Add("on-battery");
        if (s.UpsStatus is "low" or "depleted") p.Add("battery-low");
        if (s.BatteryPercent is < 30 && s.OnBattery != true) p.Add("battery-weak");
        foreach (var w in d.WatchInterfaces ?? [])
            if (s.Interfaces.FirstOrDefault(i => i.Name.Equals(w, StringComparison.OrdinalIgnoreCase)) is { OperUp: false } down) p.Add($"port-down:{down.Name}");
        foreach (var sup in s.Supplies ?? [])
            if (sup.Percent is { } pc && pc <= d.TonerWarnPercent) p.Add($"supply-low:{sup.Name}:{pc}");
        if (s.SystemStatus is { } st && st != "normal") p.Add($"system:{st}");
        foreach (var disk in s.DiskProblems ?? []) p.Add($"disk:{disk}");
        foreach (var v in s.Storage ?? [])
            if (v.Percent >= 90 && v.TotalGb >= 1) p.Add($"storage-full:{v.Name}:{Math.Round(v.Percent)}");
        if (s.TemperatureC is > 60) p.Add($"hot:{s.TemperatureC}");
        if (s.PrinterStatus is "error") p.Add("printer-error");
        return p;
    }

    /// <summary>Reads everything the device type supports. Never throws for optional parts; unreachable throws.</summary>
    public async Task<DeviceState> PollAsync(NetworkDevice d, CancellationToken ct)
    {
        var c = Community(d) ?? throw new InvalidOperationException("No community stored.");
        var prev = States.GetValueOrDefault(d.Id);
        var now = clock.GetUtcNow();
        var basic = await SnmpClient.GetAsync(d.Host, c, [SysDescr, SysUpTime, SysName], d.Version, d.Port, ct: ct);
        string? Str(string oid) => basic.FirstOrDefault(v => v.Oid == oid)?.Text;
        var uptime = basic.FirstOrDefault(v => v.Oid == SysUpTime)?.Long / 100;

        async Task<IReadOnlyList<SnmpVar>> Walk(string oid, int limit = 300)
        {
            try { return await SnmpClient.WalkAsync(d.Host, c, oid, d.Version, d.Port, limit, ct: ct); }
            catch (SnmpException) { return []; }
        }
        async Task<IReadOnlyList<SnmpVar>> Get(params string[] oids)
        {
            try { return await SnmpClient.GetAsync(d.Host, c, oids, d.Version, d.Port, ct: ct); }
            catch (SnmpException) { return []; }
        }
        static int Idx(SnmpVar v) => int.TryParse(v.Oid[(v.Oid.LastIndexOf('.') + 1)..], out var i) ? i : -1;

        // Interfaces (all kinds except printers, where they are not useful).
        var interfaces = new List<InterfaceState>();
        if (d.Kind is DeviceKinds.Switch or DeviceKinds.Firewall or DeviceKinds.Nas or DeviceKinds.Other)
        {
            var names = await Walk(IfName);
            if (names.Count == 0) names = await Walk(IfDescr);
            var admin = (await Walk(IfAdmin)).ToDictionary(Idx, v => v.Long);
            var oper = (await Walk(IfOper)).ToDictionary(Idx, v => v.Long);
            var inO = (await Walk(IfHcIn)).ToDictionary(Idx, v => v.Long);
            var outO = (await Walk(IfHcOut)).ToDictionary(Idx, v => v.Long);
            var seconds = prev?.LastOkUtc is { } last ? (now - last).TotalSeconds : 0;
            foreach (var n in names)
            {
                var i = Idx(n);
                var pi = prev?.Interfaces.FirstOrDefault(x => x.Index == i);
                double? Rate(long? cur, long? old) => cur is { } a && old is { } b && a >= b && seconds > 0 ? Math.Round((a - b) * 8 / seconds / 1_000_000, 2) : null;
                var inCur = inO.GetValueOrDefault(i);
                var outCur = outO.GetValueOrDefault(i);
                interfaces.Add(new InterfaceState(i, n.Text ?? $"if{i}", admin.GetValueOrDefault(i) == 1, oper.GetValueOrDefault(i) == 1,
                    Rate(inCur, pi?.InOctets), Rate(outCur, pi?.OutOctets), inCur, outCur));
            }
        }

        var state = new DeviceState(d.Id, true, now, now, null, 0, Str(SysName), Str(SysDescr), uptime, interfaces);

        if (d.Kind == DeviceKinds.Ups)
        {
            var std = await Get(UpsBatteryStatus, UpsMinutes, UpsCharge, UpsSource);
            long? V(IReadOnlyList<SnmpVar> l, string o) => l.FirstOrDefault(v => v.Oid == o)?.Long;
            if (V(std, UpsCharge) is { } charge)
            {
                state = state with
                {
                    BatteryPercent = (int)charge, RuntimeMinutes = (int?)V(std, UpsMinutes), OnBattery = V(std, UpsSource) == 5,
                    UpsStatus = V(std, UpsBatteryStatus) switch { 2 => "normal", 3 => "low", 4 => "depleted", _ => "unknown" },
                };
            }
            else
            {
                var apc = await Get(ApcCapacity, ApcRuntime, ApcOutput, ApcBattery);
                if (V(apc, ApcCapacity) is { } cap)
                    state = state with
                    {
                        BatteryPercent = (int)cap, RuntimeMinutes = V(apc, ApcRuntime) is { } ticks ? (int)(ticks / 6000) : null, OnBattery = V(apc, ApcOutput) == 3,
                        UpsStatus = V(apc, ApcBattery) switch { 2 => "normal", 3 => "low", _ => "unknown" },
                    };
            }
        }

        if (d.Kind == DeviceKinds.Printer)
        {
            var descr = await Walk(SupplyDescr, 40);
            var max = (await Walk(SupplyMax, 40)).ToDictionary(v => v.Oid[(SupplyMax.Length + 1)..], v => v.Long);
            var level = (await Walk(SupplyLevel, 40)).ToDictionary(v => v.Oid[(SupplyLevel.Length + 1)..], v => v.Long);
            var supplies = descr.Select(s =>
            {
                var key = s.Oid[(SupplyDescr.Length + 1)..];
                return SupplyOf(s.Text ?? key, level.GetValueOrDefault(key), max.GetValueOrDefault(key));
            }).ToList();
            var pages = (await Get(PageCountOid)).FirstOrDefault()?.Long;
            var status = (await Walk(HrPrinterStatus, 5)).FirstOrDefault()?.Long;
            var devStatus = (await Walk(HrDeviceStatus, 10)).Select(v => v.Long).ToList();
            state = state with
            {
                Supplies = supplies, PageCount = pages,
                PrinterStatus = devStatus.Contains(5) ? "error" : status switch { 3 => "idle", 4 => "printing", 5 => "warmup", _ => devStatus.Contains(3) ? "warning" : "ok" },
            };
        }

        if (d.Kind is DeviceKinds.Nas or DeviceKinds.Other)
        {
            var descr = await Walk(HrStorageDescr, 60);
            var units = (await Walk(HrStorageUnits, 60)).ToDictionary(Idx, v => v.Long ?? 1);
            var size = (await Walk(HrStorageSize, 60)).ToDictionary(Idx, v => v.Long ?? 0);
            var used = (await Walk(HrStorageUsed, 60)).ToDictionary(Idx, v => v.Long ?? 0);
            var storage = descr.Where(s => s.Text is { } t && (t.StartsWith('/') && t.Contains("volume", StringComparison.OrdinalIgnoreCase) || Regex.IsMatch(t, @"^[A-Z]:\\")))
                .Select(s =>
                {
                    var i = Idx(s);
                    var u = units.GetValueOrDefault(i, 1);
                    var total = size.GetValueOrDefault(i) * u / 1e9;
                    var usedGb = used.GetValueOrDefault(i) * u / 1e9;
                    return new StorageUse(s.Text!, Math.Round(total, 1), Math.Round(usedGb, 1), total > 0 ? Math.Round(100 * usedGb / total, 1) : 0);
                }).Where(s => s.TotalGb > 0).ToList();
            var syno = await Get(SynoSystem, SynoTemp);
            var sys = syno.FirstOrDefault(v => v.Oid == SynoSystem)?.Long;
            var diskNames = (await Walk(SynoDiskName, 40)).ToDictionary(Idx, v => v.Text ?? "");
            var diskBad = (await Walk(SynoDiskStatus, 40)).Where(v => v.Long is not (null or 1)).Select(v => $"{diskNames.GetValueOrDefault(Idx(v), $"disk {Idx(v)}")}={SynoDisk(v.Long)}");
            var raidNames = (await Walk(SynoRaidName, 20)).ToDictionary(Idx, v => v.Text ?? "");
            var raidBad = (await Walk(SynoRaidStatus, 20)).Where(v => v.Long is not (null or 1)).Select(v => $"{raidNames.GetValueOrDefault(Idx(v), $"RAID {Idx(v)}")}={SynoRaid(v.Long)}");
            state = state with
            {
                Storage = storage, SystemStatus = sys is null ? null : sys == 1 ? "normal" : "failed",
                TemperatureC = (int?)syno.FirstOrDefault(v => v.Oid == SynoTemp)?.Long, DiskProblems = [.. diskBad, .. raidBad],
            };
        }
        return state;
    }

    /// <summary>Printer-MIB levels: -1 other, -2 unknown, -3 "some remaining" (pure, unit-tested).</summary>
    public static Supply SupplyOf(string name, long? level, long? max)
    {
        int? pct = level is { } l && max is { } m && m > 0 && l >= 0 ? (int)Math.Clamp(Math.Round(100.0 * l / m), 0, 100) : null;
        return new Supply(name, pct, level, max);
    }

    private static string SynoDisk(long? v) => v switch { 2 => "initialized", 3 => "not initialized", 4 => "system partition failed", 5 => "crashed", _ => $"status {v}" };
    private static string SynoRaid(long? v) => v switch { 2 => "repairing", 3 => "migrating", 4 => "expanding", 5 => "deleting", 6 => "creating", 11 => "degraded", 12 => "crashed", _ => $"status {v}" };

    public async Task<DeviceState> PollOneAsync(Guid id, CancellationToken ct)
    {
        var d = Devices().FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Device not found.");
        return await PollAndRecordAsync(d, ct);
    }

    private async Task<DeviceState> PollAndRecordAsync(NetworkDevice d, CancellationToken ct)
    {
        DeviceState s;
        try { s = await PollAsync(d, ct); }
        catch (Exception ex) when (ex is SnmpException or System.Net.Sockets.SocketException or InvalidOperationException or ArgumentException)
        {
            var prev = States.GetValueOrDefault(d.Id);
            s = (prev ?? new DeviceState(d.Id, false, null, null, null, 0, null, null, null, [])) with
            {
                Reachable = false, LastPollUtc = clock.GetUtcNow(), Error = ex.Message, Failures = (prev?.Failures ?? 0) + 1,
            };
        }
        lock (_gate)
        {
            States[d.Id] = s;
            JsonFile.Save(_stateFile, States.Values.ToList());
        }
        RaiseAlerts(d, s);
        return s;
    }

    private void RaiseAlerts(NetworkDevice d, DeviceState s)
    {
        var active = new HashSet<string>();
        foreach (var p in Problems(d, s))
        {
            var key = $"net:{d.Id}:{p.Split(':')[0]}:{(p.Contains(':') ? p.Split(':')[1] : "")}";
            active.Add(key);
            var (sev, title) = p.Split(':')[0] switch
            {
                "unreachable" => (Severity.Critical, $"{d.Name} ({d.Host}) is not answering"),
                "on-battery" => (Severity.Critical, $"{d.Name}: power cut, running on battery ({s.BatteryPercent}%, ~{s.RuntimeMinutes} min left)"),
                "battery-low" => (Severity.Critical, $"{d.Name}: UPS battery low"),
                "battery-weak" => (Severity.Warning, $"{d.Name}: UPS battery charge {s.BatteryPercent}%"),
                "port-down" => (Severity.Warning, $"{d.Name}: port {p.Split(':')[1]} is down"),
                "supply-low" => (Severity.Warning, $"{d.Name}: {p.Split(':')[1]} at {p.Split(':')[2]}%"),
                "system" or "disk" => (Severity.Critical, $"{d.Name}: {p[(p.IndexOf(':') + 1)..]}"),
                "storage-full" => (Severity.Warning, $"{d.Name}: {p.Split(':')[1]} is {p.Split(':')[2]}% full"),
                "hot" => (Severity.Warning, $"{d.Name}: temperature {s.TemperatureC}°C"),
                _ => (Severity.Warning, $"{d.Name}: {p}"),
            };
            alerts.Raise(key, sev, "network", title, s.Error, d.Host);
        }
        alerts.ResolveOthers($"net:{d.Id}:", active);
    }

    public async Task PollAllAsync(CancellationToken ct)
    {
        var devices = Devices().Where(d => d.Enabled).ToList();
        using var limit = new SemaphoreSlim(8);
        await Task.WhenAll(devices.Select(async d =>
        {
            await limit.WaitAsync(ct);
            try { await PollAndRecordAsync(d, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Polling {Device} failed", d.Name); }
            finally { limit.Release(); }
        }));
    }
}

public sealed class NetworkPoller(NetworkMonitor monitor, ILogger<NetworkPoller> logger) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(2);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(20), stoppingToken);
        using var timer = new PeriodicTimer(Interval);
        do
        {
            try { await monitor.PollAllAsync(stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogWarning(ex, "Network poll failed"); }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
