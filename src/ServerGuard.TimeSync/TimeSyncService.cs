using System.Diagnostics;
using System.Management.Automation;
using System.Net;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.TimeSync;

/// <param name="NtpServers">Internet time servers for the PDC emulator (w32tm peer list).</param>
/// <param name="TimeZoneId">Windows time zone every computer must use (null = leave computers alone).</param>
/// <param name="MaxOffsetSeconds">Clock difference that counts as drift.</param>
public sealed record TimeSyncSettings(string NtpServers, string? TimeZoneId, int MaxOffsetSeconds);

public sealed record TimeDeviceRow(Guid Id, string MachineName, bool Online, double? OffsetSeconds, string? TimeZoneId, string? TimeSource,
    bool Drift, bool WrongZone);

public sealed record TimeZoneOption(string Id, string Name);

public sealed record TimeSyncOverview(TimeSyncSettings Settings, string? PdcEmulator, bool ThisServerIsPdc, string? PdcSource,
    DateTimeOffset? PdcAppliedUtc, IReadOnlyList<TimeDeviceRow> Devices, IReadOnlyList<TimeZoneOption> Zones);

/// <summary>
/// One clock for the whole domain. The PDC emulator takes its time from internet servers; every other DC and every
/// domain computer follows the domain hierarchy (Windows' default). Agents report their clock, time zone and source,
/// enforce the chosen time zone, and can be told to resync from the domain.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class TimeSyncService
{
    public static readonly TimeSyncSettings Defaults = new("time.windows.com,0x9", null, 120);

    private sealed class State
    {
        public TimeSyncSettings Settings { get; set; } = Defaults;
        public string? PdcSource { get; set; }
        public DateTimeOffset? PdcAppliedUtc { get; set; }
    }

    private readonly IPowerShellExecutor _ps;
    private readonly DomainService _domain;
    private readonly AgentRegistry _agents;
    private readonly TimeProvider _clock;
    private readonly string _file = JsonFile.PathOf("timesync", "settings.json");
    private readonly Lock _gate = new();

    public TimeSyncService(IPowerShellExecutor ps, DomainService domain, AgentRegistry agents, TimeProvider clock)
    {
        (_ps, _domain, _agents, _clock) = (ps, domain, agents, clock);
        _agents.TimeZoneId = Load().Settings.TimeZoneId;
    }

    private State Load() => JsonFile.Load<State>(_file) ?? new State();

    private void Save(State s)
    {
        lock (_gate) JsonFile.Save(_file, s);
    }

    // ---------------- pure helpers (unit-tested) ----------------

    /// <summary>
    /// w32tm peer list: up to 5 host names or IP addresses separated by spaces or commas, each with an optional
    /// ",0x1".."0x9" flag. Returned space-separated. Rejects anything else: the list reaches w32tm's command line.
    /// </summary>
    public static string NormalizePeers(string? value)
    {
        var tokens = (value ?? "").Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries).ToList();
        // "a.example, b.example" and "a,b": a comma followed by something that is not a flag separates two servers.
        var peers = new List<string>();
        foreach (var token in tokens)
        {
            foreach (var part in FlagSplit().Split(token).Where(p => p.Length > 0))
                peers.Add(part);
        }
        if (peers.Count is 0 or > 5) throw new ArgumentException("Enter 1 to 5 time servers, e.g. time.windows.com,0x9");
        foreach (var p in peers)
        {
            var m = Peer().Match(p);
            if (!m.Success) throw new ArgumentException($"'{p}' is not a time server name. Example: time.windows.com,0x9");
            var host = m.Groups["host"].Value;
            if (!IPAddress.TryParse(host, out _) && (host.StartsWith('-') || host.StartsWith('.') || host.Length > 253))
                throw new ArgumentException($"'{p}' is not a time server name.");
        }
        return string.Join(' ', peers);
    }

    /// <summary>Splits on commas that are not the start of a ",0xN" flag.</summary>
    [GeneratedRegex(@",(?!0x[0-9a-fA-F]+\b)")]
    private static partial Regex FlagSplit();

    [GeneratedRegex(@"^(?<host>[A-Za-z0-9.\-]{1,253}|\[?[0-9A-Fa-f:]+\]?)(,0x[1-9])?$")]
    private static partial Regex Peer();

    /// <summary>The w32tm calls that make the PDC emulator a reliable source fed by the internet servers.</summary>
    public static IReadOnlyList<string[]> PdcCommands(string peers) =>
    [
        ["/config", $"/manualpeerlist:{peers}", "/syncfromflags:manual", "/reliable:yes", "/update"],
        ["/resync", "/rediscover"],
    ];

    public static TimeDeviceRow Row(Guid id, string name, bool online, DateTimeOffset? agentClock, DateTimeOffset received, string? zone,
        string? source, TimeSyncSettings s)
    {
        var offset = TimeInfo.OffsetSeconds(agentClock, received);
        return new TimeDeviceRow(id, name, online, offset, zone, source,
            offset is { } o && Math.Abs(o) > s.MaxOffsetSeconds,
            s.TimeZoneId is not null && zone is not null && !zone.Equals(s.TimeZoneId, StringComparison.OrdinalIgnoreCase));
    }

    public static TimeSyncSettings Validate(TimeSyncSettings s)
    {
        var zone = string.IsNullOrWhiteSpace(s.TimeZoneId) ? null : s.TimeZoneId.Trim();
        if (zone is not null && !TimeInfo.IsValidZone(zone)) throw new ArgumentException($"Unknown time zone '{zone}'.");
        if (s.MaxOffsetSeconds is < 5 or > 3600) throw new ArgumentException("Allowed difference: 5 to 3600 seconds.");
        return new TimeSyncSettings(NormalizePeers(s.NtpServers), zone, s.MaxOffsetSeconds);
    }

    // ---------------- operations ----------------

    public async Task<TimeSyncOverview> OverviewAsync(CancellationToken ct)
    {
        var st = Load();
        string? pdc = null;
        try { pdc = (await _domain.GetDomainInfoAsync(ct)).PdcEmulator; }
        catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException) { }
        var rows = _agents.List().Select(a =>
        {
            var r = _agents.Get(a.Id);
            return Row(a.Id, a.MachineName, a.Online, r?.Last?.ClockUtc, r?.LastSeenUtc ?? _clock.GetUtcNow(), r?.Last?.TimeZoneId, r?.Last?.TimeSource, st.Settings);
        }).ToList();
        var zones = TimeZoneInfo.GetSystemTimeZones().Select(z => new TimeZoneOption(z.Id, z.DisplayName)).ToList();
        return new TimeSyncOverview(st.Settings, pdc, pdc is not null && IsThisServer(pdc), st.PdcSource, st.PdcAppliedUtc, rows, zones);
    }

    public TimeSyncSettings SaveSettings(TimeSyncSettings settings)
    {
        var s = Validate(settings);
        var st = Load();
        st.Settings = s;
        Save(st);
        _agents.TimeZoneId = s.TimeZoneId;
        return s;
    }

    /// <summary>Points the PDC emulator at the internet servers and syncs it. Returns its time source afterwards.</summary>
    public async Task<string> ApplyPdcAsync(CancellationToken ct)
    {
        var st = Load();
        var peers = NormalizePeers(st.Settings.NtpServers);
        var pdc = (await _domain.GetDomainInfoAsync(ct)).PdcEmulator ?? throw new InvalidOperationException("No PDC emulator found in the domain.");
        string source;
        if (IsThisServer(pdc))
        {
            var cmds = PdcCommands(peers);
            var config = await RunW32tmAsync(cmds[0], ct);
            if (!config.Ok) throw new InvalidOperationException($"w32tm /config failed: {config.Output}");
            await RunW32tmAsync(cmds[1], ct);   // may report "no time data" for a few seconds after a change
            var q = await RunW32tmAsync(["/query", "/source"], ct);
            source = q.Output.Trim();
        }
        else
        {
            // The script is fixed; the peer list travels as data (-ArgumentList), never inside the script text.
            var script = ScriptBlock.Create(
                "param($p) $w = Join-Path $env:SystemRoot 'System32\\w32tm.exe'; " +
                "$c = & $w /config \"/manualpeerlist:$p\" /syncfromflags:manual /reliable:yes /update; " +
                "if ($LASTEXITCODE -ne 0) { throw ($c -join ' ') }; " +
                "& $w /resync /rediscover | Out-Null; (& $w /query /source) -join ' '");
            var r = await _ps.InvokeAsync(PsCommand.Of("Invoke-Command").With("ComputerName", pdc).With("ScriptBlock", script)
                .With("ArgumentList", new object[] { peers }).WithTimeout(TimeSpan.FromMinutes(2)), ct);
            r.EnsureSuccess();
            source = string.Join(' ', r.Objects.Select(o => o.Str("Value") ?? "")).Trim();
        }
        st.PdcSource = source.Length > 200 ? source[..200] : source;
        st.PdcAppliedUtc = _clock.GetUtcNow();
        Save(st);
        return st.PdcSource;
    }

    /// <summary>Queues a resync on the given computers (null = every online one). Returns how many were queued.</summary>
    public int Resync(IReadOnlyList<Guid>? ids, string actor)
    {
        var targets = ids is { Count: > 0 } ? ids : _agents.List().Where(a => a.Online).Select(a => a.Id).ToList();
        var n = 0;
        foreach (var id in targets.Distinct())
        {
            try { _agents.Queue(id, AgentCommandTypes.TimeResync, null, actor); n++; }
            catch (KeyNotFoundException) { }
        }
        return n;
    }

    private static bool IsThisServer(string pdc)
    {
        var shortName = pdc.Split('.')[0];
        return shortName.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<(bool Ok, string Output)> RunW32tmAsync(string[] args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "w32tm.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Could not start w32tm.");
        var stdout = p.StandardOutput.ReadToEndAsync(ct);
        var stderr = p.StandardError.ReadToEndAsync(ct);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromMinutes(1));
        try { await p.WaitForExitAsync(cts.Token); }
        catch (OperationCanceledException) { p.Kill(true); return (false, "w32tm timed out"); }
        return (p.ExitCode == 0, ((await stdout) + (await stderr)).Trim());
    }
}
