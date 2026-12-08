using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using ServerGuard.Core.Telemetry;

namespace ServerGuard.Agent.Telemetry;

/// <summary>
/// Sysmon on this computer: installs it with the configuration from ServerGuard (only a Microsoft-signed Sysmon64.exe whose
/// SHA-256 matches the server's), keeps the configuration up to date, removes it again when the computer leaves the policy
/// (only if ServerGuard installed it), runs the detection rules on the Sysmon log and adds the log to the Wazuh agent.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class SysmonManager(string? dataDir = null)
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(5);
    private const int MaxHitsPerReport = 300;
    public const string LogName = "Microsoft-Windows-Sysmon/Operational";

    private readonly string _dir = Path.Combine(dataDir ?? AgentConfig.DataDirectory, "sysmon");
    private DateTimeOffset _lastPoll = DateTimeOffset.MinValue;
    private Task? _running;

    public sealed class State
    {
        public bool InstalledByUs { get; set; }
        public string? AppliedConfig { get; set; }
        public long LastRecordId { get; set; }
    }

    private string StateFile => Path.Combine(_dir, "state.json");

    public State LoadState()
    {
        try { return File.Exists(StateFile) ? JsonSerializer.Deserialize<State>(File.ReadAllText(StateFile)) ?? new() : new(); }
        catch (Exception ex) when (ex is JsonException or IOException) { return new(); }
    }

    private void SaveState(State s)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(StateFile, JsonSerializer.Serialize(s));
    }

    public void Tick(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        if (_running is { IsCompleted: false } || DateTimeOffset.UtcNow - _lastPoll < PollInterval) return;
        _lastPoll = DateTimeOffset.UtcNow;
        _running = Task.Run(async () =>
        {
            try { await SyncAsync(client, agentId, secret, ct); }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException or UnauthorizedAccessException)
            {
                AgentLog.Write($"Sysmon sync failed: {ex.Message}");
            }
        }, ct);
    }

    // ---------------- what is installed ----------------

    public sealed record Installed(bool Present, string? Exe, string? Version, string? Service);

    public static Installed Find()
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        foreach (var name in new[] { "Sysmon64", "Sysmon" })
        {
            using var k = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name);
            if (k?.GetValue("ImagePath") is not string image) continue;
            var exe = Environment.ExpandEnvironmentVariables(image.Trim().Trim('"'));
            var q = exe.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (q > 0) exe = exe[..(q + 4)];
            string? version = null;
            try { if (File.Exists(exe)) version = FileVersionInfo.GetVersionInfo(exe).FileVersion; } catch (IOException) { }
            return new Installed(true, exe, version, name);
        }
        return new Installed(false, null, null, null);
    }

    private static bool Running(params string[] processes) => processes.Any(p =>
    {
        var list = Process.GetProcessesByName(p);
        foreach (var x in list) x.Dispose();
        return list.Length > 0;
    });

    /// <summary>True when <paramref name="installed"/> is older than <paramref name="wanted"/> (unknown versions are not upgraded).</summary>
    public static bool Older(string? installed, string? wanted) =>
        Version.TryParse(installed?.Split(' ')[0], out var a) && Version.TryParse(wanted?.Split(' ')[0], out var b) && a < b;

    // ---------------- sync ----------------

    private async Task SyncAsync(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        var orders = await client.GetSysmonOrdersAsync(agentId, secret, ct);
        if (orders is null) return; // server without the module
        var state = LoadState();
        string? error = null;
        try { error = await ApplyAsync(client, agentId, secret, orders, state, ct); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception or HttpRequestException)
        {
            error = ex.Message;
        }
        if (error is not null) AgentLog.Write($"Sysmon: {error}");
        SaveState(state);

        var now = Find();
        var (wazuhInstalled, wazuhForwarding) = (false, false);
        try { (wazuhInstalled, wazuhForwarding) = await ApplyWazuhAsync(orders.Managed && orders.ForwardToWazuh && now.Present, ct); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { error ??= "Wazuh: " + ex.Message; }

        var hits = orders.Managed && orders.Detect && now.Present ? await ReadHitsAsync(state, orders.AllowLsassAccess, ct) : [];
        await client.ReportSysmonAsync(agentId, secret, new AgentSysmonReport(
            orders.Managed, now.Present, Running("Sysmon64", "Sysmon"), now.Version, state.InstalledByUs, state.AppliedConfig,
            wazuhInstalled, Running("wazuh-agent", "ossec-agent"), wazuhForwarding, error, hits), ct);
        SaveState(state); // the event bookmark moves only after the server accepted the batch
    }

    /// <summary>Installs / reconfigures / upgrades / removes Sysmon; returns a message when something is left undone.</summary>
    private async Task<string?> ApplyAsync(ServerClient client, Guid agentId, string secret, AgentSysmonOrders o, State state, CancellationToken ct)
    {
        var inst = Find();
        if (!o.Managed)
        {
            if (state.InstalledByUs && inst.Present && inst.Exe is not null)
            {
                await RunSysmonAsync(inst.Exe, ["-u"], ct);
                AgentLog.Write("Sysmon removed (installed by ServerGuard).");
            }
            state.InstalledByUs = false;
            state.AppliedConfig = null;
            return null;
        }
        if (!Environment.Is64BitOperatingSystem) return "Sysmon64 needs 64-bit Windows.";
        var ours = state.InstalledByUs || o.TakeOver;
        if (inst.Present && !ours) return "Sysmon was installed before ServerGuard: left as it is (turn on 'take over existing Sysmon' to manage it).";

        if (!inst.Present || Older(inst.Version, o.BinaryVersion))
        {
            if (o.BinarySha256 is null) return "Upload Sysmon64.exe on the Sysmon page first.";
            var exe = await EnsureBinaryAsync(client, agentId, secret, o.BinarySha256, ct);
            var config = await EnsureConfigAsync(client, agentId, secret, o.ConfigSha256, ct);
            if (inst.Present && inst.Exe is not null) await RunSysmonAsync(inst.Exe, ["-u"], ct); // upgrade: remove the old version first
            await RunSysmonAsync(exe, ["-accepteula", "-i", config], ct);
            state.InstalledByUs = state.InstalledByUs || !inst.Present || o.TakeOver;
            state.AppliedConfig = o.ConfigSha256;
            AgentLog.Write($"Sysmon {o.BinaryVersion} installed.");
            return null;
        }
        if (state.AppliedConfig != o.ConfigSha256 && inst.Exe is not null)
        {
            var config = await EnsureConfigAsync(client, agentId, secret, o.ConfigSha256, ct);
            await RunSysmonAsync(inst.Exe, ["-c", config], ct);
            state.AppliedConfig = o.ConfigSha256;
            if (o.TakeOver) state.InstalledByUs = true;
            AgentLog.Write("Sysmon configuration updated.");
        }
        return null;
    }

    private async Task<string> EnsureBinaryAsync(ServerClient client, Guid agentId, string secret, string sha, CancellationToken ct)
    {
        Directory.CreateDirectory(_dir);
        var file = Path.Combine(_dir, "Sysmon64.exe");
        if (!File.Exists(file) || !Sha256(file).Equals(sha, StringComparison.OrdinalIgnoreCase))
        {
            await client.DownloadSysmonAsync(agentId, secret, file, ct);
            if (!Sha256(file).Equals(sha, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(file);
                throw new InvalidOperationException("Downloaded Sysmon64.exe does not match the server's SHA-256; not run.");
            }
        }
        var (ok, output) = await PowerShellAsync(
            $"$s = Get-AuthenticodeSignature -LiteralPath '{file.Replace("'", "''")}'; '{{0}}|{{1}}' -f $s.Status, $s.SignerCertificate.Subject", ct);
        var line = output.Trim().Split('\n').LastOrDefault()?.Trim() ?? "";
        if (!ok || !line.StartsWith("Valid|", StringComparison.Ordinal) || !line.Contains("O=Microsoft Corporation", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Sysmon64.exe is not validly signed by Microsoft ({line}); not run.");
        return file;
    }

    private async Task<string> EnsureConfigAsync(ServerClient client, Guid agentId, string secret, string sha, CancellationToken ct)
    {
        Directory.CreateDirectory(_dir);
        var file = Path.Combine(_dir, "sysmon-config.xml");
        if (File.Exists(file) && Sha256(file).Equals(sha, StringComparison.OrdinalIgnoreCase)) return file;
        var xml = await client.GetSysmonConfigAsync(agentId, secret, ct);
        var bytes = Encoding.UTF8.GetBytes(xml);
        if (!Convert.ToHexString(SHA256.HashData(bytes)).Equals(sha, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The Sysmon configuration changed while it was downloaded; trying again next cycle.");
        await File.WriteAllBytesAsync(file, bytes, ct);
        return file;
    }

    private static async Task RunSysmonAsync(string exe, IReadOnlyList<string> args, CancellationToken ct)
    {
        var (ok, output) = await Probes.RunAsync(exe, [.. args], TimeSpan.FromMinutes(3), ct);
        if (!ok)
        {
            var tail = string.Join(' ', output.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).TakeLast(3));
            throw new InvalidOperationException($"{Path.GetFileName(exe)} {string.Join(' ', args.Select(a => a.Contains('\\') ? Path.GetFileName(a) : a))} failed: {tail}");
        }
    }

    private static string Sha256(string file)
    {
        using var fs = File.OpenRead(file);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    // ---------------- Wazuh ----------------

    public static string OssecConf => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "ossec-agent", "ossec.conf");

    /// <summary>Adds (or removes) the ServerGuard block that makes the Wazuh agent collect the Sysmon log, then restarts it.</summary>
    private static async Task<(bool Installed, bool Forwarding)> ApplyWazuhAsync(bool want, CancellationToken ct)
    {
        var path = OssecConf;
        if (!File.Exists(path)) return (false, false);
        var xml = await File.ReadAllTextAsync(path, ct);
        if (WazuhConfig.Apply(xml, want) is { } updated)
        {
            var backup = path + ".serverguard.bak";
            if (!File.Exists(backup)) File.Copy(path, backup);
            await File.WriteAllTextAsync(path, updated, ct);
            await PowerShellAsync("Restart-Service -Name WazuhSvc -Force -ErrorAction Stop", ct);
            AgentLog.Write(want ? "Wazuh agent now collects the Sysmon log." : "Sysmon log removed from the Wazuh agent.");
            xml = updated;
        }
        return (true, WazuhConfig.Collects(xml));
    }

    // ---------------- detections ----------------

    /// <summary>Sysmon events since the bookmark (first run: the last hour). Input: two numbers.</summary>
    private static string EventsScript(long after) => $$"""
        $ErrorActionPreference = 'Stop'
        $after = [long]{{after}}
        $f = @{ LogName = '{{LogName}}'; Id = {{string.Join(", ", SysmonRules.EventIds)}} }
        if ($after -le 0) { $f.StartTime = (Get-Date).AddHours(-1) }
        $ev = @(Get-WinEvent -FilterHashtable $f -MaxEvents 3000 -ErrorAction SilentlyContinue | Where-Object { $_.RecordId -gt $after } | Sort-Object RecordId)
        $keep = 'Image','ParentImage','CommandLine','User','SourceImage','TargetImage','GrantedAccess','ImageLoaded','Signed','SignatureStatus','Signature'
        $out = foreach ($e in $ev) {
          $d = [ordered]@{ r = $e.RecordId; at = $e.TimeCreated.ToUniversalTime().ToString('o'); id = $e.Id }
          ([xml]$e.ToXml()).Event.EventData.Data | Where-Object { $keep -contains $_.Name } | ForEach-Object { $d[$_.Name] = "$($_.'#text')" }
          [pscustomobject]$d
        }
        $last = if ($ev.Count) { ($ev | Select-Object -Last 1).RecordId } else { $after }
        [pscustomobject]@{ last = $last; events = @($out) } | ConvertTo-Json -Compress -Depth 3
        """;

    private static async Task<List<SysmonHit>> ReadHitsAsync(State state, IReadOnlyList<string> allow, CancellationToken ct)
    {
        var (ok, output) = await PowerShellAsync(EventsScript(state.LastRecordId), ct);
        if (!ok) return [];
        var (last, events) = ParseEvents(output);
        state.LastRecordId = Math.Max(state.LastRecordId, last);
        var hits = events.Select(e => SysmonRules.Match(e, allow) is { } rule ? SysmonRules.Hit(e, rule) : null).OfType<SysmonHit>().ToList();
        return hits.Count > MaxHitsPerReport ? hits[^MaxHitsPerReport..] : hits;
    }

    /// <summary>Parses the events script output (unit-tested).</summary>
    public static (long Last, List<SysmonEvent> Events) ParseEvents(string output)
    {
        var json = output.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.StartsWith('{'));
        if (json is null) return (0, []);
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var last = root.TryGetProperty("last", out var l) && l.TryGetInt64(out var n) ? n : 0;
            var list = new List<SysmonEvent>();
            if (root.TryGetProperty("events", out var arr))
            {
                IEnumerable<JsonElement> items = arr.ValueKind switch { JsonValueKind.Array => arr.EnumerateArray(), JsonValueKind.Object => [arr], _ => [] };
                foreach (var e in items)
                {
                    string? S(string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } s ? s : null;
                    var id = e.TryGetProperty("id", out var i) && i.TryGetInt32(out var x) ? x : 0;
                    var rec = e.TryGetProperty("r", out var r) && r.TryGetInt64(out var y) ? y : 0;
                    var at = DateTimeOffset.TryParse(S("at"), out var t) ? t : DateTimeOffset.UtcNow;
                    list.Add(new SysmonEvent(rec, at, id, S("Image"), S("ParentImage"), S("CommandLine"), S("User"), S("SourceImage"), S("TargetImage"),
                        S("GrantedAccess"), S("ImageLoaded"), S("Signed"), S("SignatureStatus"), S("Signature")));
                }
            }
            return (last, list);
        }
        catch (JsonException) { return (0, []); }
    }

    private static async Task<(bool Ok, string Output)> PowerShellAsync(string script, CancellationToken ct) =>
        await Probes.RunAsync("powershell.exe",
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script))], TimeSpan.FromMinutes(3), ct);
}

/// <summary>The ServerGuard block in the Wazuh agent's ossec.conf (Wazuh reads every &lt;ossec_config&gt; block in the file).</summary>
public static class WazuhConfig
{
    public const string Begin = "<!-- ServerGuard: Sysmon begin -->", End = "<!-- ServerGuard: Sysmon end -->";

    public static readonly string Block = $"""
        {Begin}
        <ossec_config>
          <localfile>
            <location>{SysmonManager.LogName}</location>
            <log_format>eventchannel</log_format>
          </localfile>
        </ossec_config>
        {End}
        """;

    /// <summary>True when the Wazuh agent already collects the Sysmon log (our block or the admin's own).</summary>
    public static bool Collects(string xml) => xml.Contains(SysmonManager.LogName, StringComparison.OrdinalIgnoreCase);

    /// <summary>The new file content, or null when nothing has to change. Pure: unit-tested.</summary>
    public static string? Apply(string xml, bool want)
    {
        var b = xml.IndexOf(Begin, StringComparison.Ordinal);
        var e = b < 0 ? -1 : xml.IndexOf(End, b, StringComparison.Ordinal);
        var ours = b >= 0 && e > b;
        if (want)
        {
            if (ours || Collects(xml)) return null; // already collected (by us or by the admin's own configuration)
            var nl = xml.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
            return xml.TrimEnd() + nl + nl + Block.ReplaceLineEndings(nl) + nl;
        }
        if (!ours) return null;
        var before = xml[..b].TrimEnd();
        var after = xml[(e + End.Length)..].TrimStart('\r', '\n');
        var sep = xml.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        return after.Length > 0 ? before + sep + after : before + sep;
    }
}
