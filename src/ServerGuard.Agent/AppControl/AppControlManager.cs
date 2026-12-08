using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ServerGuard.Core.AppControl;

namespace ServerGuard.Agent.AppControl;

/// <summary>
/// App Control for Business (WDAC) on this computer: installs the ServerGuard policy the server built (an unsigned base
/// policy, so deleting the file always removes it), refreshes it without a restart where Windows allows, and reports
/// the programs it would block (audit) or blocked (enforce) so IT can allow them. Needs Windows 10 1903 or later.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AppControlManager(string? dataDir = null, string? policyDir = null)
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(5);
    public const int MinBuild = 18362; // 1903: multiple policies in CiPolicies\Active
    private const int MaxEventsPerReport = 500;

    private readonly string _stateFile = Path.Combine(dataDir ?? AgentConfig.DataDirectory, "appcontrol.json");
    private readonly string _policyDir = policyDir ?? Path.Combine(Environment.SystemDirectory, "CodeIntegrity", "CiPolicies", "Active");
    private DateTimeOffset _lastPoll = DateTimeOffset.MinValue;
    private Task? _running;

    public sealed class State
    {
        public string? PolicyId { get; set; }
        public string? Sha256 { get; set; }
        public string? Mode { get; set; }
        public long LastRecordId { get; set; }
        public bool RebootNeeded { get; set; }
        public string? Error { get; set; }
    }

    public State LoadState()
    {
        try { return File.Exists(_stateFile) ? JsonSerializer.Deserialize<State>(File.ReadAllText(_stateFile)) ?? new() : new(); }
        catch (Exception ex) when (ex is JsonException or IOException) { return new(); }
    }

    private void SaveState(State s)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_stateFile)!);
        File.WriteAllText(_stateFile, JsonSerializer.Serialize(s));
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
                AgentLog.Write($"App Control sync failed: {ex.Message}");
            }
        }, ct);
    }

    private async Task SyncAsync(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        var orders = await client.GetAppControlOrdersAsync(agentId, secret, ct);
        if (orders is null) return; // server without the App Control module
        var state = LoadState();
        var build = Environment.OSVersion.Version.Build;
        var supported = build >= MinBuild;

        if (supported)
        {
            var action = Plan(orders, state);
            if (action != PlanAction.None)
            {
                state.Error = null;
                try { await ApplyAsync(action, orders, state, ct); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or InvalidOperationException)
                {
                    state.Error = ex.Message;
                    AgentLog.Write($"App Control: {ex.Message}");
                }
                SaveState(state);
            }
        }
        else if (orders.PolicyId is not null) state.Error = $"Windows build {build} is too old for App Control policies (needs 1903 / build {MinBuild}).";

        var events = state.PolicyId is null ? [] : await ReadEventsAsync(state, ct);
        await client.ReportAppControlAsync(agentId, secret, new AgentAppControlReport(state.PolicyId, state.Sha256, state.Mode, state.Error,
            state.RebootNeeded, supported, build, events), ct);
        SaveState(state); // the event bookmark moves only after the server accepted the batch
    }

    public enum PlanAction { None, Install, Remove }

    /// <summary>What to do with the orders (pure, unit-tested).</summary>
    public static PlanAction Plan(AgentAppControlOrders orders, State state)
    {
        if (orders.PolicyId is null || orders.Mode == AppControlModes.Off)
            return state.PolicyId is null ? PlanAction.None : PlanAction.Remove;
        if (orders.CipBase64 is null || orders.Sha256 is null) return PlanAction.None; // server could not build the policy
        return string.Equals(state.Sha256, orders.Sha256, StringComparison.OrdinalIgnoreCase) && string.Equals(state.PolicyId, orders.PolicyId, StringComparison.OrdinalIgnoreCase)
            ? PlanAction.None : PlanAction.Install;
    }

    private async Task ApplyAsync(PlanAction action, AgentAppControlOrders orders, State state, CancellationToken ct)
    {
        if (action == PlanAction.Remove)
        {
            var file = PolicyFile(state.PolicyId!);
            var removed = false;
            if (CiTool is { } tool)
                removed = (await Probes.RunAsync(tool, ["--remove-policy", "{" + state.PolicyId!.Trim('{', '}') + "}", "-json"], TimeSpan.FromMinutes(2), ct)).Ok;
            if (File.Exists(file)) File.Delete(file);
            AgentLog.Write($"App Control: policy {state.PolicyId} removed{(removed ? "" : " (takes full effect after a restart)")}");
            state.RebootNeeded = !removed;
            state.PolicyId = state.Sha256 = state.Mode = null;
            return;
        }

        var bytes = Convert.FromBase64String(orders.CipBase64!);
        var sha = Convert.ToHexString(SHA256.HashData(bytes));
        if (!string.Equals(sha, orders.Sha256, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("The policy file arrived damaged (hash mismatch); retrying later.");
        if (state.PolicyId is { } old && !string.Equals(old, orders.PolicyId, StringComparison.OrdinalIgnoreCase) && File.Exists(PolicyFile(old)))
            File.Delete(PolicyFile(old)); // a new policy id replaces the old one
        Directory.CreateDirectory(_policyDir);
        var target = PolicyFile(orders.PolicyId!);
        var tmp = target + ".tmp";
        await File.WriteAllBytesAsync(tmp, bytes, ct);
        File.Move(tmp, target, overwrite: true);

        var (ok, output) = CiTool is { } ci
            ? await Probes.RunAsync(ci, ["--update-policy", target, "-json"], TimeSpan.FromMinutes(2), ct)
            : await PowerShellAsync(RefreshScript(target), ct);
        state.PolicyId = orders.PolicyId;
        state.Sha256 = sha;
        state.Mode = orders.Mode;
        state.RebootNeeded = !ok;
        if (!ok) state.Error = $"Policy saved; Windows will load it after a restart ({Trim(output)}).";
        AgentLog.Write($"App Control: policy {orders.Version} ({orders.Mode}) installed{(ok ? "" : ", active after restart")}");
    }

    private string PolicyFile(string policyId) => Path.Combine(_policyDir, "{" + policyId.Trim('{', '}').ToUpperInvariant() + "}.cip");

    private static string? CiTool => Path.Combine(Environment.SystemDirectory, "CiTool.exe") is var p && File.Exists(p) ? p : null; // Windows 11 22H2+

    /// <summary>Windows 10: ask Code Integrity to load the policy file now (WMI method behind RefreshPolicy).</summary>
    private static string RefreshScript(string path) => $$"""
        $ErrorActionPreference = 'Stop'
        $r = Invoke-CimMethod -Namespace root\Microsoft\Windows\CI -ClassName PS_UpdateAndCompareCIPolicy -MethodName Update -Arguments @{ FilePath = '{{path.Replace("'", "''")}}' }
        if ($r.ReturnValue -ne 0) { throw "Update returned $($r.ReturnValue)" }
        'ok'
        """;

    // ---------------- events ----------------

    /// <summary>
    /// CodeIntegrity 3076 (audit: would be blocked) and 3077 (blocked), with the signer from the matching 3089 events.
    /// Fixed script; the only input is the last record id (a number).
    /// </summary>
    private static string EventsScript(long after) => $$"""
        $ErrorActionPreference = 'Stop'
        $after = [long]{{after}}
        $log = 'Microsoft-Windows-CodeIntegrity/Operational'
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 3076, 3077, 3089 } -MaxEvents 5000 -ErrorAction SilentlyContinue | Where-Object { $_.RecordId -gt $after } | Sort-Object RecordId)
        $sig = @{}
        foreach ($e in $ev | Where-Object Id -eq 3089) {
          $d = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = "$($_.'#text')" }
          $k = "$($e.ActivityId)"
          if (-not $sig.ContainsKey($k) -and $d['PublisherName']) { $sig[$k] = $d }
        }
        $out = foreach ($e in $ev | Where-Object { $_.Id -ne 3089 }) {
          $d = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = "$($_.'#text')" }
          $s = $sig["$($e.ActivityId)"]
          $user = try { $e.UserId.Translate([System.Security.Principal.NTAccount]).Value } catch { "$($e.UserId)" }
          [pscustomobject]@{ r = $e.RecordId; at = $e.TimeCreated.ToUniversalTime().ToString('o'); enf = ($e.Id -eq 3077)
            file = $d['File Name']; proc = $d['Process Name']; user = $user; sha256 = $d['SHA256 Hash']; sha1 = $d['SHA1 Hash']; policy = $d['PolicyName']
            pub = $s.PublisherName; iss = $s.IssuerName; isstbs = $s.IssuerTBSHash }
        }
        $last = if ($ev.Count) { ($ev | Select-Object -Last 1).RecordId } else { $after }
        [pscustomobject]@{ last = $last; events = @($out) } | ConvertTo-Json -Compress -Depth 3
        """;

    private static async Task<List<AppControlEvent>> ReadEventsAsync(State state, CancellationToken ct)
    {
        var (ok, output) = await PowerShellAsync(EventsScript(state.LastRecordId), ct);
        if (!ok) return [];
        var (last, events) = ParseEvents(output);
        state.LastRecordId = Math.Max(state.LastRecordId, last);
        return events.Count > MaxEventsPerReport ? events[^MaxEventsPerReport..] : events;
    }

    /// <summary>Parses the events script output (unit-tested).</summary>
    public static (long Last, List<AppControlEvent> Events) ParseEvents(string output)
    {
        var json = output.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.StartsWith('{'));
        if (json is null) return (0, []);
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var last = root.TryGetProperty("last", out var l) && l.TryGetInt64(out var n) ? n : 0;
            var list = new List<AppControlEvent>();
            if (root.TryGetProperty("events", out var arr))
            {
                IEnumerable<JsonElement> items = arr.ValueKind switch { JsonValueKind.Array => arr.EnumerateArray(), JsonValueKind.Object => [arr], _ => [] };
                foreach (var e in items)
                {
                    string? S(string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } x ? x : null;
                    if (S("file") is not { } file) continue;
                    list.Add(new AppControlEvent(
                        DateTimeOffset.TryParse(S("at"), out var at) ? at : DateTimeOffset.UtcNow,
                        e.TryGetProperty("enf", out var enf) && enf.ValueKind == JsonValueKind.True,
                        NormalizePath(file), S("proc") is { } p ? NormalizePath(p) : null, S("user"), S("sha256"), S("sha1"), S("pub"), S("iss"), S("isstbs"), S("policy")));
                }
            }
            return (last, list);
        }
        catch (JsonException) { return (0, []); }
    }

    /// <summary>CodeIntegrity reports device paths (\Device\HarddiskVolume3\...); show them as C:\... using the real drive mapping.</summary>
    public static string NormalizePath(string path, IReadOnlyDictionary<string, string>? devices = null)
    {
        var p = path.Trim();
        if (p.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            foreach (var (device, letter) in devices ?? DeviceMap.Value)
                if (p.StartsWith(device + @"\", StringComparison.OrdinalIgnoreCase)) return letter + p[device.Length..];
        return p.StartsWith(@"\??\", StringComparison.Ordinal) ? p[4..] : p;
    }

    private static readonly Lazy<IReadOnlyDictionary<string, string>> DeviceMap = new(() =>
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var buffer = new char[1024];
        foreach (var drive in DriveInfo.GetDrives())
        {
            var letter = drive.Name.TrimEnd('\\');
            var n = QueryDosDevice(letter, buffer, buffer.Length);
            if (n > 0) map[new string(buffer, 0, Array.IndexOf(buffer, '\0') is var z and >= 0 ? z : (int)n)] = letter;
        }
        return map;
    });

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string deviceName, char[] targetPath, int max);

    private static async Task<(bool Ok, string Output)> PowerShellAsync(string script, CancellationToken ct) =>
        await Probes.RunAsync("powershell.exe",
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script))], TimeSpan.FromMinutes(3), ct);

    private static string Trim(string s) => s.Trim() is { Length: > 300 } t ? t[..300] : s.Trim();
}
