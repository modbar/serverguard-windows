using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using ServerGuard.Core.CredentialProtection;

namespace ServerGuard.Agent.CredentialProtection;

/// <summary>HKLM DWORD values (abstracted so the planning logic is unit-tested without touching the real registry).</summary>
public interface IRegistryStore
{
    int? Get(string key, string name);
    void Set(string key, string name, int value);
    void Delete(string key, string name);
}

[SupportedOSPlatform("windows")]
public sealed class MachineRegistry : IRegistryStore
{
    private static RegistryKey Hklm => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

    public int? Get(string key, string name)
    {
        using var k = Hklm.OpenSubKey(key);
        return k?.GetValue(name) switch { int i => i, _ => null };
    }

    public void Set(string key, string name, int value)
    {
        using var k = Hklm.CreateSubKey(key, true);
        k.SetValue(name, value, RegistryValueKind.DWord);
    }

    public void Delete(string key, string name)
    {
        using var k = Hklm.OpenSubKey(key, true);
        k?.DeleteValue(name, false);
    }
}

/// <summary>
/// Credential theft protection on this computer: LSA protection (audit first, then lsass as a protected process),
/// Credential Guard (secrets isolated by virtualization-based security, set without the UEFI lock so it can be turned
/// off remotely) and WDigest off (no clear-text passwords in memory). Every value ServerGuard changes is remembered
/// and put back when the computer leaves the policy. Never restarts the computer: it reports that a restart is needed.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class CredentialProtectionManager(string? dataDir = null, IRegistryStore? registry = null)
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(10);
    private const int MaxEventsPerReport = 300;
    public const int NoUefiLockBuild = 22621; // Windows 11 22H2 / Server 2025: RunAsPPL = 2 (no UEFI variable)

    public const string LsaKey = @"SYSTEM\CurrentControlSet\Control\Lsa";
    public const string IfeoKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe";
    public const string DeviceGuardKey = @"SYSTEM\CurrentControlSet\Control\DeviceGuard";
    public const string WDigestKey = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";

    private readonly string _stateFile = Path.Combine(dataDir ?? AgentConfig.DataDirectory, "credprotect.json");
    private readonly IRegistryStore _reg = registry ?? new MachineRegistry();
    private DateTimeOffset _lastPoll = DateTimeOffset.MinValue;
    private Task? _running;

    public sealed class State
    {
        /// <summary>"key|name" → the value before ServerGuard changed it (null = it did not exist).</summary>
        public Dictionary<string, int?> Originals { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>Last time a value that needs a restart was changed.</summary>
        public DateTimeOffset? RestartChangeUtc { get; set; }
        public long LastRecordId { get; set; }
        public string? LsaMode { get; set; }
        public bool Managed { get; set; }
    }

    /// <summary>One registry value the policy wants. Value null = put back what was there before ServerGuard.</summary>
    public sealed record Change(string Key, string Name, int? Value, bool NeedsRestart);

    /// <summary>What this computer is (from the status probe).</summary>
    public sealed record Facts(int Build, bool IsDomainController, bool EditionSupported, bool? VbsCapable);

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
                AgentLog.Write($"Credential protection sync failed: {ex.Message}");
            }
        }, ct);
    }

    private async Task SyncAsync(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        var orders = await client.GetCredentialOrdersAsync(agentId, secret, ct);
        if (orders is null) return; // server without the module
        var state = LoadState();
        var probe = await ProbeAsync(ct);
        var facts = new Facts(Environment.OSVersion.Version.Build, probe.IsDc, probe.EditionSupported, probe.VbsCapable);
        string? error = null;
        try
        {
            if (Apply(Desired(orders, facts), _reg, state)) state.RestartChangeUtc = DateTimeOffset.UtcNow;
            state.Managed = orders.Managed;
            state.LsaMode = orders.Managed ? orders.LsaMode : LsaModes.Off;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            error = ex.Message;
            AgentLog.Write($"Credential protection: {ex.Message}");
        }
        SaveState(state);
        if (error is null && orders.Managed && orders.CredentialGuard && !facts.IsDomainController)
            error = !facts.EditionSupported ? $"Credential Guard needs Windows Enterprise, Education or Server ({probe.Edition})."
                : facts.VbsCapable == false ? "Credential Guard needs virtualization support (VT-x/AMD-V with SLAT) turned on in the firmware." : null;

        var events = state.LsaMode == LsaModes.Off ? [] : await ReadEventsAsync(state, ct);
        var restart = state.RestartChangeUtc is { } changed && changed > BootTimeUtc;
        await client.ReportCredentialAsync(agentId, secret, new AgentCredentialReport(
            orders.Managed, state.LsaMode, LsaIsProtected(), (_reg.Get(LsaKey, "RunAsPPL") ?? 0) > 0, _reg.Get(IfeoKey, "AuditLevel") == 8,
            probe.CgRunning, probe.CgConfigured || _reg.Get(LsaKey, "LsaCfgFlags") is 1 or 2, probe.VbsRunning, probe.VbsCapable, probe.SecureBoot, probe.Tpm,
            probe.Edition, probe.EditionSupported, probe.IsDc, _reg.Get(WDigestKey, "UseLogonCredential") is null or 0, restart, error, facts.Build, events), ct);
        SaveState(state); // the event bookmark moves only after the server accepted the batch
    }

    private static DateTimeOffset BootTimeUtc => DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);

    /// <summary>The registry values the orders want on this computer (pure, unit-tested).</summary>
    public static IReadOnlyList<Change> Desired(AgentCredentialOrders o, Facts f)
    {
        var managed = o.Managed;
        var lsa = managed ? o.LsaMode : LsaModes.Off;
        var cg = managed && o.CredentialGuard && !f.IsDomainController && f.EditionSupported && f.VbsCapable != false;
        return
        [
            new(LsaKey, "RunAsPPL", lsa == LsaModes.Enforce ? (f.Build >= NoUefiLockBuild ? 2 : 1) : null, true),
            new(IfeoKey, "AuditLevel", lsa == LsaModes.Audit ? 8 : null, true),
            new(DeviceGuardKey, "EnableVirtualizationBasedSecurity", cg ? 1 : null, true),
            new(DeviceGuardKey, "RequirePlatformSecurityFeatures", cg ? 1 : null, true),
            new(LsaKey, "LsaCfgFlags", cg ? 2 : null, true),
            new(WDigestKey, "UseLogonCredential", managed && o.DisableWDigest ? 0 : null, false),
        ];
    }

    /// <summary>Writes the wanted values, remembering the original of each; returns true when a restart-only value changed.</summary>
    public static bool Apply(IReadOnlyList<Change> changes, IRegistryStore reg, State state)
    {
        var restart = false;
        foreach (var c in changes)
        {
            var id = c.Key + "|" + c.Name;
            var current = reg.Get(c.Key, c.Name);
            if (c.Value is { } want)
            {
                if (current == want) continue;
                if (!state.Originals.ContainsKey(id)) state.Originals[id] = current;
                reg.Set(c.Key, c.Name, want);
                restart |= c.NeedsRestart;
            }
            else if (state.Originals.Remove(id, out var original) && current != original)
            {
                if (original is { } v) reg.Set(c.Key, c.Name, v); else reg.Delete(c.Key, c.Name);
                restart |= c.NeedsRestart;
            }
        }
        return restart;
    }

    // ---------------- status ----------------

    public sealed record Probe(bool CgRunning, bool CgConfigured, bool VbsRunning, bool? VbsCapable, bool? SecureBoot, bool? Tpm, string? Edition, bool EditionSupported, bool IsDc);

    /// <summary>Fixed script, no input: Device Guard state, Secure Boot, TPM and the Windows edition.</summary>
    private const string ProbeScript = """
        $ErrorActionPreference = 'SilentlyContinue'
        $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
        $os = Get-CimInstance Win32_OperatingSystem
        $sb = try { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $null }
        $tpm = try { $null -ne (Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction Stop) } catch { $null }
        [pscustomobject]@{ dg = ($null -ne $dg); running = @($dg.SecurityServicesRunning); configured = @($dg.SecurityServicesConfigured)
          vbs = [int]$dg.VirtualizationBasedSecurityStatus; avail = @($dg.AvailableSecurityProperties); caption = "$($os.Caption)"; ptype = [int]$os.ProductType
          sb = $sb; tpm = $tpm } | ConvertTo-Json -Compress
        """;

    private static async Task<Probe> ProbeAsync(CancellationToken ct)
    {
        var (ok, output) = await PowerShellAsync(ProbeScript, ct);
        return ok ? ParseProbe(output) : new Probe(false, false, false, null, null, null, null, false, false);
    }

    /// <summary>Parses the probe output (unit-tested).</summary>
    public static Probe ParseProbe(string output)
    {
        var json = output.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.StartsWith('{'));
        if (json is null) return new Probe(false, false, false, null, null, null, null, false, false);
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            static int[] Ints(JsonElement r, string n) => r.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Array
                ? [.. v.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Number).Select(x => x.GetInt32())] : [];
            static bool? B(JsonElement r, string n) => r.TryGetProperty(n, out var v) ? v.ValueKind switch { JsonValueKind.True => true, JsonValueKind.False => false, _ => null } : null;
            var hasDg = B(r, "dg") == true;
            var caption = r.TryGetProperty("caption", out var c) && c.GetString() is { Length: > 0 } s ? s.Trim() : null;
            var ptype = r.TryGetProperty("ptype", out var p) && p.TryGetInt32(out var pt) ? pt : 1;
            return new Probe(
                Ints(r, "running").Contains(1), Ints(r, "configured").Contains(1),
                r.TryGetProperty("vbs", out var vbs) && vbs.TryGetInt32(out var vs) && vs == 2,
                hasDg ? Ints(r, "avail").Contains(1) : null,
                B(r, "sb"), B(r, "tpm"), caption, EditionSupports(caption), ptype == 2);
        }
        catch (JsonException) { return new Probe(false, false, false, null, null, null, null, false, false); }
    }

    /// <summary>Credential Guard runs on Enterprise, Education and Server editions, not Home/Pro.</summary>
    public static bool EditionSupports(string? caption) =>
        caption is not null && (caption.Contains("Enterprise", StringComparison.OrdinalIgnoreCase) || caption.Contains("Education", StringComparison.OrdinalIgnoreCase)
            || caption.Contains("Server", StringComparison.OrdinalIgnoreCase));

    /// <summary>True when lsass.exe is a protected process right now (PS_PROTECTION from NtQueryInformationProcess).</summary>
    private static bool LsaIsProtected()
    {
        foreach (var p in Process.GetProcessesByName("lsass"))
            using (p)
            {
                var h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, p.Id);
                if (h == IntPtr.Zero) continue;
                try { return NtQueryInformationProcess(h, 61 /* ProcessProtectionInformation */, out var prot, 1, out _) == 0 && prot != 0; }
                finally { CloseHandle(h); }
            }
        return false;
    }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] private static extern int NtQueryInformationProcess(IntPtr h, int infoClass, out byte info, int length, out int returned);

    // ---------------- lsass load events ----------------

    /// <summary>CodeIntegrity 3065/3066 (audit: would be refused) and 3033/3063 (refused) for lsass.exe. Input: a number.</summary>
    private static string EventsScript(long after) => $$"""
        $ErrorActionPreference = 'Stop'
        $after = [long]{{after}}
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3033, 3063, 3065, 3066 } -MaxEvents 2000 -ErrorAction SilentlyContinue | Where-Object { $_.RecordId -gt $after } | Sort-Object RecordId)
        $out = foreach ($e in $ev) {
          $d = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = "$($_.'#text')" }
          $proc = @($d['ProcessNameBuffer'], $d['Process Name'] | Where-Object { $_ })[0]
          if (-not ("$proc $($e.Message)" -match 'lsass\.exe')) { continue }
          $file = @($d['FileNameBuffer'], $d['File Name'] | Where-Object { $_ })[0]
          [pscustomobject]@{ r = $e.RecordId; at = $e.TimeCreated.ToUniversalTime().ToString('o'); id = $e.Id; file = $file }
        }
        $last = if ($ev.Count) { ($ev | Select-Object -Last 1).RecordId } else { $after }
        [pscustomobject]@{ last = $last; events = @($out) } | ConvertTo-Json -Compress -Depth 3
        """;

    private static async Task<List<LsaLoadEvent>> ReadEventsAsync(State state, CancellationToken ct)
    {
        var (ok, output) = await PowerShellAsync(EventsScript(state.LastRecordId), ct);
        if (!ok) return [];
        var (last, events) = ParseEvents(output);
        state.LastRecordId = Math.Max(state.LastRecordId, last);
        return events.Count > MaxEventsPerReport ? events[^MaxEventsPerReport..] : events;
    }

    /// <summary>Parses the events script output (unit-tested).</summary>
    public static (long Last, List<LsaLoadEvent> Events) ParseEvents(string output)
    {
        var json = output.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.StartsWith('{'));
        if (json is null) return (0, []);
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var last = root.TryGetProperty("last", out var l) && l.TryGetInt64(out var n) ? n : 0;
            var list = new List<LsaLoadEvent>();
            if (root.TryGetProperty("events", out var arr))
            {
                IEnumerable<JsonElement> items = arr.ValueKind switch { JsonValueKind.Array => arr.EnumerateArray(), JsonValueKind.Object => [arr], _ => [] };
                foreach (var e in items)
                {
                    if (!e.TryGetProperty("file", out var f) || f.GetString() is not { Length: > 0 } file) continue;
                    var id = e.TryGetProperty("id", out var i) && i.TryGetInt32(out var x) ? x : 0;
                    var at = e.TryGetProperty("at", out var a) && DateTimeOffset.TryParse(a.GetString(), out var t) ? t : DateTimeOffset.UtcNow;
                    list.Add(new LsaLoadEvent(at, id is 3033 or 3063, id, AppControl.AppControlManager.NormalizePath(file)));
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
