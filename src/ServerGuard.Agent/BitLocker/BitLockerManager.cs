using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ServerGuard.Core.Operations;

namespace ServerGuard.Agent.BitLocker;

/// <summary>
/// BitLocker on this computer: reports the drives' state and, when IT turned it on, encrypts the system drive with the TPM
/// (no PIN, users notice nothing) and the fixed data drives (unlocked automatically). Every recovery key is backed up to
/// the computer's object in Active Directory (the "ServerGuard BitLocker" policy allows it); IT reads it from the dashboard
/// when a PC asks for the recovery key. Never decrypts and never restarts the computer.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class BitLockerManager(string? dataDir = null)
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan ProbeInterval = TimeSpan.FromHours(6);
    private const int MaxAttemptsPerDay = 2;

    // Fixed script: state of the TPM and the volumes as JSON.
    private const string StatusScript = """
        $ErrorActionPreference = 'Stop'
        $t = Get-Tpm
        $vols = @(Get-BitLockerVolume | ForEach-Object {
          $letter = "$($_.MountPoint)".TrimEnd('\')
          $drive = if ($letter -match '^[A-Za-z]:$') { (Get-Volume -DriveLetter $letter[0] -ErrorAction SilentlyContinue).DriveType } else { $null }
          [pscustomobject]@{ mountPoint = $letter; type = "$($_.VolumeType)"; status = "$($_.VolumeStatus)"; protection = "$($_.ProtectionStatus)"
            percent = [int]$_.EncryptionPercentage; method = "$($_.EncryptionMethod)"; removable = ("$drive" -eq 'Removable')
            keys = @($_.KeyProtector | Where-Object { "$($_.KeyProtectorType)" -eq 'RecoveryPassword' } | ForEach-Object { "$($_.KeyProtectorId)".Trim('{','}') }) }
        })
        [pscustomobject]@{ tpmPresent = [bool]$t.TpmPresent; tpmReady = [bool]$t.TpmReady; volumes = $vols } | ConvertTo-Json -Compress -Depth 4
        """;

    private readonly string _stateFile = Path.Combine(dataDir ?? AgentConfig.DataDirectory, "bitlocker.json");
    private DateTimeOffset _lastPoll = DateTimeOffset.MinValue;
    private DateTimeOffset _lastProbe = DateTimeOffset.MinValue;
    private Task? _running;
    private (bool Present, bool Ready, List<BitLockerVolume> Volumes)? _status;
    private string? _lastError;
    private DateTimeOffset? _lastAttempt;
    private readonly List<DateTimeOffset> _attempts = [];

    private sealed class State { public List<string> Escrowed { get; set; } = []; }

    private State LoadState()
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
                AgentLog.Write($"BitLocker sync failed: {ex.Message}");
            }
        }, ct);
    }

    private async Task SyncAsync(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        var orders = await client.GetBitLockerOrdersAsync(agentId, secret, ct);
        if (orders is null) return; // server without the BitLocker module
        var changed = false;
        var probed = false;
        if (_status is null || DateTimeOffset.UtcNow - _lastProbe > ProbeInterval) { changed |= await ProbeAsync(ct); probed = true; }
        if (_status is not { } st) return;

        var state = LoadState();
        // Back up every recovery key not backed up yet (also keys of drives encrypted before ServerGuard).
        foreach (var v in st.Volumes.Where(v => !v.Removable))
            foreach (var id in v.RecoveryKeyIds.Where(id => !state.Escrowed.Contains(id, StringComparer.OrdinalIgnoreCase)))
            {
                var (ok, output) = await RunAsync(EscrowScript(v.MountPoint, id), TimeSpan.FromMinutes(2), ct);
                if (ok) { state.Escrowed.Add(id); SaveState(state); changed = true; AgentLog.Write($"BitLocker: recovery key {id[..8]} of {v.MountPoint} backed up to AD"); }
                else { _lastError = $"Backing up the recovery key of {v.MountPoint} to AD failed: {Trim(output)}"; changed = true; }
            }

        _attempts.RemoveAll(a => DateTimeOffset.UtcNow - a > TimeSpan.FromDays(1));
        if (_attempts.Count < MaxAttemptsPerDay && NextAction(orders, st.Ready, st.Volumes) is { } action)
        {
            _attempts.Add(DateTimeOffset.UtcNow);
            _lastAttempt = DateTimeOffset.UtcNow;
            AgentLog.Write($"BitLocker: encrypting {action.MountPoint} ({(action.System ? "system drive, TPM" : "data drive, auto-unlock")})");
            var (ok, output) = await RunAsync(action.System ? SystemScript(action.MountPoint) : DataScript(action.MountPoint), TimeSpan.FromMinutes(10), ct);
            _lastError = ok ? null : $"Encrypting {action.MountPoint} failed: {Trim(output)}";
            AgentLog.Write(ok ? $"BitLocker: encryption of {action.MountPoint} started" : $"BitLocker: {_lastError}");
            await ProbeAsync(ct);
            probed = changed = true;
            // Back up the new key right away (next cycle would too).
            st = _status!.Value;
            foreach (var v in st.Volumes.Where(v => v.MountPoint == action.MountPoint))
                foreach (var id in v.RecoveryKeyIds.Where(id => !state.Escrowed.Contains(id, StringComparer.OrdinalIgnoreCase)))
                    if ((await RunAsync(EscrowScript(v.MountPoint, id), TimeSpan.FromMinutes(2), ct)).Ok) { state.Escrowed.Add(id); SaveState(state); }
        }
        var encrypting = st.Volumes.Any(v => v.Status == "EncryptionInProgress");
        if (encrypting && !probed) { await ProbeAsync(ct); st = _status!.Value; } // progress for the dashboard
        if (!changed && !probed && !encrypting) return;
        await client.ReportBitLockerAsync(agentId, secret, new AgentBitLockerReport(st.Present, st.Ready, st.Volumes, state.Escrowed, _lastError, _lastAttempt,
            st.Volumes.Any(v => v.Status == "EncryptionInProgress")), ct);
    }

    /// <summary>
    /// What to encrypt next (pure, unit-tested): the system drive first (needs a ready TPM), then fixed data drives
    /// (only once the system drive is protected, so their auto-unlock key is safe). Removable drives are never touched.
    /// </summary>
    /// <summary>
    /// Reset and join: encrypted data drives (not the OS drive) whose recovery keys are not all backed up to AD yet, after
    /// trying to back them up now. Such a drive would stay locked after the reset.
    /// </summary>
    public async Task<IReadOnlyList<string>> UnescrowedDataDrivesAsync(string osDrive, CancellationToken ct)
    {
        var (ok, output) = await RunAsync(StatusScript, TimeSpan.FromMinutes(2), ct);
        if (!ok || ParseStatus(output) is not { } st) return [];
        var state = LoadState();
        var missing = new List<string>();
        foreach (var v in st.Volumes.Where(v => !v.Removable && !v.MountPoint.Equals(osDrive.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                     && v.Status is not ("FullyDecrypted" or "")))
        {
            foreach (var id in v.RecoveryKeyIds.Where(id => !state.Escrowed.Contains(id, StringComparer.OrdinalIgnoreCase)))
                if ((await RunAsync(EscrowScript(v.MountPoint, id), TimeSpan.FromMinutes(2), ct)).Ok) { state.Escrowed.Add(id); SaveState(state); }
            if (v.RecoveryKeyIds.Count == 0 || v.RecoveryKeyIds.Any(id => !state.Escrowed.Contains(id, StringComparer.OrdinalIgnoreCase)))
                missing.Add(v.MountPoint);
        }
        return missing;
    }

    public static (string MountPoint, bool System)? NextAction(AgentBitLockerOrders orders, bool tpmReady, IReadOnlyList<BitLockerVolume> volumes)
    {
        var system = volumes.FirstOrDefault(v => v.Type == "OperatingSystem");
        if (system is null) return null;
        if (system.Status == "FullyDecrypted")
            return orders.EncryptSystem && tpmReady && IsDrive(system.MountPoint) ? (system.MountPoint, true) : null;
        if (!orders.EncryptDataDrives || system.Status != "FullyEncrypted" || system.Protection != "On") return null;
        var data = volumes.FirstOrDefault(v => v.Type == "Data" && !v.Removable && v.Status == "FullyDecrypted" && IsDrive(v.MountPoint));
        return data is null ? null : (data.MountPoint, false);
    }

    [GeneratedRegex("^[A-Z]:$", RegexOptions.IgnoreCase)]
    private static partial Regex DriveRx();

    [GeneratedRegex("^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$", RegexOptions.IgnoreCase)]
    private static partial Regex KeyIdRx();

    private static bool IsDrive(string mountPoint) => DriveRx().IsMatch(mountPoint);

    // The scripts below only ever get a drive letter and a GUID from this computer, both checked against a strict pattern.

    /// <summary>System drive: TPM protector (no PIN), XTS-AES 256, used space only; then a recovery password, backed up to AD.</summary>
    public static string SystemScript(string mountPoint)
    {
        if (!IsDrive(mountPoint)) throw new ArgumentException("Invalid drive.");
        return $$"""
            $ErrorActionPreference = 'Stop'
            $t = Get-Tpm
            if (-not $t.TpmPresent -or -not $t.TpmReady) { throw 'The TPM is missing or not ready (turn it on in the BIOS/UEFI).' }
            Enable-BitLocker -MountPoint '{{mountPoint}}' -TpmProtector -EncryptionMethod XtsAes256 -UsedSpaceOnly -SkipHardwareTest -WarningAction SilentlyContinue | Out-Null
            $v = Get-BitLockerVolume -MountPoint '{{mountPoint}}'
            if (-not ($v.KeyProtector | Where-Object { "$($_.KeyProtectorType)" -eq 'RecoveryPassword' })) {
              Add-BitLockerKeyProtector -MountPoint '{{mountPoint}}' -RecoveryPasswordProtector -WarningAction SilentlyContinue | Out-Null
            }
            'ok'
            """;
    }

    /// <summary>Fixed data drive: recovery password protector, unlocked automatically by the (encrypted) system drive.</summary>
    public static string DataScript(string mountPoint)
    {
        if (!IsDrive(mountPoint)) throw new ArgumentException("Invalid drive.");
        return $$"""
            $ErrorActionPreference = 'Stop'
            Enable-BitLocker -MountPoint '{{mountPoint}}' -RecoveryPasswordProtector -EncryptionMethod XtsAes256 -UsedSpaceOnly -WarningAction SilentlyContinue | Out-Null
            Enable-BitLockerAutoUnlock -MountPoint '{{mountPoint}}' | Out-Null
            'ok'
            """;
    }

    public static string EscrowScript(string mountPoint, string keyId)
    {
        if (!IsDrive(mountPoint) || !KeyIdRx().IsMatch(keyId)) throw new ArgumentException("Invalid drive or key ID.");
        return $$"""
            $ErrorActionPreference = 'Stop'
            Backup-BitLockerKeyProtector -MountPoint '{{mountPoint}}' -KeyProtectorId '{{{keyId}}}' | Out-Null
            'ok'
            """;
    }

    private async Task<bool> ProbeAsync(CancellationToken ct)
    {
        _lastProbe = DateTimeOffset.UtcNow;
        var (ok, output) = await RunAsync(StatusScript, TimeSpan.FromMinutes(2), ct);
        if (!ok || ParseStatus(output) is not { } s)
        {
            AgentLog.Write($"BitLocker status failed: {Trim(output)}");
            return false;
        }
        var changed = _status is not { } old || old.Ready != s.Ready || JsonSerializer.Serialize(old.Volumes) != JsonSerializer.Serialize(s.Volumes);
        _status = s;
        return changed;
    }

    private static async Task<(bool Ok, string Output)> RunAsync(string script, TimeSpan timeout, CancellationToken ct) =>
        await Probes.RunAsync("powershell.exe",
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script))], timeout, ct);

    private static string Trim(string s) => s.Trim() is { Length: > 300 } t ? t[..300] : s.Trim();

    public static (bool Present, bool Ready, List<BitLockerVolume> Volumes)? ParseStatus(string output)
    {
        var json = output.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.StartsWith('{'));
        if (json is null) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            var vols = new List<BitLockerVolume>();
            if (r.TryGetProperty("volumes", out var arr))
            {
                IEnumerable<JsonElement> list = arr.ValueKind switch { JsonValueKind.Array => arr.EnumerateArray(), JsonValueKind.Object => [arr], _ => [] };
                foreach (var v in list)
                {
                    var keys = v.TryGetProperty("keys", out var k)
                        ? k.ValueKind switch
                        {
                            JsonValueKind.Array => k.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList(),
                            JsonValueKind.String => [k.GetString()!],
                            _ => [],
                        } : [];
                    vols.Add(new BitLockerVolume(v.GetProperty("mountPoint").GetString() ?? "", v.GetProperty("type").GetString() ?? "",
                        v.GetProperty("status").GetString() ?? "", v.GetProperty("protection").GetString() ?? "", v.GetProperty("percent").GetInt32(),
                        v.TryGetProperty("method", out var m) && m.GetString() is { Length: > 0 } ms && ms != "None" ? ms : null,
                        v.TryGetProperty("removable", out var rm) && rm.ValueKind == JsonValueKind.True, keys));
                }
            }
            return (r.GetProperty("tpmPresent").GetBoolean(), r.GetProperty("tpmReady").GetBoolean(), vols);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException) { return null; }
    }
}
