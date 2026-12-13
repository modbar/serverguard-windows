using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using ServerGuard.Core.Operations;

namespace ServerGuard.Agent.Updates;

/// <summary>
/// Windows Update through the built-in Windows Update Agent (works with Microsoft Update or the company's WSUS):
/// scans for missing updates twice a day and installs them when IT asks from the dashboard. Never restarts the
/// computer by itself: a restart is IT's decision (dashboard "Restart") so nobody loses unsaved work.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsUpdater
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan ScanInterval = TimeSpan.FromHours(12);

    // Under ServerGuard's "Stop Windows Update" policy the computer points at a dummy update server; the agent then asks
    // Microsoft's Windows Update directly (ServerSelection 2) so IT-approved updates still arrive. A real WSUS is left alone.
    private static readonly string UseMicrosoftWhenBlocked = $$"""
        $wu = Get-ItemProperty -Path 'HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
        if ($wu -and "$($wu.WUServer)" -eq '{{UpdateBlock.DummyServer}}') { $searcher.ServerSelection = 2 }
        """;

    // Fixed scripts (no server input). Missing software updates, newest first, as JSON.
    public static readonly string ScanScript = $$"""
        $ErrorActionPreference = 'Stop'
        $session = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        {{UseMicrosoftWhenBlocked}}
        $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $items = @(foreach ($u in $result.Updates) { [pscustomobject]@{ title = $u.Title; kb = ($u.KBArticleIDs -join ','); severity = "$($u.MsrcSeverity)" } })
        [pscustomobject]@{ count = $items.Count; items = @($items | Select-Object -First 50) } | ConvertTo-Json -Compress -Depth 4
        """;

    /// <summary>
    /// Installs the missing updates; with KB numbers only those (IT-approved). The numbers are validated digits, the only
    /// data that goes into the script.
    /// </summary>
    public static string InstallScriptFor(IReadOnlyList<string>? kbs)
    {
        var only = string.Join(",", (kbs ?? []).Select(k => $"'{UpdateKb.Normalize(k)[2..]}'"));
        return $$"""
            $ErrorActionPreference = 'Stop'
            $only = @({{only}})
            $session = New-Object -ComObject Microsoft.Update.Session
            $searcher = $session.CreateUpdateSearcher()
            {{UseMicrosoftWhenBlocked}}
            $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            $updates = New-Object -ComObject Microsoft.Update.UpdateColl
            foreach ($u in $result.Updates) {
                if ($only.Count -gt 0 -and -not (@($u.KBArticleIDs) | Where-Object { $only -contains $_ })) { continue }
                if (-not $u.EulaAccepted) { $u.AcceptEula() }
                [void]$updates.Add($u)
            }
            if ($updates.Count -eq 0) { '{"installed":0,"failed":0,"reboot":false}'; exit 0 }
            $downloader = $session.CreateUpdateDownloader(); $downloader.Updates = $updates; [void]$downloader.Download()
            $installer = $session.CreateUpdateInstaller(); $installer.Updates = $updates; $r = $installer.Install()
            $ok = 0; $bad = 0
            for ($i = 0; $i -lt $updates.Count; $i++) { $code = $r.GetUpdateResult($i).ResultCode; if ($code -eq 2 -or $code -eq 3) { $ok++ } else { $bad++ } }
            [pscustomobject]@{ installed = $ok; failed = $bad; reboot = [bool]$r.RebootRequired } | ConvertTo-Json -Compress
            """;
    }

    /// <summary>Approved updates this computer misses, skipping any tried in the last 12 hours (pure).</summary>
    public static List<string> ToInstall(IReadOnlyList<PendingUpdate>? pending, IEnumerable<string>? approved,
        IReadOnlyDictionary<string, DateTimeOffset> attempts, DateTimeOffset now)
    {
        var ok = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in approved ?? []) if (UpdateKb.TryNormalize(a, out var k)) ok.Add(k);
        if (ok.Count == 0 || pending is null) return [];
        return [.. pending.Select(p => UpdateKb.TryNormalize(p.Kb, out var k) ? k : null)
            .OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(k => ok.Contains(k) && !(attempts.TryGetValue(k, out var at) && now - at < ScanInterval))];
    }

    private DateTimeOffset _lastPoll = DateTimeOffset.MinValue;
    private DateTimeOffset _lastScan = DateTimeOffset.MinValue;
    private Task? _running;
    private int? _pending;
    private List<PendingUpdate>? _updates;
    private DateTimeOffset? _scanUtc;
    private UpdateInstallResult? _lastInstall;
    private readonly Dictionary<string, DateTimeOffset> _attempts = new(StringComparer.OrdinalIgnoreCase);
    private readonly UpdateBlocker _blocker = new();
    private UpdateBlockState? _block;
    private UpdateBlockState? _blockSent;

    /// <summary>The block confirmation is re-sent at least this often, so the server knows it still holds.</summary>
    private static readonly TimeSpan BlockConfirmEvery = TimeSpan.FromHours(6);

    public void Tick(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        if (_running is { IsCompleted: false } || DateTimeOffset.UtcNow - _lastPoll < PollInterval) return;
        _lastPoll = DateTimeOffset.UtcNow;
        _running = Task.Run(async () =>
        {
            try { await SyncAsync(client, agentId, secret, ct); }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException or UnauthorizedAccessException)
            {
                AgentLog.Write($"Windows Update sync failed: {ex.Message}");
            }
        }, ct);
    }

    private AgentUpdateReport Report(bool installing) => new(_pending, _updates, _scanUtc, _lastInstall, installing, _block);

    private async Task ReportAsync(ServerClient client, Guid agentId, string secret, bool installing, CancellationToken ct)
    {
        await client.ReportUpdatesAsync(agentId, secret, Report(installing), ct);
        _blockSent = _block;
    }

    private async Task SyncAsync(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        var orders = await client.GetUpdateOrdersAsync(agentId, secret, ct);
        if (orders is null) return; // server without the Operations module

        // "Stop Windows Update": make sure it holds on this computer, then confirm to the server.
        var (block, wrote) = _blocker.Enforce(orders.BlockUpdates, DateTimeOffset.UtcNow);
        _block = block;
        if (wrote)
        {
            // The Windows Update service reads its policy when it starts: restart it so the stop applies now.
            var (ok, output) = await Probes.RunAsync("powershell.exe",
                Args("Restart-Service -Name wuauserv -Force -ErrorAction Stop"), TimeSpan.FromMinutes(2), ct);
            if (!ok) AgentLog.Write($"Windows Update stop: could not restart the Windows Update service: {Trim(output)}");
        }
        var confirm = UpdateBlocker.ShouldSend(block, _blockSent, BlockConfirmEvery);

        if (orders.InstallNow)
        {
            AgentLog.Write("Windows Update: installing (requested from the dashboard)");
            await ReportAsync(client, agentId, secret, installing: true, ct);
            _lastInstall = await InstallAsync(null, ct);
            AgentLog.Write($"Windows Update: {_lastInstall.Installed} installed, {_lastInstall.Failed} failed, restart required: {_lastInstall.RebootRequired} {_lastInstall.Error}");
            await ScanAsync(ct);
        }
        else if (ToInstall(_updates, orders.Approved, _attempts, DateTimeOffset.UtcNow) is { Count: > 0 } approved)
        {
            AgentLog.Write($"Windows Update: installing approved {string.Join(", ", approved)}");
            foreach (var kb in approved) _attempts[kb] = DateTimeOffset.UtcNow;
            await ReportAsync(client, agentId, secret, installing: true, ct);
            _lastInstall = await InstallAsync(approved, ct);
            AgentLog.Write($"Windows Update: {_lastInstall.Installed} installed, {_lastInstall.Failed} failed, restart required: {_lastInstall.RebootRequired} {_lastInstall.Error}");
            await ScanAsync(ct);
        }
        else if (orders.ScanNow || DateTimeOffset.UtcNow - _lastScan > ScanInterval) await ScanAsync(ct);
        else if (!confirm) return;
        await ReportAsync(client, agentId, secret, installing: false, ct);
    }

    private async Task ScanAsync(CancellationToken ct)
    {
        _lastScan = DateTimeOffset.UtcNow;
        var (ok, output) = await Probes.RunAsync("powershell.exe", Args(ScanScript), TimeSpan.FromMinutes(30), ct);
        if (!ok || ParseScan(output) is not { } scan)
        {
            AgentLog.Write($"Windows Update scan failed: {Trim(output)}");
            return;
        }
        (_pending, _updates) = scan;
        _scanUtc = DateTimeOffset.UtcNow;
    }

    private static async Task<UpdateInstallResult> InstallAsync(IReadOnlyList<string>? kbs, CancellationToken ct)
    {
        var (ok, output) = await Probes.RunAsync("powershell.exe", Args(InstallScriptFor(kbs)), TimeSpan.FromHours(4), ct);
        return ParseInstall(output, DateTimeOffset.UtcNow) is { } r && ok ? r
            : new UpdateInstallResult(DateTimeOffset.UtcNow, 0, 0, false, Trim(output) is { Length: > 0 } e ? e : "Windows Update failed.");
    }

    private static string[] Args(string script) =>
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script))];

    private static string Trim(string s) => s.Trim() is { Length: > 300 } t ? t[..300] : s.Trim();

    private static string? LastJson(string output) => output.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.StartsWith('{'));

    public static (int Count, List<PendingUpdate> Items)? ParseScan(string output)
    {
        if (LastJson(output) is not { } json) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            var items = new List<PendingUpdate>();
            if (r.TryGetProperty("items", out var arr))
            {
                // ConvertTo-Json writes a single item as an object, several as an array.
                IEnumerable<JsonElement> list = arr.ValueKind switch
                {
                    JsonValueKind.Array => arr.EnumerateArray(),
                    JsonValueKind.Object => [arr],
                    _ => [],
                };
                foreach (var i in list)
                    items.Add(new PendingUpdate(i.GetProperty("title").GetString() ?? "",
                        i.TryGetProperty("kb", out var kb) && kb.GetString() is { Length: > 0 } k ? "KB" + k : null,
                        i.TryGetProperty("severity", out var sev) && sev.GetString() is { Length: > 0 } s ? s : null));
            }
            return (r.GetProperty("count").GetInt32(), items);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException) { return null; }
    }

    public static UpdateInstallResult? ParseInstall(string output, DateTimeOffset at)
    {
        if (LastJson(output) is not { } json) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            return new UpdateInstallResult(at, r.GetProperty("installed").GetInt32(), r.GetProperty("failed").GetInt32(), r.GetProperty("reboot").GetBoolean(), null);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException) { return null; }
    }
}
