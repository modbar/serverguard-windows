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

    // Fixed scripts (no server input). Missing software updates, newest first, as JSON.
    private const string ScanScript = """
        $ErrorActionPreference = 'Stop'
        $session = New-Object -ComObject Microsoft.Update.Session
        $result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $items = @(foreach ($u in $result.Updates) { [pscustomobject]@{ title = $u.Title; kb = ($u.KBArticleIDs -join ','); severity = "$($u.MsrcSeverity)" } })
        [pscustomobject]@{ count = $items.Count; items = @($items | Select-Object -First 50) } | ConvertTo-Json -Compress -Depth 4
        """;

    private const string InstallScript = """
        $ErrorActionPreference = 'Stop'
        $session = New-Object -ComObject Microsoft.Update.Session
        $result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $updates = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $result.Updates) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$updates.Add($u) }
        if ($updates.Count -eq 0) { '{"installed":0,"failed":0,"reboot":false}'; exit 0 }
        $downloader = $session.CreateUpdateDownloader(); $downloader.Updates = $updates; [void]$downloader.Download()
        $installer = $session.CreateUpdateInstaller(); $installer.Updates = $updates; $r = $installer.Install()
        $ok = 0; $bad = 0
        for ($i = 0; $i -lt $updates.Count; $i++) { $code = $r.GetUpdateResult($i).ResultCode; if ($code -eq 2 -or $code -eq 3) { $ok++ } else { $bad++ } }
        [pscustomobject]@{ installed = $ok; failed = $bad; reboot = [bool]$r.RebootRequired } | ConvertTo-Json -Compress
        """;

    private DateTimeOffset _lastPoll = DateTimeOffset.MinValue;
    private DateTimeOffset _lastScan = DateTimeOffset.MinValue;
    private Task? _running;
    private int? _pending;
    private List<PendingUpdate>? _updates;
    private DateTimeOffset? _scanUtc;
    private UpdateInstallResult? _lastInstall;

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

    private AgentUpdateReport Report(bool installing) => new(_pending, _updates, _scanUtc, _lastInstall, installing);

    private async Task SyncAsync(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        var orders = await client.GetUpdateOrdersAsync(agentId, secret, ct);
        if (orders is null) return; // server without the Operations module
        if (orders.InstallNow)
        {
            AgentLog.Write("Windows Update: installing (requested from the dashboard)");
            await client.ReportUpdatesAsync(agentId, secret, Report(installing: true), ct);
            _lastInstall = await InstallAsync(ct);
            AgentLog.Write($"Windows Update: {_lastInstall.Installed} installed, {_lastInstall.Failed} failed, restart required: {_lastInstall.RebootRequired} {_lastInstall.Error}");
            await ScanAsync(ct);
        }
        else if (orders.ScanNow || DateTimeOffset.UtcNow - _lastScan > ScanInterval) await ScanAsync(ct);
        else return;
        await client.ReportUpdatesAsync(agentId, secret, Report(installing: false), ct);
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

    private static async Task<UpdateInstallResult> InstallAsync(CancellationToken ct)
    {
        var (ok, output) = await Probes.RunAsync("powershell.exe", Args(InstallScript), TimeSpan.FromHours(4), ct);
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
