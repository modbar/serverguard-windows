using System.Text.Json;
using ServerGuard.Core.Distribution;

namespace ServerGuard.Agent.Distribution;

/// <summary>What the PC needs to be (or stop being) the branch distribution point: certificate, port binding, firewall rule, folder,
/// the file server. <see cref="DpHost"/> is the Windows implementation.</summary>
public interface IDpHost
{
    string EnsureCertificate();
    /// <summary>Binds the certificate to the port, opens the port to the subnets, creates and protects the folder; an error or null.</summary>
    Task<string?> ApplyAsync(int port, IReadOnlyList<string> subnets, string thumbprint, string folder, CancellationToken ct);
    /// <summary>Undoes <see cref="ApplyAsync"/> for the port; deletes the folder when given.</summary>
    Task RemoveAsync(int port, string? folder, CancellationToken ct);
    void StartServer(string prefix, DpStore store, Func<DpAgentSettings?> settings);
    void StopServer();
    long FreeBytes(string folder);
}

/// <summary>The distribution point role on this PC: applied from the server's settings every 5 minutes, sync passes in the window.</summary>
public sealed class DistributionPointManager(IDpHost host, string stateDir, Func<string, string> folderOf, Func<TimeOnly> localTime, Func<DateTimeOffset> utcNow)
{
    public static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(5);

    /// <summary>What was applied (kept on disk so a restarted agent can still undo it).</summary>
    private sealed record Applied(int Port, string Subnets, string Thumbprint, string Folder);

    private string StateFile => Path.Combine(stateDir, "dp-applied.json");
    private DpAgentSettings? _settings;
    private DpStateReport? _lastPass;
    private Task? _running;
    private DateTimeOffset _lastPoll = DateTimeOffset.MinValue;

    public DistributionPointManager() : this(OperatingSystem.IsWindows() ? new DpHost() : throw new PlatformNotSupportedException(),
        Path.Combine(AgentConfig.DataDirectory, "distribution"), d => d.TrimEnd('\\') + @"\ServerGuard-DP",
        () => TimeOnly.FromDateTime(DateTime.Now), () => DateTimeOffset.UtcNow) { }

    private Applied? LoadApplied()
    {
        try { return File.Exists(StateFile) ? JsonSerializer.Deserialize<Applied>(File.ReadAllText(StateFile)) : null; }
        catch (Exception ex) when (ex is IOException or JsonException) { return null; }
    }

    private void SaveApplied(Applied? a)
    {
        Directory.CreateDirectory(stateDir);
        if (a is null) { try { File.Delete(StateFile); } catch (IOException) { } return; }
        File.WriteAllText(StateFile, JsonSerializer.Serialize(a));
    }

    /// <summary>One step: undo the role when settings are gone; else apply what changed, keep the server up, sync in the window, report.</summary>
    public async Task RunOnceAsync(DpAgentSettings? s, Func<CancellationToken, Task<IReadOnlyList<DpContentItem>>> contents, IDpSource source,
        Func<DpStateReport, CancellationToken, Task> report, CancellationToken ct)
    {
        var applied = LoadApplied();
        _settings = s;
        if (s is null)
        {
            if (applied is null) return;
            host.StopServer();
            await host.RemoveAsync(applied.Port, applied.Folder, ct);
            SaveApplied(null);
            _lastPass = null;
            AgentLog.Write("No longer the branch distribution point: port closed, folder deleted.");
            return;
        }
        var folder = folderOf(s.Drive);
        var thumb = host.EnsureCertificate();
        var want = new Applied(s.Port, string.Join(',', s.Subnets), thumb, folder);
        if (applied != want)
        {
            if (applied is not null) host.StopServer(); // the folder or port changed: serve from the new one
            if (applied is not null && applied.Port != want.Port) await host.RemoveAsync(applied.Port, null, ct);
            if (applied is not null && !string.Equals(applied.Folder, folder, StringComparison.OrdinalIgnoreCase))
                try { if (Directory.Exists(applied.Folder)) Directory.Delete(applied.Folder, true); } catch (IOException) { }
            if (await host.ApplyAsync(s.Port, s.Subnets, thumb, folder, ct) is { } error)
            {
                await report(new DpStateReport([], 0, 0, utcNow(), error, thumb), ct);
                return;
            }
            SaveApplied(want);
            AgentLog.Write($"Branch distribution point on port {s.Port}, folder {folder}.");
        }
        var store = new DpStore(folder);
        host.StartServer($"https://+:{s.Port}/sg-dp/", store, () => _settings);
        if (DpRules.InWindow(localTime(), s.WindowStart, s.WindowEnd))
        {
            var wanted = await contents(ct);
            _lastPass = await DpSync.RunPassAsync(store, wanted, s.QuotaBytes, () => host.FreeBytes(folder), source,
                () => DpRules.InWindow(localTime(), s.WindowStart, s.WindowEnd), utcNow(), ct);
        }
        var held = store.Held();
        await report(new DpStateReport([.. held.Keys.Order(StringComparer.Ordinal)], store.BytesUsed(), host.FreeBytes(folder),
            _lastPass?.LastSyncUtc, _lastPass?.LastError, thumb), ct);
    }

    /// <summary>From the report loop: every 5 minutes, in the background (a sync pass can take hours).</summary>
    public void Tick(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        if (_running is { IsCompleted: false } || DateTimeOffset.UtcNow - _lastPoll < PollInterval) return;
        _lastPoll = DateTimeOffset.UtcNow;
        _running = Task.Run(async () =>
        {
            try
            {
                var s = await client.GetDpSettingsAsync(agentId, secret, ct);
                await RunOnceAsync(s, c => client.GetDpContentsAsync(agentId, secret, c), new HqSource(client, agentId, secret, s?.SpeedMbit ?? 0),
                    (r, c) => client.ReportDpStateAsync(agentId, secret, r, c), ct);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException or UnauthorizedAccessException
                or InvalidOperationException or System.Net.HttpListenerException or System.Security.Cryptography.CryptographicException)
            {
                AgentLog.Write($"Distribution point: {ex.Message}");
            }
        }, ct);
    }

    /// <summary>Downloads from HQ under the distribution point's speed limit.</summary>
    private sealed class HqSource(ServerClient client, Guid agentId, string secret, int mbit) : IDpSource
    {
        public Task DownloadAsync(string sha, string target, long offset, CancellationToken ct) =>
            client.DownloadDpContentAsync(agentId, secret, sha, target, offset,
                (from, to, c) => ThrottledCopy.CopyAsync(from, to, mbit, TimeProvider.System, (d, c2) => Task.Delay(d, c2), c), ct);
    }
}
