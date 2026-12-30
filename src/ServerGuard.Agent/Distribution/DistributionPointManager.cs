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
    /// <param name="backup">The branch backup store for the current settings (null while the DP keeps no backups).</param>
    void StartServer(string prefix, DpStore store, Func<DpAgentSettings?> settings, Func<Core.Backup.BranchBackupStore?> backup);
    void StopServer();
    long FreeBytes(string folder);
}

/// <summary>The distribution point role on this PC: applied from the server's settings every 5 minutes, sync passes in the window.
/// A pass stops when the window ends (the partial file is kept for the next window) or when the settings change.</summary>
public sealed class DistributionPointManager(IDpHost host, string stateDir, Func<string, string> folderOf, Func<TimeOnly> localTime,
    Func<DateTimeOffset> utcNow, TimeSpan? windowCheckEvery = null)
{
    public static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(5);
    /// <summary>"Not a distribution point" must come this many polls in a row before the folder is deleted (a hiccup costs a re-download).</summary>
    public const int NullPollsBeforeRemove = 2;

    /// <summary>What was applied (kept on disk so a restarted agent can still undo it).</summary>
    private sealed record Applied(int Port, string Subnets, string Thumbprint, string Folder);

    private readonly TimeSpan _windowCheckEvery = windowCheckEvery ?? TimeSpan.FromSeconds(30);
    private readonly Lock _lock = new();
    private string StateFile => Path.Combine(stateDir, "dp-applied.json");
    private DpAgentSettings? _settings;
    private DpStateReport? _lastPass;
    private Task? _running;
    private DateTimeOffset _lastPoll = DateTimeOffset.MinValue;
    private int _nullPolls;
    private CancellationTokenSource? _pass;
    private string? _passSettings;
    private DpStore? _store;
    private string? _thumb;
    private string? _folder;

    public DistributionPointManager() : this(OperatingSystem.IsWindows() ? new DpHost() : throw new PlatformNotSupportedException(),
        Path.Combine(AgentConfig.DataDirectory, "distribution"), d => d.TrimEnd('\\') + @"\ServerGuard-DP",
        () => TimeOnly.FromDateTime(DateTime.Now), () => DateTimeOffset.UtcNow) { }

    /// <summary>The settings a sync pass depends on: a new backup set does not restart the pass.</summary>
    private static string KeyOf(DpAgentSettings s) => JsonSerializer.Serialize(s with { BackupSets = null });

    /// <summary>{dpFolder}\backup: inherits the folder's SYSTEM + Administrators ACL.</summary>
    /// One instance per folder for all requests (its lock and byte count), reading quota and retention from the current settings.
    private Core.Backup.BranchBackupStore? BackupStore(DpAgentSettings? s, string folder)
    {
        if (s is not { BackupQuotaBytes: > 0 }) return null;
        lock (_storeLock) // requests come in on several threads: one store, not one each
        {
            if (_backupStore?.Root != Path.Combine(folder, "backup"))
                _backupStore = new(Path.Combine(folder, "backup"), utcNow, () => host.FreeBytes(folder),
                    () => _settings?.BackupQuotaBytes ?? 0, () => _settings?.BackupRetentionDays ?? Core.Backup.BranchBackupRules.DefaultRetentionDays);
            return _backupStore;
        }
    }

    private readonly Lock _storeLock = new();
    private Core.Backup.BranchBackupStore? _backupStore;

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

    private Task ReportError(Func<DpStateReport, CancellationToken, Task> report, string error, CancellationToken ct) =>
        report(new DpStateReport([], 0, 0, utcNow(), error, null), ct);

    /// <summary>One step: undo the role when settings are gone (twice in a row); else apply what changed, keep the server up, sync in
    /// the window, report.</summary>
    public async Task RunOnceAsync(DpAgentSettings? s, Func<CancellationToken, Task<IReadOnlyList<DpContentItem>>> contents, IDpSource source,
        Func<DpStateReport, CancellationToken, Task> report, CancellationToken ct)
    {
        var applied = LoadApplied();
        if (s is null)
        {
            if (applied is null) return;
            if (++_nullPolls < NullPollsBeforeRemove) return;
            _settings = null;
            host.StopServer();
            await host.RemoveAsync(applied.Port, applied.Folder, ct);
            SaveApplied(null);
            _lastPass = null;
            _nullPolls = 0;
            AgentLog.Write("No longer the branch distribution point: port closed, folder deleted.");
            return;
        }
        _nullPolls = 0;
        _settings = s;
        var folder = folderOf(s.Drive);
        string thumb;
        try { thumb = host.EnsureCertificate(); }
        catch (System.Security.Cryptography.CryptographicException ex) { await ReportError(report, $"Certificate: {ex.Message}", ct); return; }
        var want = new Applied(s.Port, string.Join(',', s.Subnets), thumb, folder);
        if (applied != want)
        {
            if (applied is not null) host.StopServer(); // the folder or port changed: serve from the new one
            if (applied is not null && applied.Port != want.Port) await host.RemoveAsync(applied.Port, null, ct);
            if (applied is not null && !string.Equals(applied.Folder, folder, StringComparison.OrdinalIgnoreCase))
                try { if (Directory.Exists(applied.Folder)) Directory.Delete(applied.Folder, true); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AgentLog.Write($"Distribution point: old folder kept: {ex.Message}"); }
            if (await host.ApplyAsync(s.Port, s.Subnets, thumb, folder, ct) is { } error)
            {
                await report(new DpStateReport([], 0, 0, utcNow(), error, thumb), ct);
                return;
            }
            SaveApplied(want);
            AgentLog.Write($"Branch distribution point on port {s.Port}, folder {folder}.");
        }
        var store = new DpStore(folder);
        try { host.StartServer($"https://+:{s.Port}/sg-dp/", store, () => _settings, () => BackupStore(_settings, folder)); }
        catch (System.Net.HttpListenerException ex) { await ReportError(report, $"Port {s.Port}: {ex.Message}", ct); return; }
        lock (_lock) { _store = store; _thumb = thumb; _folder = folder; }
        var backup = BackupStore(s, folder);
        try { (backup ?? new Core.Backup.BranchBackupStore(Path.Combine(folder, "backup"), utcNow, () => 0, 0)).DeleteSetsExcept((s.BackupSets ?? []).ToHashSet()); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AgentLog.Write($"Distribution point: backup sets not cleaned: {ex.Message}"); }
        if (DpRules.InWindow(localTime(), s.WindowStart, s.WindowEnd)) await PassAsync(s, store, folder, contents, source, ct);
        await report(Current(store, folder, thumb), ct);
    }

    private DpStateReport Current(DpStore store, string folder, string thumb) =>
        new([.. store.Held().Keys.Order(StringComparer.Ordinal)], store.BytesUsed(), host.FreeBytes(folder), _lastPass?.LastSyncUtc, _lastPass?.LastError, thumb,
            BackupState(folder));

    private IReadOnlyList<DpBackupSetState>? BackupState(string folder)
    {
        var b = new Core.Backup.BranchBackupStore(Path.Combine(folder, "backup"), utcNow, () => 0, 0);
        try { return [.. b.Sets().Select(set => new DpBackupSetState(set, b.Snapshots(set).Count, b.SetBytes(set)))]; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private async Task PassAsync(DpAgentSettings s, DpStore store, string folder, Func<CancellationToken, Task<IReadOnlyList<DpContentItem>>> contents,
        IDpSource source, CancellationToken ct)
    {
        using var pass = CancellationTokenSource.CreateLinkedTokenSource(ct);
        lock (_lock) { _pass = pass; _passSettings = KeyOf(s); }
        bool InWindow() => DpRules.InWindow(localTime(), s.WindowStart, s.WindowEnd);
        var watch = Task.Run(async () =>
        {
            try
            {
                while (!pass.IsCancellationRequested)
                {
                    await Task.Delay(_windowCheckEvery, pass.Token);
                    if (!InWindow()) await pass.CancelAsync();
                }
            }
            catch (OperationCanceledException) { }
        }, CancellationToken.None);
        try
        {
            var wanted = await contents(pass.Token);
            _lastPass = await DpSync.RunPassAsync(store, wanted, s.QuotaBytes, () => host.FreeBytes(folder), source, InWindow, utcNow(), pass.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // the window ended or the settings changed: what is done stays, the partial file resumes next pass
            _lastPass = new DpStateReport([], 0, 0, utcNow(), null, null);
            AgentLog.Write("Distribution point: sync stopped (end of window or new settings); it resumes next pass.");
        }
        finally
        {
            lock (_lock) { _pass = null; _passSettings = null; }
            await pass.CancelAsync();
            await watch;
        }
    }

    /// <summary>The 5-minute poll while a pass runs: new or no settings stop the pass (true); the same ones send a heartbeat with what
    /// the DP holds so far, so the server keeps treating it as working.</summary>
    public async Task<bool> PollDuringPassAsync(DpAgentSettings? s, Func<DpStateReport, CancellationToken, Task> report, CancellationToken ct)
    {
        CancellationTokenSource? pass;
        DpStore? store;
        string? thumb, folder, running;
        lock (_lock) { pass = _pass; running = _passSettings; store = _store; thumb = _thumb; folder = _folder; }
        if (pass is null) return false;
        if (s is null || KeyOf(s) != running)
        {
            try { await pass.CancelAsync(); } catch (ObjectDisposedException) { }
            return true;
        }
        if (store is not null && thumb is not null && folder is not null) await report(Current(store, folder, thumb), ct);
        return false;
    }

    /// <summary>From the report loop: every 5 minutes, in the background (a sync pass can take hours).</summary>
    public void Tick(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        if (DateTimeOffset.UtcNow - _lastPoll < PollInterval) return;
        _lastPoll = DateTimeOffset.UtcNow;
        Task Report(DpStateReport r, CancellationToken c) => client.ReportDpStateAsync(agentId, secret, r, c);
        if (_running is { IsCompleted: false })
        {
            _ = Task.Run(async () =>
            {
                try { await PollDuringPassAsync(await client.GetDpSettingsAsync(agentId, secret, ct), Report, ct); }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException)
                {
                    AgentLog.Write($"Distribution point: {ex.Message}");
                }
            }, ct);
            return;
        }
        _running = Task.Run(async () =>
        {
            try
            {
                var s = await client.GetDpSettingsAsync(agentId, secret, ct);
                await RunOnceAsync(s, c => client.GetDpContentsAsync(agentId, secret, c), new HqSource(client, agentId, secret, s?.SpeedMbit ?? 0),
                    Report, ct);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException or UnauthorizedAccessException
                or InvalidOperationException or System.Net.HttpListenerException or System.Security.Cryptography.CryptographicException)
            {
                AgentLog.Write($"Distribution point: {ex.Message}");
                // tell the server, so its branch PCs stop waiting for this PC (they go to HQ)
                if (LoadApplied() is not null)
                    try { await ReportError(Report, ex.Message, ct); }
                    catch (Exception again) when (again is HttpRequestException or TaskCanceledException) { }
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
