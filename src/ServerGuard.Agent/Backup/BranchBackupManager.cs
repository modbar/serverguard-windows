using System.Runtime.Versioning;
using System.Text.Json;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Crypto;
using ServerGuard.Core.Distribution;

namespace ServerGuard.Agent.Backup;

/// <summary>The nightly branch backup on this PC: every 10 minutes it asks for tonight's plan; once it is due it runs one backup (in the
/// background, stopped at the end of the window: what was sent stays and the next night goes on from there) and reports it.</summary>
[SupportedOSPlatform("windows")]
public sealed class BranchBackupManager
{
    public static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(10);
    public const int TriesPerNight = 3;

    private sealed record State(DateOnly? Night, int Tries);

    private readonly string _stateFile = Path.Combine(AgentConfig.DataDirectory, "backup", "state.json");
    private DateTimeOffset _lastPoll = DateTimeOffset.MinValue;
    private Task? _running;

    private State Load()
    {
        try { return File.Exists(_stateFile) ? JsonSerializer.Deserialize<State>(File.ReadAllText(_stateFile)) ?? new(null, 0) : new(null, 0); }
        catch (Exception ex) when (ex is IOException or JsonException) { return new(null, 0); }
    }

    private void Save(State s)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_stateFile)!);
        File.WriteAllText(_stateFile, JsonSerializer.Serialize(s));
    }

    public static HttpBackupStoreClient StoreFor(ServerClient client, Guid agentId, string secret, BackupStoreRef store, int mbit) =>
        store.Kind == BackupStoreKinds.Dp ? HttpBackupStoreClient.ForDp(store, mbit) : HttpBackupStoreClient.ForHq(client, agentId, secret, store, mbit);

    public void Tick(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        if (_running is { IsCompleted: false } || DateTimeOffset.UtcNow - _lastPoll < PollInterval) return;
        _lastPoll = DateTimeOffset.UtcNow;
        _running = Task.Run(async () =>
        {
            try { await RunIfDueAsync(client, agentId, secret, ct); }
            catch (OperationCanceledException) { }
            catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or UnauthorizedAccessException or InvalidOperationException)
            {
                AgentLog.Write($"Branch backup: {ex.Message}");
            }
        }, ct);
    }

    private async Task RunIfDueAsync(ServerClient client, Guid agentId, string secret, CancellationToken ct)
    {
        var plan = await client.GetBackupPlanAsync(agentId, secret, ct);
        if (plan is null) return;
        var state = Load();
        var night = BranchBackupRunner.NightOf(plan, DateTimeOffset.Now);
        if (state.Night == night && state.Tries >= TriesPerNight) return;
        if (!BranchBackupRunner.Due(plan, DateTimeOffset.Now, lastRunNight: null)) return; // tonight's tries are counted in the state file
        if (state.Night != night) state = new(night, 0);
        Save(state with { Tries = state.Tries + 1 });

        using var window = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var watch = Task.Run(async () =>
        {
            try
            {
                while (!window.IsCancellationRequested)
                {
                    await Task.Delay(TimeSpan.FromMinutes(1), window.Token);
                    if (!DpRules.InWindow(TimeOnly.FromDateTime(DateTime.Now), plan.WindowStart, plan.WindowEnd)) await window.CancelAsync();
                }
            }
            catch (OperationCanceledException) { }
        }, CancellationToken.None);

        AgentLog.Write($"Branch backup: starting to the {(plan.Store.Kind == BackupStoreKinds.Dp ? "distribution point" : "server")}.");
        BackupDoneReport report;
        using (var store = StoreFor(client, agentId, secret, plan.Store, plan.SpeedMbit))
        {
            try
            {
                report = await BranchBackupRunner.RunAsync(plan, await LastAsync(store, Convert.FromBase64String(plan.Key), window.Token), new WindowsBackupFiles(), store,
                    Environment.MachineName, DateTimeOffset.UtcNow, window.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                report = new(plan.SetId, null, DateTimeOffset.UtcNow, 0, 0, 0, 0, "The night's window ended before the backup finished; it goes on next night.", false);
            }
            finally
            {
                await window.CancelAsync();
                await watch;
            }
        }
        // A finished night, a full store or the end of the window: done for tonight. Anything else tries again (3 times a night).
        if (report.Error is null || report.Full || report.Error.Contains("window ended", StringComparison.Ordinal)) Save(new(night, TriesPerNight));
        AgentLog.Write(report.Error is null
            ? $"Branch backup: {report.Files} files ({report.NewBytes / (1 << 20)} MB new), {report.Skipped} skipped."
            : $"Branch backup failed: {report.Error}");
        await client.ReportBackupDoneAsync(agentId, secret, report, ct);
    }

    /// <summary>The newest snapshot in the store (its files are not read again when unchanged); null when there is none or it cannot be read.</summary>
    private static async Task<BackupSnapshot?> LastAsync(IBackupStoreClient store, byte[] key, CancellationToken ct)
    {
        try
        {
            var list = await store.ListSnapshotsAsync(ct);
            if (list.Count == 0) return null;
            var env = await store.GetSnapshotAsync(list.MaxBy(s => s.Received).Id, ct);
            return env is null ? null : BranchBackupFormat.OpenSnapshot(env, key);
        }
        catch (Exception ex) when (ex is BackupTamperedException or HttpRequestException or BackupStoreGoneException) { return null; }
    }

    /// <summary>The backup-restore command: the access the server gives for the order, then the restore.</summary>
    public static async Task<(bool Ok, string Output)> RestoreAsync(ServerClient client, Guid agentId, string secret, string? argument, CancellationToken ct)
    {
        if (!BackupRestoreOrder.TryParse(argument, out var order)) return (false, "Not a restore order.");
        var access = await client.GetRestoreAccessAsync(agentId, secret, order.SetId, ct);
        if (access is null) return (false, "The server did not give access to this backup (the order expired, or the distribution point is off).");
        using var store = StoreFor(client, agentId, secret, access.Store, access.SpeedMbit);
        return await BackupRestoreRunner.RunAsync(order, access, new WindowsRestoreTarget(), store, DateTimeOffset.Now, ct);
    }
}
