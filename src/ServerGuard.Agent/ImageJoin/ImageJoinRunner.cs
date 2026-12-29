using System.Net;
using ServerGuard.Agent.ResetJoin;
using ServerGuard.Core.Join;

namespace ServerGuard.Agent.ImageJoin;

public sealed record ImageFlags(bool NoDataDriveOk, bool UnsupportedHardwareOk, bool FromHqNow);

/// <summary>What the check found: the problems that refuse the install, the users' folders to copy to D:, the disk, and the size of the
/// temporary partition (image files + exported drivers + 1 GB).</summary>
public sealed record ImageInspection(IReadOnlyList<string> Problems, IReadOnlyList<CopyItem> Copy, DiskFacts Facts, long NeedBytes, string Summary);

/// <summary>A temporary SGIMAGE partition from an earlier run: WinPE gave up (its log says why) or the agent stopped mid-way.</summary>
public sealed record ImageLeftover(Guid? JobId, string Volume, string? Log);

/// <summary>The PC side of "Install fresh Windows and join", behind a seam so the order and the undo are tested without touching a disk.</summary>
public interface IImageSystem
{
    Task<ImageInspection> InspectAsync(ImageFlags flags, long imageBytes, bool win11, CancellationToken ct);
    Task<(bool Ok, string Summary)> CopyAsync(IReadOnlyList<CopyItem> items, CancellationToken ct);
    /// <summary>Shrinks C: and makes the SGIMAGE partition right after it; returns its drive (e.g. "S:"). Undoes its own half-done work.</summary>
    /// <summary>Shrinks C: and makes the SGIMAGE partition (only SYSTEM and Administrators may write it), with the job id on it.</summary>
    Task<string> PrepareDiskAsync(DiskFacts f, long bytes, Guid jobId, CancellationToken ct);
    /// <summary>One image file into the partition: from its sources (the branch DP) or HQ, resumable, SHA-256 checked.</summary>
    Task DownloadAsync(Guid jobId, WindowsImageFile file, string volume, CancellationToken ct);
    /// <summary>Drivers, the job file and marker, WinPE's script and Part 1's kit (for the new Windows) into the partition.</summary>
    Task StageAsync(ResetKitManifest m, ImageTarget t, string volume, CancellationToken ct);
    Task SuspendBitLockerAsync(CancellationToken ct);
    /// <summary>The one-time boot into WinPE; returns the two BCD entries it made. Undoes its own half-done work.</summary>
    Task<(string Device, string Loader)> ArmBootAsync(string volume, DiskFacts f, CancellationToken ct);
    Task RestartAsync(CancellationToken ct);
    Task DisarmBootAsync(string device, string loader);
    Task ResumeBitLockerAsync();
    Task RemovePartitionAndGrowAsync(string volume);
    Task<ImageLeftover?> FindLeftoverAsync(CancellationToken ct);
    /// <summary>Removes a leftover completely: our BCD entries, the BitLocker suspension, the partition (C: grows back).</summary>
    Task CleanUpLeftoverAsync(ImageLeftover leftover);
}

public static class ImageJoinRunner
{
    public static readonly TimeSpan BeforeRestart = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan AskAgainEvery = TimeSpan.FromMinutes(30);
    public const string WaitingForDp = "waiting for the distribution point";

    public static bool TryParseArgument(string? argument, out Guid jobId, out ImageFlags flags)
    {
        var parts = (argument ?? "").Split('|', StringSplitOptions.TrimEntries);
        bool Has(string f) => parts.Skip(1).Contains(f, StringComparer.Ordinal);
        flags = new ImageFlags(Has("no-data-drive-ok"), Has("unsupported-hw-ok"), Has("hq-now"));
        return Guid.TryParseExact(parts[0], "N", out jobId);
    }

    /// <summary>
    /// Checks → copy the users' folders → shrink C: into SGIMAGE → download the image (or wait for the branch DP) → stage → boot WinPE once.
    /// Each step is reported. Until the restart is issued, a failure, a cancel on the server or the agent stopping undoes, in reverse, all
    /// that was done: the boot entry, the BitLocker suspension, the partition. The restart waits for the server to confirm "installing".
    /// </summary>
    /// <summary>How long the agent may still be running after it asked for the restart into WinPE.</summary>
    public static readonly TimeSpan RestartGrace = TimeSpan.FromMinutes(15);

    public static async Task<(bool Ok, string Output)> RunAsync(string? argument, Func<ResetStepReport, Task> report, Func<Guid, Task<ResetKitManifest>> kit,
        IImageSystem sys, TimeSpan beforeRestart, CancellationToken ct, TimeSpan? askAgainEvery = null, TimeSpan? restartGrace = null)
    {
        if (!TryParseArgument(argument, out var job, out var flags)) return (false, "Invalid install job.");
        async Task<(bool, string)> Fail(string state, string why)
        {
            await Safe(report, new ResetStepReport(job, state, false, why));
            AgentLog.Write($"Fresh Windows: {state} failed: {why}");
            return (false, why);
        }

        // ---- checks: nothing changes on the PC ----
        await Safe(report, new ResetStepReport(job, ResetJobStates.Checking, true, null));
        ResetKitManifest manifest;
        ImageInspection inspection;
        try
        {
            manifest = await kit(job);
            if (manifest.Image is not { } img) return await Fail(ResetJobStates.Checking, "The server sent no Windows image for this job.");
            inspection = await sys.InspectAsync(flags, img.Files.Sum(f => f.Size), ImageChecks.IsWindows11(img.Version), ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            return await Fail(ResetJobStates.Checking, "The check could not finish: " + ex.Message);
        }
        if (inspection.Problems.Count > 0) return await Fail(ResetJobStates.Checking, string.Join(" ", inspection.Problems));
        await Safe(report, new ResetStepReport(job, ResetJobStates.Checking, true, inspection.Summary));

        await Safe(report, new ResetStepReport(job, ResetJobStates.CopyingFiles, true, $"{inspection.Copy.Count} folder(s)"));
        bool copied; string copySummary;
        try { (copied, copySummary) = await sys.CopyAsync(inspection.Copy, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException) { (copied, copySummary) = (false, ex.Message); }
        if (!copied) return await Fail(ResetJobStates.CopyingFiles, copySummary);
        await Safe(report, new ResetStepReport(job, ResetJobStates.CopyingFiles, true, copySummary));

        // ---- changes: undone in reverse unless the restart into WinPE was issued ----
        string? volume = null;
        (string Device, string Loader)? boot = null;
        var suspended = false;
        var restarted = false;
        var step = ResetJobStates.PreparingDisk;
        try
        {
            await Safe(report, new ResetStepReport(job, step, true, null));
            volume = await sys.PrepareDiskAsync(inspection.Facts, inspection.NeedBytes, job, ct);
            await Safe(report, new ResetStepReport(job, step, true, $"SGIMAGE {inspection.NeedBytes / (1L << 30)} GB on {volume}"));

            step = ResetJobStates.DownloadingImage;
            await Safe(report, new ResetStepReport(job, step, true, null));
            var saidWaiting = false;
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                try { manifest = await kit(job); }
                catch (HttpRequestException ex) when (ex.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Conflict)
                {
                    AgentLog.Write("Fresh Windows: the job is no longer open on the server; undoing");
                    return (false, "The job was cancelled on the server (or expired): everything was undone.");
                }
                catch (HttpRequestException ex) when (ex.StatusCode is null)
                {
                    AgentLog.Write($"Fresh Windows: the server is not reachable ({ex.Message}); asking again later");
                    await Task.Delay(askAgainEvery ?? AskAgainEvery, ct);
                    continue;
                }
                if (manifest.Image is not { Waiting: true }) break;
                if (!saidWaiting) { await Safe(report, new ResetStepReport(job, step, true, WaitingForDp)); saidWaiting = true; }
                await Task.Delay(askAgainEvery ?? AskAgainEvery, ct);
            }
            var image = manifest.Image ?? throw new InvalidOperationException("The server sent no Windows image for this job.");
            foreach (var f in image.Files)
            {
                await sys.DownloadAsync(job, f, volume, ct);
                await Safe(report, new ResetStepReport(job, step, true, $"{f.Name}: {f.Size / (double)(1L << 30):0.#} GB" + (f.Sources is { Count: > 0 } ? " from the distribution point" : "")));
            }

            step = ResetJobStates.StagingKit;
            await Safe(report, new ResetStepReport(job, step, true, null));
            // Again, right before the format: the download (and the wait for the distribution point) can take hours.
            var (again, againSummary) = await sys.CopyAsync(inspection.Copy, ct);
            if (!again) throw new IOException("The users' folders could not be copied again: " + againSummary);
            await Safe(report, new ResetStepReport(job, step, true, "users' folders copied again: " + againSummary));
            await sys.StageAsync(manifest, ImageChecks.Target(inspection.Facts), volume, ct);
            if (inspection.Facts.OsEncrypted) { await sys.SuspendBitLockerAsync(ct); suspended = true; }
            boot = await sys.ArmBootAsync(volume, inspection.Facts, ct);

            if (beforeRestart > TimeSpan.Zero) await Task.Delay(beforeRestart, ct); // a last chance to cancel from the server
            step = ResetJobStates.Installing;
            // Not "Safe": the server must confirm the job is still open before the PC starts WinPE, which formats C:.
            try { await report(new ResetStepReport(job, step, true, "restarting into WinPE to install Windows")); }
            catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
            {
                return await Fail(step, $"The server did not confirm the install ({ex.Message}); nothing was installed and everything was undone.");
            }
            await sys.RestartAsync(ct);
            restarted = true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            return await Fail(step, ex.Message);
        }
        catch (OperationCanceledException) when (!restarted)
        {
            // The agent is stopping (shutdown, update): say so now, or the job would wait for nothing until it expires.
            await UndoAsync(sys, volume, boot, suspended);
            volume = null; boot = null; suspended = false;
            await Safe(report, new ResetStepReport(job, step, false, "The agent stopped (the PC shut down or the agent was updated) before the install: everything was undone."));
            return (false, "The agent stopped before the install: everything was undone.");
        }
        finally
        {
            if (!restarted) await UndoAsync(sys, volume, boot, suspended);
        }
        AgentLog.Write("Fresh Windows: restarting into WinPE");
        // A restart stops this agent. Still running after the grace = a program blocked it: disarm, or WinPE would format C: at some
        // later restart nobody expects.
        try { await Task.Delay(restartGrace ?? RestartGrace, ct); }
        catch (OperationCanceledException) { return (true, "Restarting into WinPE: Windows is installed and the PC comes back by itself."); }
        await UndoAsync(sys, volume, boot, suspended);
        const string blocked = "The PC did not restart (a program blocked it): nothing was installed and everything was undone.";
        await Safe(report, new ResetStepReport(job, ResetJobStates.Installing, false, blocked));
        return (false, blocked);
    }

    private static async Task UndoAsync(IImageSystem sys, string? volume, (string Device, string Loader)? boot, bool suspended)
    {
        async Task Try(string what, Func<Task> undo)
        {
            try { await undo(); }
            catch (Exception ex) when (ex is not OutOfMemoryException) { AgentLog.Write($"Fresh Windows: undo {what} failed: {ex.Message}"); }
        }
        if (boot is { } b) await Try("boot entry", () => sys.DisarmBootAsync(b.Device, b.Loader));
        if (suspended) await Try("BitLocker", sys.ResumeBitLockerAsync);
        if (volume is not null) await Try("partition", () => sys.RemovePartitionAndGrowAsync(volume));
    }

    /// <summary>At agent start: a SGIMAGE partition left by an earlier run (WinPE gave up before formatting, or the agent stopped) is
    /// reported as a failed install with WinPE's log, then removed. True when there was one.</summary>
    public static async Task<bool> RecoverAsync(IImageSystem sys, Func<ResetStepReport, Task> report, CancellationToken ct)
    {
        var left = await sys.FindLeftoverAsync(ct);
        if (left is null) return false;
        var log = left.Log is { Length: > 1500 } l ? "…" + l[^1500..] : left.Log;
        if (left.JobId is { } job)
            await Safe(report, new ResetStepReport(job, ResetJobStates.Installing, false,
                "Windows was not installed; the PC started its old Windows again and the temporary partition was removed. " + (log ?? "")));
        AgentLog.Write("Fresh Windows: removing a leftover SGIMAGE partition");
        try { await sys.CleanUpLeftoverAsync(left); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { AgentLog.Write($"Fresh Windows: leftover not removed: {ex.Message}"); }
        return true;
    }

    private static async Task Safe(Func<ResetStepReport, Task> report, ResetStepReport r)
    {
        try { await report(r); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
        {
            AgentLog.Write($"Fresh Windows: could not report {r.State}: {ex.Message}");
        }
    }
}
