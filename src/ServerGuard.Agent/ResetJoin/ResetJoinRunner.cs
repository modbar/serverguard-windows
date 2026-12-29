using ServerGuard.Core.Join;

namespace ServerGuard.Agent.ResetJoin;

/// <summary>The PC side of reset and join, behind a seam so the order of the steps is tested without touching Windows.</summary>
public interface IResetSystem
{
    /// <summary>Everything checked before a change: the problems that refuse the reset, the folders to copy, a short summary.</summary>
    Task<(IReadOnlyList<string> Problems, IReadOnlyList<CopyItem> Copy, string Summary)> InspectAsync(bool noDataDriveOk, CancellationToken ct);
    Task<(bool Ok, string Summary)> CopyAsync(IReadOnlyList<CopyItem> items, CancellationToken ct);
    /// <summary>Downloads and checks the installers, writes the kit and ResetConfig.xml. Throws on any failure.</summary>
    Task StageKitAsync(ResetKitManifest manifest, CancellationToken ct);
    /// <summary>Removes the kit and ResetConfig.xml (a failure before the reset leaves the PC as it was).</summary>
    void RemoveKit();
    /// <summary>Starts "Reset this PC - Remove everything" on the Windows drive (MDM_RemoteWipe.doWipeMethod).</summary>
    Task WipeAsync(CancellationToken ct);
}

public static class ResetJoinRunner
{
    public static readonly TimeSpan BeforeWipe = TimeSpan.FromSeconds(30);

    public static bool TryParseArgument(string? argument, out Guid jobId, out bool noDataDriveOk)
    {
        var parts = (argument ?? "").Split('|', StringSplitOptions.TrimEntries);
        noDataDriveOk = parts.Skip(1).Contains("no-data-drive-ok", StringComparer.Ordinal);
        return Guid.TryParseExact(parts[0], "N", out jobId);
    }

    /// <summary>
    /// Checks → copy the users' folders → stage the kit → reset. Each step is reported; a failure stops before the next step
    /// and nothing after the copy is left behind.
    /// </summary>
    public static async Task<(bool Ok, string Output)> RunAsync(string? argument, Func<ResetStepReport, Task> report,
        Func<Guid, Task<ResetKitManifest>> kit, IResetSystem sys, TimeSpan beforeWipe, CancellationToken ct)
    {
        if (!TryParseArgument(argument, out var job, out var noDataDriveOk)) return (false, "Invalid reset job.");
        async Task<(bool, string)> Fail(string state, string why)
        {
            await Safe(report, new ResetStepReport(job, state, false, why));
            AgentLog.Write($"Reset and join: {state} failed: {why}");
            return (false, why);
        }

        await Safe(report, new ResetStepReport(job, ResetJobStates.Checking, true, null));
        IReadOnlyList<string> problems; IReadOnlyList<CopyItem> copy; string summary;
        try { (problems, copy, summary) = await sys.InspectAsync(noDataDriveOk, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            return await Fail(ResetJobStates.Checking, "The check could not finish: " + ex.Message);
        }
        if (problems.Count > 0) return await Fail(ResetJobStates.Checking, string.Join(" ", problems));
        await Safe(report, new ResetStepReport(job, ResetJobStates.Checking, true, summary));

        await Safe(report, new ResetStepReport(job, ResetJobStates.CopyingFiles, true, $"{copy.Count} folder(s)"));
        bool copied; string copySummary;
        try { (copied, copySummary) = await sys.CopyAsync(copy, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException) { (copied, copySummary) = (false, ex.Message); }
        if (!copied) return await Fail(ResetJobStates.CopyingFiles, copySummary);
        await Safe(report, new ResetStepReport(job, ResetJobStates.CopyingFiles, true, copySummary));

        await Safe(report, new ResetStepReport(job, ResetJobStates.StagingKit, true, null));
        var wipeStarted = false;
        try // the kit (join token, enrollment key, Wi-Fi keys) never stays on a PC that was not reset, whatever stops the run
        {
            try { await sys.StageKitAsync(await kit(job), ct); }
            catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
            {
                return await Fail(ResetJobStates.StagingKit, ex.Message);
            }

            if (beforeWipe > TimeSpan.Zero) await Task.Delay(beforeWipe, ct); // a last chance to cancel from the server
            // Not "Safe": the server must confirm the job is still open (not cancelled, failed or expired) before C: is wiped.
            try { await report(new ResetStepReport(job, ResetJobStates.Resetting, true, "Windows is resetting the system drive")); }
            catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
            {
                return await Fail(ResetJobStates.Resetting, $"The server did not confirm the reset ({ex.Message}); nothing was reset.");
            }
            try { await sys.WipeAsync(ct); wipeStarted = true; }
            catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
            {
                return await Fail(ResetJobStates.Resetting, ex.Message);
            }
        }
        finally
        {
            if (!wipeStarted) sys.RemoveKit();
        }
        AgentLog.Write("Reset and join: reset started");
        return (true, "Reset started: the PC comes back by itself.");
    }

    private static async Task Safe(Func<ResetStepReport, Task> report, ResetStepReport r)
    {
        try { await report(r); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
        {
            AgentLog.Write($"Reset and join: could not report {r.State}: {ex.Message}");
        }
    }
}
