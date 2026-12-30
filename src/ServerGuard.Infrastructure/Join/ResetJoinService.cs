using Microsoft.Extensions.Logging;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Join;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Join;

/// <summary>The Software catalog's view for the reset kit (the catalog lives in a module that depends on this assembly).</summary>
public interface IResetKitPackages
{
    /// <summary>A ready package (file uploaded, hash known) as a kit installer; null when missing or not ready.</summary>
    ResetKitInstaller? Find(Guid packageId, string role);
}

/// <summary>The device already has an open reset job (HTTP 409); any other failure to start is not a conflict.</summary>
public sealed class ResetInProgressException() : InvalidOperationException("A reset is already in progress for this device.");

public sealed record ResetStep(string State, bool Ok, string? Detail, DateTimeOffset At);

public sealed class ResetJob
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid AgentId { get; set; }
    /// <summary>The agent installed again after the reset (a new identity; the same as <see cref="AgentId"/> never).</summary>
    public Guid? NewAgentId { get; set; }
    public string OldName { get; set; } = "";
    public Guid BranchId { get; set; }
    public string Branch { get; set; } = "";
    public string NewName { get; set; } = "";
    public bool KeepName { get; set; }
    public string State { get; set; } = ResetJobStates.Requested;
    public List<ResetStep> Steps { get; set; } = [];
    public string RequestedBy { get; set; } = "";
    public DateTimeOffset RequestedUtc { get; set; }
    public DateTimeOffset? ResettingUtc { get; set; }
    public DateTimeOffset? DoneUtc { get; set; }
    public string TokenHash { get; set; } = "";
    public string ProtectedToken { get; set; } = "";
    public DateTimeOffset TokenExpiresUtc { get; set; }
    public DateTimeOffset? TokenUsedUtc { get; set; }
    public Guid? JoinRequestId { get; set; }
    /// <summary><see cref="ResetModes.Reset"/> (Windows' own reset) or <see cref="ResetModes.Image"/> (a fresh image from the server).</summary>
    public string Mode { get; set; } = ResetModes.Reset;
    /// <summary>Image mode: download from HQ now instead of waiting for the branch distribution point.</summary>
    public bool FromHqNow { get; set; }
    /// <summary>The branch backup set to restore once the job is completed (asked for at the start, when the machine had one).</summary>
    public Guid? RestoreSetId { get; set; }
    public bool RestoreOrdered { get; set; }
}

public sealed record ResetJobView(Guid Id, Guid AgentId, Guid? NewAgentId, string OldName, string NewName, string Branch, bool KeepName, string State,
    IReadOnlyList<ResetStep> Steps, string RequestedBy, DateTimeOffset RequestedUtc, DateTimeOffset? ResettingUtc, DateTimeOffset? DoneUtc,
    string Mode = ResetModes.Reset, bool FromHqNow = false, Guid? RestoreSetId = null);

/// <summary>
/// "Reset and join" jobs: a SuperAdmin resets Windows on a PC's OS drive; the agent stages a kit that brings the PC back with
/// ZeroTier, AnyDesk, the agent and a domain join. Holds the job's one-time join token and the name reserved for the PC.
/// </summary>
public sealed class ResetJoinService(
    JoinService join, AgentRegistry agents, SecretBox secrets, IResetKitPackages packages, Func<CancellationToken, Task<DomainInfo>> domainInfo,
    TimeProvider clock, ILogger<ResetJoinService> logger)
{
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromDays(7);
    public static readonly TimeSpan NotBackAfter = TimeSpan.FromHours(3);
    public const int QuietMinutes = 240;
    public const string AlertPrefix = "reset-not-back:";
    public const string NoDataDriveOk = "no-data-drive-ok";
    public const string UnsupportedHardwareOk = "unsupported-hw-ok";
    public const string HqNow = "hq-now";

    /// <summary>The server's Windows image (image mode); set at startup.</summary>
    public WindowsImageService? Images { get; set; }
    /// <summary>The machine's newest branch backup set with a snapshot, or null; set at startup by branch backup.</summary>
    public Func<Guid, Guid?> CurrentBackupSet { get; set; } = _ => null;
    /// <summary>Orders the restore of a set's newest snapshot to the agent that came back; set at startup by branch backup.</summary>
    public Func<Guid, Guid, Task>? OnCompletedRestore { get; set; }

    private readonly string _jobsFile = JsonFile.PathOf("join", "reset-jobs.json");
    private readonly string _settingsFile = JsonFile.PathOf("join", "reset-kit.json");
    private readonly Lock _lock = new();

    private List<ResetJob> Load() => JsonFile.Load<List<ResetJob>>(_jobsFile) ?? [];

    private void Save(List<ResetJob> jobs)
    {
        if (jobs.Count > 500) jobs.RemoveRange(0, jobs.Count - 500);
        JsonFile.Save(_jobsFile, jobs);
    }

    private static ResetJobView View(ResetJob j) => new(j.Id, j.AgentId, j.NewAgentId, j.OldName, j.NewName, j.Branch, j.KeepName, j.State, j.Steps, j.RequestedBy,
        j.RequestedUtc, j.ResettingUtc, j.DoneUtc, j.Mode, j.FromHqNow, j.RestoreSetId);

    // ---------------- settings ----------------

    public ResetKitSettings Settings() => JsonFile.Load<ResetKitSettings>(_settingsFile) ?? new ResetKitSettings(null, null);

    public ResetKitSettings SaveSettings(ResetKitSettings s)
    {
        if (s.AnyDeskPackageId is { } a && packages.Find(a, ResetKitRoles.AnyDesk) is null)
            throw new ArgumentException("The AnyDesk package is not in the Software catalog, or its file is not uploaded yet.");
        if (s.ZeroTierPackageId is { } z && packages.Find(z, ResetKitRoles.ZeroTier) is null)
            throw new ArgumentException("The ZeroTier package is not in the Software catalog, or its file is not uploaded yet.");
        JsonFile.Save(_settingsFile, s);
        return s;
    }

    // ---------------- jobs ----------------

    public IReadOnlyList<ResetJobView> Jobs(Guid? agentId = null)
    {
        lock (_lock)
            return Load().Where(j => agentId is null || j.AgentId == agentId || j.NewAgentId == agentId).OrderByDescending(j => j.RequestedUtc).Select(View).ToList();
    }

    public Task<ResetJobView> StartAsync(Guid agentId, ResetStartRequest req, string actor, CancellationToken ct) =>
        StartCoreAsync(agentId, req.BranchId, req.ConfirmName, ResetModes.Reset, false, req.NoDataDriveOk ? [NoDataDriveOk] : [], req.RestoreBackup, actor, ct);

    /// <summary>"Install fresh Windows and join": like <see cref="StartAsync"/>, with the server's Windows image instead of Windows' own reset.</summary>
    public Task<ResetJobView> StartImageAsync(Guid agentId, ImageStartRequest req, string actor, CancellationToken ct)
    {
        List<string> flags = [];
        if (req.NoDataDriveOk) flags.Add(NoDataDriveOk);
        if (req.UnsupportedHardwareOk) flags.Add(UnsupportedHardwareOk);
        if (req.FromHqNow) flags.Add(HqNow);
        return StartCoreAsync(agentId, req.BranchId, req.ConfirmName, ResetModes.Image, req.FromHqNow, flags, req.RestoreBackup, actor, ct);
    }

    private async Task<ResetJobView> StartCoreAsync(Guid agentId, Guid branchId, string? confirmName, string mode, bool fromHqNow, List<string> flags,
        bool restoreBackup, string actor, CancellationToken ct)
    {
        var image = mode == ResetModes.Image;
        var command = image ? AgentCommandTypes.ImageAndJoin : AgentCommandTypes.ResetAndJoin;
        var agent = agents.Get(agentId) ?? throw new KeyNotFoundException("Agent not found.");
        var last = agent.Last ?? throw new ArgumentException("This device has not reported yet.");
        if (!string.Equals((confirmName ?? "").Trim(), agent.MachineName, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException($"Type the computer name ({agent.MachineName}) to confirm.");
        if (last.Os.Contains("Server", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Servers and domain controllers cannot be reset from here.");
        if (!AgentFeatures.Supports(last.AgentVersion, command))
            throw new ArgumentException($"Update the agent on this device first (needs {AgentFeatures.MinimumFor(command)} or later).");
        if (image && Images?.Ready() is null)
            throw new ArgumentException("Upload a Windows ISO first (Join devices > Reset kit).");
        var branch = join.Branches().FirstOrDefault(b => b.Id == branchId) ?? throw new ArgumentException("Choose the branch this PC belongs to.");
        var kit = Settings();
        if (kit.AnyDeskPackageId is not { } any || packages.Find(any, ResetKitRoles.AnyDesk) is null)
            throw new ArgumentException("Choose the AnyDesk package for the reset kit first (Join devices > Reset kit).");
        var needsZt = branch.Connection == BranchConnections.ZeroTier || HadZeroTier(agent);
        if (needsZt && (kit.ZeroTierPackageId is not { } zt || packages.Find(zt, ResetKitRoles.ZeroTier) is null))
            throw new ArgumentException("This PC needs ZeroTier after the reset: choose the ZeroTier package for the reset kit first (Join devices > Reset kit).");

        lock (_lock)
            if (Load().Any(j => j.AgentId == agentId && ResetJobStates.IsOpen(j.State)))
                throw new ResetInProgressException();

        var info = await domainInfo(ct);
        var keep = last.Domain is { Length: > 0 } d
            && (d.Equals(info.NetBiosName, StringComparison.OrdinalIgnoreCase) || d.Equals(info.DnsRoot, StringComparison.OrdinalIgnoreCase));
        var name = keep ? agent.MachineName : await join.ReserveNameAsync(branch.Id, ct);

        var token = JoinTokens.New();
        var now = clock.GetUtcNow();
        var job = new ResetJob
        {
            AgentId = agentId, OldName = agent.MachineName, BranchId = branch.Id, Branch = branch.Name, NewName = name, KeepName = keep,
            RequestedBy = actor, RequestedUtc = now, TokenHash = JoinTokens.Hash(token), ProtectedToken = secrets.Protect(token)!,
            TokenExpiresUtc = now + TokenLifetime, Steps = [new ResetStep(ResetJobStates.Requested, true, $"by {actor}", now)],
            Mode = mode, FromHqNow = fromHqNow, RestoreSetId = restoreBackup ? CurrentBackupSet(agentId) : null,
        };
        lock (_lock)
        {
            var jobs = Load();
            if (jobs.Any(j => j.AgentId == agentId && ResetJobStates.IsOpen(j.State)))
                throw new ResetInProgressException();
            jobs.Add(job);
            Save(jobs);
        }
        agents.Queue(agentId, command, string.Join('|', [job.Id.ToString("N"), .. flags]), actor, fromResetJob: true);
        logger.LogWarning("{Mode} and join requested by {Actor} for {Machine} → {Name} (branch {Branch})", image ? "Fresh Windows" : "Reset", actor,
            agent.MachineName, name, branch.Name);
        return View(job);
    }

    private static bool HadZeroTier(AgentRecord a) =>
        a.Software.Any(s => s.Name.Contains("ZeroTier", StringComparison.OrdinalIgnoreCase));

    public bool Cancel(Guid jobId, string actor)
    {
        lock (_lock)
        {
            var jobs = Load();
            var j = jobs.FirstOrDefault(x => x.Id == jobId);
            // Installing (image) comes before Resetting in the order: both are past the point of no return.
            if (j is null || !ResetJobStates.IsOpen(j.State) || ResetJobStates.Rank(j.State) >= ResetJobStates.Rank(ResetJobStates.Installing)) return false;
            Close(j, ResetJobStates.Cancelled, false, $"by {actor}");
            Save(jobs);
            return true;
        }
    }

    private void Close(ResetJob j, string state, bool ok, string? detail)
    {
        var now = clock.GetUtcNow();
        j.State = state;
        j.DoneUtc = now;
        if (state != ResetJobStates.Completed) j.TokenExpiresUtc = now; // the token dies with the job
        j.Steps.Add(new ResetStep(state, ok, detail, now));
    }

    public ResetKitManifest Kit(Guid agentId, Guid jobId, string serverUrl, string? thumbprint)
    {
        ResetJob job;
        lock (_lock)
            job = Load().FirstOrDefault(j => j.Id == jobId && j.AgentId == agentId && ResetJobStates.IsOpen(j.State))
                ?? throw new KeyNotFoundException("No open reset job for this device.");
        var agent = agents.Get(agentId);
        var kit = Settings();
        var installers = new List<ResetKitInstaller>();
        if (kit.AnyDeskPackageId is { } a && packages.Find(a, ResetKitRoles.AnyDesk) is { } any) installers.Add(any);
        var network = join.ResetZeroTierNetwork(job.BranchId, job.OldName, agent is not null && HadZeroTier(agent));
        if (network is not null && kit.ZeroTierPackageId is { } z && packages.Find(z, ResetKitRoles.ZeroTier) is { } zt) installers.Add(zt);
        return new ResetKitManifest(job.Id, job.NewName, job.KeepName, serverUrl, thumbprint, secrets.Unprotect(job.ProtectedToken) ?? "",
            agents.EnrollmentKey(), network, installers, job.Mode, job.Mode == ResetModes.Image ? ImageKit(job) : null);
    }

    /// <summary>An image file for the agent of an open image job (downloaded from HQ); null for anyone or anything else.</summary>
    public string? ImageFileFor(Guid agentId, Guid jobId, string sha256)
    {
        lock (_lock)
            if (!Load().Any(j => j.Id == jobId && j.AgentId == agentId && j.Mode == ResetModes.Image && ResetJobStates.IsOpen(j.State))) return null;
        return Images?.FilePath(sha256) is { } f && File.Exists(f) ? f : null;
    }

    private WindowsImageKit ImageKit(ResetJob job)
    {
        var image = Images?.Ready() ?? throw new InvalidOperationException("The Windows image was deleted from the server; upload it again.");
        return new WindowsImageKit(image.Files, image.Edition, image.Language, image.Version, GenericKeys.For(image.Edition) ?? "", Images.KeyFor(), false);
    }

    /// <summary>
    /// A step reported by the job's agent. States only move forward; a failure before the reset closes the job.
    /// Returns false when there is no open job for it: for "resetting" that is the agent's signal not to wipe (cancelled, failed, expired).
    /// </summary>
    public bool Report(Guid agentId, ResetStepReport r)
    {
        lock (_lock)
        {
            var jobs = Load();
            var j = jobs.FirstOrDefault(x => x.Id == r.JobId && (x.AgentId == agentId || x.NewAgentId == agentId) && ResetJobStates.IsOpen(x.State));
            if (j is null) return false;
            var rank = ResetJobStates.Rank(r.State);
            if (rank < 0) return false;
            var detail = r.Detail is { Length: > 2000 } long1 ? long1[..2000] : r.Detail;
            if (!r.Ok)
            {
                if (ResetJobStates.Rank(j.State) >= ResetJobStates.Rank(ResetJobStates.AgentBack))
                    j.Steps.Add(new ResetStep(r.State, false, detail, clock.GetUtcNow())); // after the reset: kept open for "Retry join"
                else Close(j, ResetJobStates.Failed, false, detail);
                Save(jobs);
                return true;
            }
            var current = ResetJobStates.Rank(j.State);
            // Coming back, joining and completing are what the server sees itself: an agent's report of them is kept as a step only.
            if (rank >= ResetJobStates.Rank(ResetJobStates.AgentBack))
            {
                j.Steps.Add(new ResetStep(r.State, true, detail, clock.GetUtcNow()));
                Save(jobs);
                return true;
            }
            if (rank < current) return r.State is not (ResetJobStates.Resetting or ResetJobStates.Installing);
            if (rank == current) { j.Steps.Add(new ResetStep(r.State, true, detail, clock.GetUtcNow())); Save(jobs); return true; }
            Advance(j, r.State, detail);
            Save(jobs);
            return true;
        }
    }

    private void Advance(ResetJob j, string state, string? detail)
    {
        var now = clock.GetUtcNow();
        j.State = state;
        j.Steps.Add(new ResetStep(state, true, detail, now));
        if (state is ResetJobStates.Resetting or ResetJobStates.Installing)
        {
            j.ResettingUtc = now;
            agents.SetQuiet(j.AgentId, QuietMinutes, "reset-and-join");
        }
        if (state == ResetJobStates.Completed) j.DoneUtc = now;
    }

    /// <summary>Runs the domain join again from the kit still on the PC, through the agent that came back after the reset.</summary>
    public ResetJobView RetryJoin(Guid agentId, string actor)
    {
        ResetJob job;
        lock (_lock)
            job = Load().FirstOrDefault(j => j.NewAgentId == agentId && ResetJobStates.IsOpen(j.State)
                    && ResetJobStates.Rank(j.State) >= ResetJobStates.Rank(ResetJobStates.AgentBack))
                ?? throw new ArgumentException("Retry join is possible only after the PC came back from its reset with the agent running.");
        agents.Queue(agentId, AgentCommandTypes.RetryJoin, job.Id.ToString("N"), actor, fromResetJob: true);
        return View(job);
    }

    // ---------------- join tool (token) ----------------

    /// <summary>The open job whose unexpired, unused token this is.</summary>
    public ResetJob? JobForToken(string? token)
    {
        if (!JoinTokens.IsToken(token)) return null;
        var hash = JoinTokens.Hash(token!);
        var now = clock.GetUtcNow();
        lock (_lock)
            return Load().FirstOrDefault(j => j.TokenHash == hash && ResetJobStates.IsOpen(j.State) && j.TokenUsedUtc is null && j.TokenExpiresUtc > now);
    }

    public void OnJoinProvisioned(Guid jobId, Guid joinRequestId)
    {
        lock (_lock)
        {
            var jobs = Load();
            if (jobs.FirstOrDefault(j => j.Id == jobId) is not { } j) return;
            j.JoinRequestId = joinRequestId;
            if (ResetJobStates.Rank(j.State) < ResetJobStates.Rank(ResetJobStates.Joining)) Advance(j, ResetJobStates.Joining, null);
            Save(jobs);
        }
    }

    public void OnJoinCompleted(Guid jobId, bool success, string? message)
    {
        lock (_lock)
        {
            var jobs = Load();
            if (jobs.FirstOrDefault(j => j.Id == jobId) is not { } j) return;
            if (success) j.TokenUsedUtc = clock.GetUtcNow();
            j.Steps.Add(new ResetStep(ResetJobStates.Joining, success, message is { Length: > 1000 } m ? m[..1000] : message, clock.GetUtcNow()));
            Save(jobs);
        }
    }

    // ---------------- monitoring ----------------

    /// <summary>Moves jobs on from what the agents report, and raises "reset but not back" alerts.</summary>
    public void Evaluate(ISet<string> active, AlertService alerts)
    {
        var now = clock.GetUtcNow();
        List<(Guid Agent, Guid Set, string Machine)> restores = [];
        lock (_lock)
        {
            var jobs = Load();
            var changed = false;
            // Never got to the reset / install (e.g. waiting for the distribution point): the job dies with its token.
            foreach (var j in jobs.Where(x => ResetJobStates.IsOpen(x.State) && x.ResettingUtc is null && now > x.TokenExpiresUtc))
            {
                Close(j, ResetJobStates.Failed, false, "The job did not reach the install within 7 days; its join token expired.");
                changed = true;
            }
            foreach (var j in jobs.Where(x => ResetJobStates.IsOpen(x.State) && x.ResettingUtc is not null))
            {
                // The join token's 7 days are over: nothing can finish this job any more.
                if (now > j.TokenExpiresUtc && j.TokenUsedUtc is null)
                {
                    Close(j, ResetJobStates.Failed, false, "The PC did not join within 7 days; the join token expired.");
                    changed = true;
                    continue;
                }
                // A new agent (it re-enrolls after the reset), never the old one still reporting before the wipe.
                var back = agents.List().Where(a => a.Id != j.AgentId && a.MachineName.Equals(j.NewName, StringComparison.OrdinalIgnoreCase))
                    .Select(a => agents.Get(a.Id)).OfType<AgentRecord>()
                    .Where(a => a.LastSeenUtc > j.ResettingUtc).OrderByDescending(a => a.LastSeenUtc).FirstOrDefault();
                if (back is not null && j.NewAgentId != back.Id) { j.NewAgentId = back.Id; changed = true; }
                if (back is not null && ResetJobStates.Rank(j.State) < ResetJobStates.Rank(ResetJobStates.AgentBack))
                {
                    Advance(j, ResetJobStates.AgentBack, $"agent reported at {back.LastSeenUtc:u}");
                    changed = true;
                }
                if (back?.Last?.Domain is { Length: > 0 } dom && j.TokenUsedUtc is not null && !dom.Equals("WORKGROUP", StringComparison.OrdinalIgnoreCase)
                    && !dom.Equals(j.NewName, StringComparison.OrdinalIgnoreCase))
                {
                    Advance(j, ResetJobStates.Completed, $"joined, agent reporting as {back.MachineName}");
                    // The agent before the reset is gone for good: its record would only raise offline alerts once its quiet ends.
                    if (back.Id != j.AgentId && agents.Remove(j.AgentId))
                        logger.LogInformation("Removed the agent record of {Old} from before its reset (now {New})", j.OldName, back.MachineName);
                    if (j.RestoreSetId is { } set && !j.RestoreOrdered)
                    {
                        j.RestoreOrdered = true;
                        restores.Add((back.Id, set, back.MachineName));
                    }
                    changed = true;
                    continue;
                }
                if (now - j.ResettingUtc > NotBackAfter)
                {
                    // A key per stage: an open alert keeps its first title, so the old stage's alert is resolved and the new one raised.
                    var key = j.State is ResetJobStates.AgentBack or ResetJobStates.Joining ? $"{AlertPrefix}{j.Id}:{j.State}" : AlertPrefix + j.Id;
                    active.Add(key);
                    var title = j.State switch
                    {
                        ResetJobStates.Joining => $"{j.OldName} is back as {j.NewName} but its domain join has not finished",
                        ResetJobStates.AgentBack => $"{j.OldName} is back as {j.NewName} but has not joined the domain",
                        _ when j.Mode == ResetModes.Image => $"{j.OldName} got a fresh Windows but has not come back as {j.NewName}",
                        _ => $"{j.OldName} was reset but has not come back as {j.NewName}",
                    };
                    alerts.Raise(key, Severity.Warning, "devices", title,
                        $"Reset started at {j.ResettingUtc:u}; last step: {j.Steps.LastOrDefault()?.State}. Connect with AnyDesk or check the PC on site.", j.OldName);
                }
            }
            if (changed) Save(jobs);
        }
        foreach (var (agent, set, machine) in restores)
            try { OnCompletedRestore?.Invoke(agent, set).GetAwaiter().GetResult(); }
            catch (Exception ex) when (ex is ArgumentException or KeyNotFoundException or InvalidOperationException)
            {
                alerts.Raise($"backup:restore:{agent:N}", Severity.Warning, "devices", $"{machine} is back but its files were not restored",
                    ex.Message + " Restore it from the device page (Backup).", machine);
            }
    }
}
