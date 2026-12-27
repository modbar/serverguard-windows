using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Backup;
using ServerGuard.Infrastructure.Files;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Backup;

/// <summary>A sign of ransomware: what was seen, on which device and when, and the shared folders it points at.</summary>
public sealed record RansomSignal(string? Device, Guid? AgentId, IReadOnlyList<string> Ips, string? User, DateTimeOffset At, string Source,
    IReadOnlyList<string> Folders);

/// <summary>One attack: the device (when known), when it started and the shared folders it touched.</summary>
public sealed record RansomCase(
    Guid Id, string? Device, Guid? AgentId, IReadOnlyList<string> Ips, string? User, DateTimeOffset StartedUtc, IReadOnlyList<string> Sources,
    IReadOnlyList<string> Folders, DateTimeOffset OpenedUtc, DateTimeOffset UpdatedUtc, DateTimeOffset? ClosedUtc = null, string? ClosedBy = null)
{
    public bool Open => ClosedUtc is null;
}

/// <summary>Ransomware cases (recovery/ransom-cases.json). Signals about the same device, or the same folder, within 24 hours join one case.</summary>
public sealed class RansomCases(TimeProvider clock)
{
    public static readonly TimeSpan MergeWindow = TimeSpan.FromHours(24);
    private readonly string _file = JsonFile.PathOf("recovery", "ransom-cases.json");
    private readonly Lock _gate = new();

    public IReadOnlyList<RansomCase> List()
    {
        lock (_gate) return Load().OrderByDescending(c => c.OpenedUtc).ToList();
    }

    public RansomCase? Get(Guid id)
    {
        lock (_gate) return Load().FirstOrDefault(c => c.Id == id);
    }

    /// <summary>Opens a case for the signal, or adds it to the open case of the same device (or folder). Returns it and whether it is new.</summary>
    public (RansomCase Case, bool Created) Add(RansomSignal s)
    {
        lock (_gate)
        {
            var now = clock.GetUtcNow();
            var all = Load();
            var folders = s.Folders.Select(Norm).Where(f => f.Length > 0).ToList();
            // A device clock running fast must not push the start (and so the backup chosen) past now.
            s = s with { At = s.At > now ? now : s.At, Ips = s.Ips.Select(NormIp).Where(ip => ip.Length > 0).ToList() };
            var i = all.FindIndex(c => c.Open && now - c.UpdatedUtc < MergeWindow && Same(c, s, folders));
            RansomCase result;
            if (i >= 0)
            {
                var c = all[i];
                result = c with
                {
                    Device = c.Device ?? s.Device, AgentId = c.AgentId ?? s.AgentId, User = c.User ?? s.User,
                    Ips = Union(c.Ips, s.Ips), Folders = Union(c.Folders, folders), Sources = Union(c.Sources, [s.Source]),
                    StartedUtc = s.At < c.StartedUtc ? s.At : c.StartedUtc, UpdatedUtc = now,
                };
                all[i] = result;
            }
            else
            {
                result = new RansomCase(Guid.NewGuid(), s.Device, s.AgentId, Union([], s.Ips), s.User, s.At, [s.Source], Union([], folders), now, now);
                all.Add(result);
            }
            Save(all);
            return (result, i < 0);
        }
    }

    public RansomCase? AddFolder(Guid id, string folder) => Update(id, c => c with { Folders = Union(c.Folders, [Norm(folder)]) });

    /// <summary>An admin corrects when the attack started (only files changed after it, less 15 minutes, count as damage).</summary>
    public RansomCase? SetStart(Guid id, DateTimeOffset at)
    {
        if (at > clock.GetUtcNow().AddMinutes(5) || at < clock.GetUtcNow().AddDays(-30)) throw new ArgumentOutOfRangeException(nameof(at), "The start must be within the last 30 days.");
        return Update(id, c => c with { StartedUtc = at });
    }

    public RansomCase? Close(Guid id, string user) => Update(id, c => c with { ClosedUtc = clock.GetUtcNow(), ClosedBy = user });

    private RansomCase? Update(Guid id, Func<RansomCase, RansomCase> change)
    {
        lock (_gate)
        {
            var all = Load();
            var i = all.FindIndex(c => c.Id == id);
            if (i < 0) return null;
            all[i] = change(all[i]);
            Save(all);
            return all[i];
        }
    }

    private static bool Same(RansomCase c, RansomSignal s, IReadOnlyList<string> folders)
    {
        if (s.AgentId is { } id && c.AgentId == id) return true;
        // Two named devices: the name decides. Otherwise the same address, or (one side unnamed) the same folder.
        if (s.Device is { Length: > 0 } d && c.Device is { Length: > 0 } cd) return string.Equals(Short(cd), Short(d), StringComparison.OrdinalIgnoreCase);
        if (s.Ips.Any(ip => c.Ips.Contains(ip, StringComparer.OrdinalIgnoreCase))) return true;
        return folders.Any(f => c.Folders.Contains(f, StringComparer.OrdinalIgnoreCase));
    }

    private static string Short(string device) => device.Split('.')[0];

    /// <summary>An address as SMB shows it: "::ffff:10.0.0.5" and "[fe80::1]" become "10.0.0.5" and "fe80::1".</summary>
    public static string NormIp(string? ip) => (ip ?? "").Trim().Replace("::ffff:", "", StringComparison.OrdinalIgnoreCase).Trim('[', ']');

    /// <summary>"CONTOSO\ali", "ali@contoso.com" and "ali" are the same account.</summary>
    public static bool SameUser(string? a, string? b)
    {
        static string Name(string x) => x.Contains('\\') ? x[(x.LastIndexOf('\\') + 1)..] : x.Contains('@') ? x[..x.IndexOf('@')] : x;
        return a is { Length: > 0 } && b is { Length: > 0 } && Name(a.Trim()).Equals(Name(b.Trim()), StringComparison.OrdinalIgnoreCase);
    }

    public static string Norm(string folder) => string.IsNullOrWhiteSpace(folder) ? "" : Path.GetFullPath(folder.Trim()).TrimEnd('\\');

    private static List<string> Union(IEnumerable<string> a, IEnumerable<string> b) =>
        a.Concat(b).Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private List<RansomCase> Load() => JsonFile.Load<List<RansomCase>>(_file) ?? [];

    private void Save(List<RansomCase> all) =>
        JsonFile.Save(_file, all.OrderByDescending(c => c.OpenedUtc).Take(100).ToList());
}

/// <summary>A file in the live folder (relative path, size, last write).</summary>
public sealed record LiveFile(string Relative, long Size, DateTimeOffset LastWriteUtc);

/// <summary>What changed in a folder since the attack started, against the last backup before it.</summary>
public sealed record ScanPlan(IReadOnlyList<(string ArchivePath, string Relative)> Changed, IReadOnlyList<(string ArchivePath, string Relative)> Missing,
    IReadOnlyList<string> New);

public sealed record FolderScan(
    string Folder, string? Archive, DateTimeOffset? BackupUtc, int Changed, int Missing, int New, long RestoreBytes,
    IReadOnlyList<string> ChangedExamples, IReadOnlyList<string> MissingExamples, IReadOnlyList<string> NewExamples, DateTimeOffset ScannedUtc,
    string? Error = null);

public sealed record RestoreReport(
    string Folder, string Archive, int Restored, int Quarantined, IReadOnlyList<string> Skipped, string QuarantineFolder, DateTimeOffset FinishedUtc);

public static class RecoveryScan
{
    /// <summary>Changes from this long before the first sign count as the attack (encryption starts before it is noticed).</summary>
    public static readonly TimeSpan Margin = TimeSpan.FromMinutes(15);
    public const string QuarantineName = "ServerGuard-quarantine";
    public const string BackupCopies = "_backup-copies";

    /// <summary>
    /// Where <paramref name="folder"/>'s files are in an archive: "files/{label of the backed-up folder}/{path under it}/",
    /// the backed-up folder being the folder itself or one of its parents. Null when the archive has none of its files.
    /// </summary>
    public static string? Prefix(IEnumerable<string> archivePaths, string folder, IReadOnlyCollection<string>? backedUp = null)
    {
        var paths = archivePaths as IReadOnlyCollection<string> ?? archivePaths.ToList();
        var full = Path.GetFullPath(folder).TrimEnd('\\');
        var jobs = backedUp?.Select(RansomCases.Norm).ToHashSet(StringComparer.OrdinalIgnoreCase);
        for (var a = full; !string.IsNullOrEmpty(a); a = Path.GetDirectoryName(a)?.TrimEnd('\\'))
        {
            var rel = Path.GetRelativePath(a.Length == 2 && a[1] == ':' ? a + "\\" : a, full);
            var prefix = "files/" + BackupEngine.FolderLabel(a) + "/" + (rel == "." ? "" : rel.Replace('\\', '/') + "/");
            // Two folders can share a label (D:\\Shares\\Finance, D:\\Shares_Finance): when the job is known, only its folders count.
            if ((jobs is null || jobs.Contains(a)) && paths.Any(p => p.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))) return prefix;
            if (Path.GetDirectoryName(a) is null) break;
        }
        return null;
    }

    /// <summary>Changed (in backup and changed at or after <paramref name="threshold"/>), missing, and new since then.</summary>
    public static ScanPlan Compare(IReadOnlyList<ArchiveEntry> entries, string prefix, IReadOnlyList<LiveFile> live, DateTimeOffset threshold)
    {
        var backup = new Dictionary<string, ArchiveEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in entries.Where(e => e.Path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
            backup[e.Path[prefix.Length..].Replace('/', '\\')] = e;
        var liveMap = live.GroupBy(f => f.Relative, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var changed = new List<(string, string)>();
        var missing = new List<(string, string)>();
        foreach (var (rel, e) in backup.OrderBy(x => x.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (!liveMap.TryGetValue(rel, out var f)) missing.Add((e.Path, rel));
            else if (f.LastWriteUtc >= threshold && (f.Size != e.Size || (f.LastWriteUtc - e.Modified).Duration() > TimeSpan.FromSeconds(2)))
                changed.Add((e.Path, rel));
        }
        var added = live.Where(f => !backup.ContainsKey(f.Relative) && f.LastWriteUtc >= threshold).Select(f => f.Relative)
            .Order(StringComparer.OrdinalIgnoreCase).ToList();
        return new ScanPlan(changed, missing, added);
    }

    /// <summary>Every file under <paramref name="folder"/> (inaccessible ones and quarantine folders left out).</summary>
    public static List<LiveFile> Walk(string folder)
    {
        var root = Path.GetFullPath(folder).TrimEnd('\\') + "\\";
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var list = new List<LiveFile>();
        foreach (var path in Directory.EnumerateFiles(root, "*", options))
        {
            var rel = path[root.Length..];
            if (rel.Split('\\').Contains(QuarantineName, StringComparer.OrdinalIgnoreCase) || rel.EndsWith(".sgtmp", StringComparison.OrdinalIgnoreCase)) continue;
            try
            {
                var fi = new FileInfo(path);
                list.Add(new LiveFile(rel, fi.Length, new DateTimeOffset(fi.LastWriteTimeUtc, TimeSpan.Zero)));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return list;
    }

    /// <summary>
    /// Puts the backup versions back in place. They are read first, into {quarantine}\_backup-copies: if the backup cannot
    /// be read, nothing in the folder has changed. Then each changed file moves to <paramref name="quarantine"/> and its backup
    /// copy takes its place; new files move to quarantine; missing files come back. Nothing is overwritten or deleted: a file
    /// that is locked, or that appears while this runs, is skipped and its backup copy stays in quarantine.
    /// </summary>
    public static async Task<(int Restored, int Quarantined, List<string> Skipped)> RestoreAsync(
        string folder, ScanPlan plan, bool includeMissing, string quarantine,
        Func<IReadOnlyDictionary<string, string>, Task<RestoreResult>> extract)
    {
        var root = Path.GetFullPath(folder).TrimEnd('\\');
        var copies = Path.Combine(quarantine, BackupCopies);
        var skipped = new List<string>();
        bool Inside(string rel) => !Path.IsPathRooted(rel) && !rel.Contains(':') &&
            Path.GetFullPath(Path.Combine(root, rel)).StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase);

        var staged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var targets = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (archivePath, rel) in plan.Changed.Concat(includeMissing ? plan.Missing : []))
        {
            if (!Inside(rel)) { skipped.Add($"{rel}: not a path inside the folder; skipped."); continue; }
            targets[archivePath] = staged[rel] = Path.Combine(copies, rel);
        }
        if (targets.Count > 0)
        {
            try { skipped.AddRange((await extract(targets)).Errors); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                try { if (Directory.Exists(copies)) Directory.Delete(copies, true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                throw new InvalidOperationException($"The backup could not be read ({ex.Message}). Nothing in the folder was changed.", ex);
            }
        }

        int restored = 0, quarantined = 0;
        bool Move(string from, string to, string rel, string why)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(to)!);
                File.Move(from, to, overwrite: false);
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                skipped.Add($"{rel}: {why} ({ex.Message})");
                return false;
            }
        }
        const string kept = "the backup copy is kept in quarantine";
        foreach (var (_, rel) in plan.Changed)
        {
            if (!staged.TryGetValue(rel, out var copy) || !File.Exists(copy)) continue; // not inside, or its error is listed
            if (!Move(Path.Combine(root, rel), Path.Combine(quarantine, rel), rel, $"in use or locked, left as it is; {kept}")) continue;
            quarantined++;
            if (Move(copy, Path.Combine(root, rel), rel, $"a file appeared there during the restore and was left as it is; {kept}")) restored++;
        }
        foreach (var rel in plan.New.Where(Inside))
            if (Move(Path.Combine(root, rel), Path.Combine(quarantine, rel), rel, "in use or locked, left as it is")) quarantined++;
        if (includeMissing)
            foreach (var (_, rel) in plan.Missing)
                if (staged.TryGetValue(rel, out var copy) && File.Exists(copy) &&
                    Move(copy, Path.Combine(root, rel), rel, $"a file with this name is there again and was left as it is; {kept}")) restored++;
        RemoveEmpty(copies);
        return (restored, quarantined, skipped);
    }

    private static void RemoveEmpty(string dir)
    {
        if (!Directory.Exists(dir)) return;
        foreach (var sub in Directory.GetDirectories(dir)) RemoveEmpty(sub);
        try { if (!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}

/// <summary>The backups a recovery may read (this server's vault only).</summary>
public interface IRecoveryArchives
{
    IReadOnlyList<ArchiveInfo> List();
    ArchiveManifest Manifest(string path);
    /// <summary>The folders the archive's job backs up (null when the job is gone).</summary>
    IReadOnlyList<string>? Folders(ArchiveInfo archive);
    Task<RestoreResult> ExtractAsync(string path, IReadOnlyDictionary<string, string> targets, CancellationToken ct);
}

public sealed class EngineRecoveryArchives(BackupEngine engine, BackupStore store) : IRecoveryArchives
{
    public IReadOnlyList<string>? Folders(ArchiveInfo archive) => store.Job(archive.JobId)?.Folders;

    public IReadOnlyList<ArchiveInfo> List() => engine.ListArchives().Where(a => a.Error is null && a.CurrentVault).ToList();

    public ArchiveManifest Manifest(string path) => engine.ReadManifest(path);

    public async Task<RestoreResult> ExtractAsync(string path, IReadOnlyDictionary<string, string> targets, CancellationToken ct)
    {
        var full = engine.ResolveArchive(path);
        var key = engine.KeyForArchive(full, null);
        try
        {
            await using var s = File.OpenRead(full);
            return await SgArchive.ExtractSelectedAsync(s, key, targets, ct);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}

/// <summary>The SMB side of a recovery: which files a device has open, the shares, and closing its sessions.</summary>
public interface IRecoveryShares
{
    Task<IReadOnlyList<OpenFileInfo>> OpenFilesAsync(CancellationToken ct);
    Task<IReadOnlyList<ShareInfo>> SharesAsync(CancellationToken ct);
    Task DisconnectAsync(string computer, CancellationToken ct);
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class FileServerRecoveryShares(FileServerService files) : IRecoveryShares
{
    public Task<IReadOnlyList<OpenFileInfo>> OpenFilesAsync(CancellationToken ct) => files.GetOpenFilesAsync(ct);
    public Task<IReadOnlyList<ShareInfo>> SharesAsync(CancellationToken ct) => files.GetSharesAsync(ct);
    public Task DisconnectAsync(string computer, CancellationToken ct) => files.DisconnectComputerAsync(computer, ct);
}

public sealed record RecoveryJob(Guid CaseId, string Folder, string Phase, DateTimeOffset StartedUtc, RestoreReport? Result = null, string? Error = null);

/// <summary>
/// Gets files back after ransomware: cases from the signals, a scan of each hit folder against the last backup before the
/// attack, and an in-place restore that moves what it replaces to a quarantine folder (nothing is deleted).
/// </summary>
public sealed class RansomRecovery(RansomCases cases, IRecoveryArchives archives, IRecoveryShares shares, TimeProvider clock, ILogger<RansomRecovery> logger)
{
    private readonly Dictionary<Guid, List<FolderScan>> _scans = [];
    private readonly Lock _gate = new();
    private readonly SemaphoreSlim _busy = new(1, 1);
    private RecoveryJob? _job;

    public RecoveryJob? Job { get { lock (_gate) return _job; } }

    public IReadOnlyList<FolderScan> Scans(Guid id)
    {
        lock (_gate) return _scans.TryGetValue(id, out var s) ? [.. s] : [];
    }

    /// <summary>Records a signal; a new case (or a signal with a device) also notes the shares the device has files open in now.</summary>
    public async Task<RansomCase> SignalAsync(RansomSignal s, CancellationToken ct)
    {
        var folders = s.Folders.ToList();
        if (s.Ips.Count > 0 || s.User is not null)
        {
            try { folders.AddRange(await OpenSharesAsync(s, ct)); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogInformation("Ransom case: open files not read ({Error})", ex.Message); }
        }
        var (c, created) = cases.Add(s with { Folders = folders });
        if (created) logger.LogWarning("Ransomware case opened for {Device} ({Source}), folders: {Folders}", c.Device ?? c.User ?? "?", s.Source, string.Join(", ", c.Folders));
        return c;
    }

    private async Task<List<string>> OpenSharesAsync(RansomSignal s, CancellationToken ct)
    {
        var ips = s.Ips.Select(RansomCases.NormIp).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var open = (await shares.OpenFilesAsync(ct)).Where(f => ips.Contains(RansomCases.NormIp(f.Computer)) || RansomCases.SameUser(f.User, s.User)).ToList();
        if (open.Count == 0) return [];
        var roots = (await shares.SharesAsync(ct)).Where(x => !x.IsSystem).Select(x => RansomCases.Norm(x.Path)).OrderByDescending(p => p.Length).ToList();
        return open.Select(f => roots.FirstOrDefault(r => f.Path.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase))).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Scans every folder of the case (or one) against the newest backup made before the attack.</summary>
    public IReadOnlyList<FolderScan> Scan(Guid id, string? only = null)
    {
        var c = cases.Get(id) ?? throw new KeyNotFoundException();
        var list = c.Folders.Where(f => only is null || f.Equals(RansomCases.Norm(only), StringComparison.OrdinalIgnoreCase)).Select(f => ScanFolder(c, f).Scan).ToList();
        lock (_gate)
        {
            var kept = _scans.TryGetValue(id, out var old) ? old.Where(o => !list.Any(n => n.Folder.Equals(o.Folder, StringComparison.OrdinalIgnoreCase))).ToList() : [];
            _scans[id] = [.. kept, .. list];
        }
        return list;
    }

    private (FolderScan Scan, ScanPlan? Plan, ArchiveInfo? Archive) ScanFolder(RansomCase c, string folder)
    {
        var now = clock.GetUtcNow();
        var threshold = c.StartedUtc - RecoveryScan.Margin;
        FolderScan Fail(string error) => new(folder, null, null, 0, 0, 0, 0, [], [], [], now, error);
        if (!Directory.Exists(folder)) return (Fail("The folder does not exist on this server."), null, null);
        foreach (var a in archives.List().Where(a => a.CreatedUtc < threshold).OrderByDescending(a => a.CreatedUtc))
        {
            ArchiveManifest m;
            try { m = archives.Manifest(a.Path); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArchiveCorruptException or BackupConfigException or CryptographicException)
            {
                logger.LogInformation("Ransom recovery: {Archive} skipped ({Error})", a.FileName, ex.Message);
                continue;
            }
            if (RecoveryScan.Prefix(m.Entries.Select(e => e.Path), folder, archives.Folders(a)) is not { } prefix) continue;
            // A job that started before the attack but was still reading this folder after it began may hold encrypted copies.
            if (m.Entries.Any(e => e.Modified >= threshold && e.Path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
            {
                logger.LogInformation("Ransom recovery: {Archive} passed over for {Folder}: it holds files changed after the attack began", a.FileName, folder);
                continue;
            }
            var plan = RecoveryScan.Compare(m.Entries, prefix, RecoveryScan.Walk(folder), threshold);
            var wanted = plan.Changed.Concat(plan.Missing).Select(x => x.ArchivePath).ToHashSet(StringComparer.Ordinal);
            var bytes = m.Entries.Where(e => wanted.Contains(e.Path)).Sum(e => e.Size);
            return (new FolderScan(folder, a.FileName, a.CreatedUtc, plan.Changed.Count, plan.Missing.Count, plan.New.Count, bytes,
                plan.Changed.Take(50).Select(x => x.Relative).ToList(), plan.Missing.Take(50).Select(x => x.Relative).ToList(), plan.New.Take(50).ToList(), now), plan, a);
        }
        return (Fail("No ServerGuard backup from before the attack has this folder. Add it to a backup job for next time."), null, null);
    }

    /// <summary>Starts the in-place restore of one folder of a case in the background (one at a time).</summary>
    public RecoveryJob StartRestore(Guid id, string folder, bool includeMissing, string user, Action<RestoreReport>? done = null)
    {
        var c = cases.Get(id) ?? throw new KeyNotFoundException();
        var target = c.Folders.FirstOrDefault(f => f.Equals(RansomCases.Norm(folder), StringComparison.OrdinalIgnoreCase))
            ?? throw new ArgumentException("This folder is not part of the case.");
        if (Path.GetDirectoryName(target) is null) throw new ArgumentException("A whole drive cannot be restored in place; use Backup > Restore into a new folder.");
        if (!_busy.Wait(0)) throw new InvalidOperationException("A restore is already running.");
        var job = new RecoveryJob(id, target, "restoring", clock.GetUtcNow());
        lock (_gate) _job = job;
        _ = Task.Run(async () =>
        {
            try
            {
                var report = await RestoreAsync(c, target, includeMissing, CancellationToken.None);
                lock (_gate) _job = job with { Phase = "done", Result = report };
                logger.LogWarning("Ransom recovery of {Folder} by {User}: {Restored} restored, {Quarantined} quarantined to {Quarantine}, {Skipped} skipped",
                    target, user, report.Restored, report.Quarantined, report.QuarantineFolder, report.Skipped.Count);
                try { done?.Invoke(report); Scan(id, target); }
                catch (Exception ex) { logger.LogWarning(ex, "After the recovery of {Folder}", target); }
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Ransom recovery of {Folder} failed", target);
                lock (_gate) _job = job with { Phase = "failed", Error = ex.Message };
            }
            finally { _busy.Release(); }
        });
        return job;
    }

    /// <summary>The restore itself (scans again first, so it acts on the folder as it is now).</summary>
    public async Task<RestoreReport> RestoreAsync(RansomCase c, string folder, bool includeMissing, CancellationToken ct)
    {
        var (scan, plan, archive) = ScanFolder(c, folder);
        if (plan is null || archive is null) throw new InvalidOperationException(scan.Error ?? "Nothing to restore.");
        var parent = Path.GetDirectoryName(folder)!;
        var quarantine = Path.Combine(parent, RecoveryScan.QuarantineName, $"{Path.GetFileName(folder)}-{clock.GetLocalNow():yyyyMMdd-HHmmss}");
        var (restored, quarantined, skipped) = await RecoveryScan.RestoreAsync(folder, plan, includeMissing, quarantine,
            targets => archives.ExtractAsync(archive.Path, targets, ct));
        return new RestoreReport(folder, archive.FileName, restored, quarantined, skipped.Take(200).ToList(), quarantine, clock.GetUtcNow());
    }

    /// <summary>Closes the device's sessions on this server's shares (it can reconnect unless isolated or blocked).</summary>
    public async Task<int> DisconnectAsync(Guid id, CancellationToken ct)
    {
        var c = cases.Get(id) ?? throw new KeyNotFoundException();
        foreach (var ip in c.Ips) await shares.DisconnectAsync(ip, ct);
        return c.Ips.Count;
    }
}
