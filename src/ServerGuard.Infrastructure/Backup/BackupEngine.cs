using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Crypto;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;

namespace ServerGuard.Infrastructure.Backup;

public sealed record ArchiveInfo(
    string Path, string FileName, string Location, long SizeBytes, Guid BackupId, Guid VaultId, Guid JobId,
    string JobName, string Host, DateTimeOffset CreatedUtc, bool CurrentVault, string? Error);

/// <summary>
/// Runs backup jobs: collect sources into one encrypted .sgbak (written as .partial, verified, then renamed
/// read-only), copy it to the other destinations with hash check, then apply GFS retention.
/// Only one backup runs at a time.
/// </summary>
public sealed class BackupEngine(
    VaultStore vault,
    BackupStore store,
    IPowerShellExecutor ps,
    DirectoryService directory,
    IOptions<BackupOptions> options,
    TimeProvider clock,
    ILogger<BackupEngine> logger,
    Cloud.CloudService? cloud = null)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly BackupOptions _o = options.Value;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private RunState? _current;

    /// <summary>Live state of the running backup (log lines grow while it runs).</summary>
    public BackupRun? Current => _current?.Snapshot();

    /// <summary>Starts a job in the background. Returns null when another backup is already running.</summary>
    public BackupRun? TryStart(BackupJob job, string trigger, string? actor, Action<BackupRun>? onFinished = null)
    {
        if (!_gate.Wait(0)) return null;
        var state = new RunState(job, trigger, actor, clock.GetUtcNow());
        _current = state;
        _ = Task.Run(async () =>
        {
            BackupRun result;
            try { result = await RunAsync(state, CancellationToken.None); }
            catch (Exception ex)
            {
                logger.LogError(ex, "Backup {Job} crashed", job.Name);
                state.Log("ERROR: " + ex.Message);
                result = state.Finish(RunStatus.Failed, clock.GetUtcNow(), ex.Message);
            }
            state.SetFinal(result);
            store.AddRun(result);
            _gate.Release();
            onFinished?.Invoke(result);
        });
        return state.Snapshot();
    }

    private async Task<BackupRun> RunAsync(RunState run, CancellationToken ct)
    {
        var job = run.Job;
        var backupId = Guid.NewGuid();
        var staging = Path.Combine(_o.StagingDirectory, backupId.ToString("N"));
        string? partial = null;
        var master = vault.UnlockMasterKey();
        try
        {
            var envelope = vault.Envelope!;
            run.Log($"Backup '{job.Name}' started ({run.Trigger}).");

            // 1) Primary destination = first reachable one.
            string? primary = null;
            foreach (var dest in job.Destinations)
            {
                try { PrepareRepository(dest, envelope); primary = dest; break; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    run.Warn($"Destination {dest} is not reachable: {ex.Message}");
                }
            }
            if (primary is null) return run.Finish(RunStatus.Failed, clock.GetUtcNow(), "No destination is reachable.");

            var created = clock.GetUtcNow();
            var fileName = $"{BackupJobValidation.Slug(job.Name)}_{created.ToLocalTime():yyyyMMdd-HHmmss}_{backupId.ToString("N")[..8]}{SgArchive.Extension}";
            var final = Path.Combine(primary, fileName);
            partial = final + ".partial";
            Directory.CreateDirectory(staging);
            run.Log($"Writing encrypted archive to {final}");

            var header = new ArchiveHeader(SgArchive.Format, backupId, envelope.VaultId, job.Id, job.Name, Environment.MachineName,
                created, typeof(BackupEngine).Assembly.GetName().Version?.ToString() ?? "?");

            ArchiveManifest manifest;
            int sourcesOk = 0, sourcesFailed = 0;
            await using (var fs = new FileStream(partial, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20, FileOptions.Asynchronous))
            {
                await using var writer = new ArchiveWriter(fs, master, header);
                async Task Source(string name, Func<Task> collect)
                {
                    var before = writer.Entries.Count;
                    var sw = Stopwatch.StartNew();
                    run.Log($"[{name}] collecting...");
                    try
                    {
                        await collect();
                        sourcesOk++;
                        run.Log($"[{name}] {writer.Entries.Count - before} file(s) in {sw.Elapsed.TotalSeconds:0}s");
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        sourcesFailed++;
                        writer.AddWarning($"{name} failed: {ex.Message}");
                        run.Warn($"[{name}] FAILED: {ex.Message}");
                    }
                }

                if (job.IncludeConfig) await Source("ServerGuard settings", () => CollectConfigAsync(writer, job, ct));
                if (job.IncludeAdExport) await Source("Active Directory export", () => CollectAdExportAsync(writer, ct));
                if (job.IncludeGpo) await Source("Group Policy", () => CollectGpoAsync(writer, staging, ct));
                foreach (var folder in job.Folders)
                    await Source($"Folder {folder}", () => CollectFolderAsync(writer, folder, job.UseVss, run, ct));
                if (job.IncludeSystemState) await Source("System State", () => CollectSystemStateAsync(writer, job.SystemStateVolume!, run, ct));

                await writer.AddBytesAsync("serverguard/job.json", JsonSerializer.SerializeToUtf8Bytes(job, Json), ct);
                manifest = await writer.CompleteAsync(ct);
                fs.Flush(flushToDisk: true);
            }

            var archiveBytes = new FileInfo(partial).Length;
            run.Log($"Archive sealed: {manifest.Entries.Count} files, {Mb(manifest.TotalBytes)} source -> {Mb(archiveBytes)} encrypted.");
            if (sourcesOk == 0 && sourcesFailed > 0)
            {
                File.Delete(partial);
                return run.Finish(RunStatus.Failed, clock.GetUtcNow(), "Every source failed; no archive kept.");
            }

            // 2) Verify by reading everything back (decrypt + decompress + re-hash).
            var verified = false;
            if (job.VerifyAfterBackup)
            {
                run.Log("Verifying archive...");
                await using var check = File.OpenRead(partial);
                var v = await SgArchive.VerifyAsync(check, master, ct);
                if (!v.Valid)
                {
                    check.Close();
                    File.Delete(partial);
                    return run.Finish(RunStatus.Failed, clock.GetUtcNow(), "Verification failed: " + v.Error);
                }
                verified = true;
                run.Log($"Verified OK ({v.FilesChecked} files).");
            }

            // 3) Commit: rename + read-only (write-once).
            File.Move(partial, final);
            partial = null;
            File.SetAttributes(final, FileAttributes.ReadOnly);
            var hash = await HashFileAsync(final, ct);

            // 4) Copies to the other destinations.
            var copied = new List<string> { primary };
            foreach (var dest in job.Destinations.Where(d => !d.Equals(primary, StringComparison.OrdinalIgnoreCase)))
            {
                try
                {
                    PrepareRepository(dest, envelope);
                    var target = Path.Combine(dest, fileName);
                    var tmp = target + ".partial";
                    File.Copy(final, tmp, overwrite: true);
                    File.SetAttributes(tmp, FileAttributes.Normal);
                    if (await HashFileAsync(tmp, ct) != hash)
                    {
                        File.Delete(tmp);
                        throw new IOException("copy hash mismatch");
                    }
                    File.Move(tmp, target);
                    File.SetAttributes(target, FileAttributes.ReadOnly);
                    copied.Add(dest);
                    run.Log($"Copied to {dest} (hash verified).");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    run.Warn($"Copy to {dest} failed: {ex.Message}");
                }
            }

            // 5) Retention.
            foreach (var dest in copied) ApplyRetention(job, dest, fileName, run);

            // 6) Cloud copies (off-site; S3 Object Lock = immutable).
            foreach (var targetId in job.CloudTargets)
            {
                if (cloud is null) break;
                try
                {
                    await cloud.UploadBackupAsync(targetId, final, Path.Combine(primary, VaultStore.EnvelopeFileName(envelope.VaultId)), job, run.Log, ct);
                    copied.Add("cloud:" + (cloud.Get(targetId)?.Name ?? targetId.ToString()));
                }
                catch (Exception ex) when (ex is Cloud.CloudException or HttpRequestException or IOException or TaskCanceledException or System.Text.Json.JsonException)
                {
                    run.Warn($"Cloud upload to {cloud.Get(targetId)?.Name ?? targetId.ToString()} failed: {ex.Message}");
                }
            }

            var status = run.HasWarnings || manifest.Warnings.Count > 0 ? RunStatus.Warning : RunStatus.Succeeded;
            run.Log(status == RunStatus.Succeeded ? "Backup completed successfully." : "Backup completed with warnings.");
            return run.Finish(status, clock.GetUtcNow(), null) with
            {
                ArchiveName = fileName, ArchiveBytes = archiveBytes, SourceBytes = manifest.TotalBytes,
                FileCount = manifest.Entries.Count, Verified = verified, CopiedTo = copied,
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(master);
            if (partial is not null && File.Exists(partial)) TryDelete(() => File.Delete(partial));
            if (Directory.Exists(staging)) TryDelete(() => Directory.Delete(staging, recursive: true));
        }
    }

    // ---------------------------------------------------------------- sources

    private async Task CollectConfigAsync(ArchiveWriter w, BackupJob job, CancellationToken ct)
    {
        string[] skip = ["logs", "runtime", "staging", "restore"];
        var data = Path.GetFullPath(_o.DataDirectory);
        if (Directory.Exists(data))
        {
            foreach (var file in Directory.EnumerateFiles(data, "*", SafeEnum))
            {
                var rel = Path.GetRelativePath(data, file);
                var top = rel.Split(Path.DirectorySeparatorChar)[0];
                if (skip.Contains(top, StringComparer.OrdinalIgnoreCase) || file.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)) continue;
                if (job.Destinations.Any(d => BackupJobValidation.IsUnder(d, file))) continue;
                if (Storage.SgDatabase.IsDatabaseFile(rel)) continue; // added below as a consistent snapshot
                await AddFileSafe(w, file, "serverguard/data/" + rel.Replace('\\', '/'), ct);
            }
            var snapshot = Path.Combine(Path.GetTempPath(), $"sg-db-{Guid.NewGuid():N}.db");
            try
            {
                if (Storage.SgDatabase.Snapshot(Storage.SgDatabase.PathIn(data), snapshot))
                    await AddFileSafe(w, snapshot, $"serverguard/data/{Storage.SgDatabase.Folder}/{Storage.SgDatabase.FileName}", ct);
            }
            finally { TryDelete(() => File.Delete(snapshot)); }
        }
        var installDir = Path.GetDirectoryName(Environment.ProcessPath);
        if (installDir is not null)
            foreach (var file in Directory.EnumerateFiles(installDir, "appsettings*.json"))
                await AddFileSafe(w, file, "serverguard/install/" + Path.GetFileName(file), ct);
    }

    private async Task CollectAdExportAsync(ArchiveWriter w, CancellationToken ct)
    {
        // Logical export (readable JSON) for documentation and selective re-creation; full AD recovery uses System State.
        var ous = await directory.GetOusAsync(ct);
        var users = await directory.GetUsersAsync(null, ct);
        var groups = await directory.GetGroupsAsync(ct);
        var computers = await directory.GetComputersAsync(ct);
        var members = new Dictionary<string, IReadOnlyList<AdGroupMember>>();
        foreach (var g in groups.Where(g => g.MemberCount > 0))
            members[g.DistinguishedName] = await directory.GetGroupMembersAsync(g.DistinguishedName, ct);

        await w.AddBytesAsync("ad/ous.json", JsonSerializer.SerializeToUtf8Bytes(ous, Json), ct);
        await w.AddBytesAsync("ad/users.json", JsonSerializer.SerializeToUtf8Bytes(users, Json), ct);
        await w.AddBytesAsync("ad/groups.json", JsonSerializer.SerializeToUtf8Bytes(groups, Json), ct);
        await w.AddBytesAsync("ad/group-members.json", JsonSerializer.SerializeToUtf8Bytes(members, Json), ct);
        await w.AddBytesAsync("ad/computers.json", JsonSerializer.SerializeToUtf8Bytes(computers, Json), ct);
    }

    private async Task CollectGpoAsync(ArchiveWriter w, string staging, CancellationToken ct)
    {
        var dir = Path.Combine(staging, "gpo");
        Directory.CreateDirectory(dir);
        var r = await ps.InvokeAsync(PsCommand.Of("Backup-GPO").Switch("All").With("Path", dir)
            .FromModule("GroupPolicy").InWindowsPowerShell().WithTimeout(TimeSpan.FromMinutes(30)), ct);
        r.EnsureSuccess();
        foreach (var file in Directory.EnumerateFiles(dir, "*", SafeEnum))
            await w.AddFileAsync(file, "gpo/" + Path.GetRelativePath(dir, file).Replace('\\', '/'), ct);
    }

    private async Task CollectFolderAsync(ArchiveWriter w, string folder, bool useVss, RunState run, CancellationToken ct)
    {
        if (!Directory.Exists(folder)) throw new DirectoryNotFoundException($"Folder not found: {folder}");
        var label = "files/" + FolderLabel(folder);
        VssSnapshot? snapshot = null;
        var root = Path.GetPathRoot(folder)!;
        if (useVss && !folder.StartsWith(@"\\", StringComparison.Ordinal))
        {
            try
            {
                snapshot = await VssSnapshot.CreateAsync(ps, root, ct);
                run.Log($"  shadow copy of {root} created");
            }
            catch (Exception ex) when (ex is PowerShellExecutionException)
            {
                run.Warn($"  shadow copy of {root} not available ({ex.Message}); copying live files");
            }
        }

        try
        {
            var readRoot = snapshot?.Map(folder) ?? folder;
            int skipped = 0;
            foreach (var file in Directory.EnumerateFiles(readRoot, "*", SafeEnum))
            {
                ct.ThrowIfCancellationRequested();
                var rel = Path.GetRelativePath(readRoot, file).Replace('\\', '/');
                if (!await AddFileSafe(w, file, $"{label}/{rel}", ct)) skipped++;
            }
            if (skipped > 0) run.Warn($"  {skipped} file(s) could not be read (see manifest warnings)");
        }
        finally
        {
            if (snapshot is not null) await snapshot.DisposeAsync();
        }
    }

    private async Task CollectSystemStateAsync(ArchiveWriter w, string volume, RunState run, CancellationToken ct)
    {
        var wbadmin = Path.Combine(Environment.SystemDirectory, "wbadmin.exe");
        if (!File.Exists(wbadmin)) throw new FileNotFoundException("wbadmin.exe not found - install the Windows Server Backup feature.");
        var imageDir = Path.Combine(volume + "\\", "WindowsImageBackup", Environment.MachineName);

        var psi = new ProcessStartInfo(wbadmin)
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
        };
        foreach (var a in new[] { "start", "systemstatebackup", $"-backupTarget:{volume}", "-quiet" }) psi.ArgumentList.Add(a);
        run.Log($"  running wbadmin system state backup to {volume} (can take 15-60 minutes)...");
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("wbadmin did not start.");
        var stdout = p.StandardOutput.ReadToEndAsync(ct);
        var stderr = p.StandardError.ReadToEndAsync(ct);
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            timeout.CancelAfter(TimeSpan.FromHours(4));
            try { await p.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException) { p.Kill(entireProcessTree: true); throw new TimeoutException("wbadmin timed out after 4 hours."); }
        }
        var output = (await stdout) + (await stderr);
        var tail = string.Join(" | ", output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).TakeLast(3));
        if (p.ExitCode != 0) throw new InvalidOperationException($"wbadmin exit code {p.ExitCode}: {tail}");
        if (!Directory.Exists(imageDir)) throw new DirectoryNotFoundException($"wbadmin finished but {imageDir} was not found.");

        try
        {
            foreach (var file in Directory.EnumerateFiles(imageDir, "*", SafeEnum))
                await w.AddFileAsync(file, "systemstate/" + Path.GetRelativePath(imageDir, file).Replace('\\', '/'), ct);
        }
        finally
        {
            // The raw image contains NTDS.dit and registry hives in clear text: never leave it behind.
            TryDelete(() => Directory.Delete(imageDir, recursive: true));
        }
    }

    private static async Task<bool> AddFileSafe(ArchiveWriter w, string file, string archivePath, CancellationToken ct)
    {
        try
        {
            await w.AddFileAsync(file, archivePath, ct);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            w.AddWarning($"{archivePath}: {ex.Message}");
            return false;
        }
    }

    private static readonly EnumerationOptions SafeEnum = new()
    {
        RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint,
    };

    public static string FolderLabel(string folder) =>
        string.Concat(folder.Replace(@"\\", "").Replace(':', '_').Split('\\', StringSplitOptions.RemoveEmptyEntries)
            .Select((p, i) => (i == 0 ? "" : "_") + p));

    // ---------------------------------------------------------------- repositories

    /// <summary>
    /// Creates the destination if needed (local folders get an ACL: SYSTEM full control, Administrators read-only,
    /// so ransomware running as a normal user cannot encrypt archives) and stores the vault envelope beside them.
    /// </summary>
    private static void PrepareRepository(string dest, KeyEnvelope envelope)
    {
        var existed = Directory.Exists(dest);
        Directory.CreateDirectory(dest);
        // Only when running as the service (LocalSystem): an interactive admin would otherwise lock themselves out.
        if (!existed && !dest.StartsWith(@"\\", StringComparison.Ordinal) && OperatingSystem.IsWindows() && WindowsIdentity.GetCurrent().IsSystem)
        {
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(dest).SetAccessControl(sec);
        }
        var envPath = Path.Combine(dest, VaultStore.EnvelopeFileName(envelope.VaultId));
        if (!File.Exists(envPath)) File.WriteAllBytes(envPath, VaultStore.SerializeEnvelope(envelope));
        // Probe write access now rather than after a long collection.
        var probe = Path.Combine(dest, $".sg-write-test-{Guid.NewGuid():N}");
        File.WriteAllBytes(probe, []);
        File.Delete(probe);
    }

    private void ApplyRetention(BackupJob job, string dest, string justCreated, RunState run)
    {
        var mine = ScanFolder(dest).Where(a => a.JobId == job.Id && a.Error is null).ToList();
        var keep = job.Retention.SelectToKeep(mine, a => a.CreatedUtc);
        foreach (var old in mine.Where(a => !keep.Contains(a) && a.FileName != justCreated))
        {
            try
            {
                File.SetAttributes(old.Path, FileAttributes.Normal);
                File.Delete(old.Path);
                run.Log($"Retention: removed {old.FileName} from {dest}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                run.Warn($"Retention could not remove {old.FileName}: {ex.Message}");
            }
        }
    }

    // ---------------------------------------------------------------- archives (list / verify / restore)

    public IReadOnlyList<string> KnownLocations() =>
        store.Jobs().SelectMany(j => j.Destinations).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    public IReadOnlyList<ArchiveInfo> ListArchives()
    {
        var current = vault.Envelope?.VaultId;
        return KnownLocations().Where(Directory.Exists).SelectMany(ScanFolder)
            .Select(a => a with { CurrentVault = a.VaultId == current })
            .OrderByDescending(a => a.CreatedUtc).ToList();
    }

    private static IEnumerable<ArchiveInfo> ScanFolder(string dest)
    {
        IEnumerable<string> files;
        try { files = Directory.EnumerateFiles(dest, "*" + SgArchive.Extension, SearchOption.TopDirectoryOnly).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { yield break; }

        foreach (var file in files)
        {
            ArchiveInfo info;
            try
            {
                using var s = File.OpenRead(file);
                var h = SgArchive.ReadHeader(s);
                info = new ArchiveInfo(file, Path.GetFileName(file), dest, s.Length, h.BackupId, h.VaultId, h.JobId, h.JobName, h.Host,
                    h.CreatedUtc, false, null);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArchiveCorruptException or EndOfStreamException)
            {
                info = new ArchiveInfo(file, Path.GetFileName(file), dest, 0, Guid.Empty, Guid.Empty, Guid.Empty, "?", "?",
                    File.GetCreationTimeUtc(file), false, ex.Message);
            }
            yield return info;
        }
    }

    /// <summary>Only archives inside a configured destination may be opened through the API.</summary>
    public string ResolveArchive(string path)
    {
        var full = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(full)?.TrimEnd('\\') ?? "";
        if (!full.EndsWith(SgArchive.Extension, StringComparison.OrdinalIgnoreCase) ||
            !KnownLocations().Any(l => l.TrimEnd('\\').Equals(dir, StringComparison.OrdinalIgnoreCase)))
            throw new BackupConfigException("The archive is not in a configured backup destination.");
        if (!File.Exists(full)) throw new BackupConfigException("Archive not found.");
        return full;
    }

    /// <summary>Unlocks the key for an archive: this server's vault, or (other vault) the envelope next to it + the Recovery Key.</summary>
    public byte[] KeyForArchive(string archivePath, string? recoveryKey) => KeyFor(archivePath, recoveryKey);

    private byte[] KeyFor(string archivePath, string? recoveryKey)
    {
        using var s = File.OpenRead(archivePath);
        var h = SgArchive.ReadHeader(s);
        var current = vault.Envelope;
        if (current is not null && current.VaultId == h.VaultId && string.IsNullOrWhiteSpace(recoveryKey))
            return vault.UnlockMasterKey();

        if (string.IsNullOrWhiteSpace(recoveryKey))
            throw new BackupConfigException("This archive was encrypted by another vault; enter its Recovery Key.");
        var env = (current?.VaultId == h.VaultId ? current : null)
                  ?? VaultStore.ReadEnvelope(Path.Combine(Path.GetDirectoryName(archivePath)!, VaultStore.EnvelopeFileName(h.VaultId)))
                  ?? throw new BackupConfigException($"Vault file {VaultStore.EnvelopeFileName(h.VaultId)} is missing next to the archive.");
        try { return KeyVault.UnlockWithRecoveryKey(env, recoveryKey); }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            throw new BackupConfigException("The Recovery Key is not valid for this archive.");
        }
    }

    public ArchiveManifest ReadManifest(string path, string? recoveryKey = null)
    {
        var full = ResolveArchive(path);
        var key = KeyFor(full, recoveryKey);
        try
        {
            using var s = File.OpenRead(full);
            return SgArchive.ReadManifest(s, key);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public async Task<ArchiveVerification> VerifyAsync(string path, string? recoveryKey = null, CancellationToken ct = default)
    {
        var full = ResolveArchive(path);
        var key = KeyFor(full, recoveryKey);
        try
        {
            await using var s = File.OpenRead(full);
            return await SgArchive.VerifyAsync(s, key, ct);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>Restores into an EMPTY folder (never over live data).</summary>
    public async Task<RestoreResult> RestoreAsync(string path, string destination, string? prefix, string? recoveryKey = null, CancellationToken ct = default,
        bool stripPrefix = false)
    {
        var full = ResolveArchive(path);
        var target = BackupJobValidation.AbsolutePath(destination, "Restore folder");
        if (Directory.Exists(target) && Directory.EnumerateFileSystemEntries(target).Any())
            throw new BackupConfigException("The restore folder must be new or empty (ServerGuard never overwrites live data).");
        if (KnownLocations().Any(l => BackupJobValidation.IsUnder(l, target)))
            throw new BackupConfigException("Do not restore into a backup destination.");
        var key = KeyFor(full, recoveryKey);
        try
        {
            Directory.CreateDirectory(target);
            await using var s = File.OpenRead(full);
            return await SgArchive.ExtractAsync(s, key, target, string.IsNullOrWhiteSpace(prefix) ? null : prefix.Trim(), ct, stripPrefix);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    // ---------------------------------------------------------------- helpers

    private static async Task<string> HashFileAsync(string path, CancellationToken ct)
    {
        await using var s = File.OpenRead(path);
        return Convert.ToHexString(await SHA256.HashDataAsync(s, ct));
    }

    private static string Mb(long bytes) => $"{bytes / 1024d / 1024d:0.0} MB";

    private void TryDelete(Action delete)
    {
        try { delete(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { logger.LogWarning(ex, "Cleanup failed"); }
    }

    private sealed class RunState(BackupJob job, string trigger, string? actor, DateTimeOffset started)
    {
        private readonly List<string> _log = [];
        private readonly Guid _id = Guid.NewGuid();
        public BackupJob Job { get; } = job;
        public string Trigger { get; } = trigger;
        public bool HasWarnings { get; private set; }
        private BackupRun? _final;

        public void Log(string line)
        {
            lock (_log) _log.Add($"[{DateTimeOffset.Now:HH:mm:ss}] {line}");
        }

        public void Warn(string line)
        {
            HasWarnings = true;
            Log("WARNING: " + line);
        }

        public BackupRun Snapshot()
        {
            if (_final is not null) return _final;
            lock (_log)
                return new BackupRun
                {
                    Id = _id, JobId = Job.Id, JobName = Job.Name, Trigger = Trigger, Actor = actor, StartedUtc = started,
                    Status = RunStatus.Running, Log = [.. _log],
                };
        }

        public void SetFinal(BackupRun run) => _final = run;

        public BackupRun Finish(RunStatus status, DateTimeOffset finished, string? error)
        {
            if (error is not null) Log("ERROR: " + error);
            _final = Snapshot() with { Status = status, FinishedUtc = finished, Error = error };
            return _final;
        }
    }
}
