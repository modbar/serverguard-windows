using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using ServerGuard.Core.Software;

namespace ServerGuard.Agent.Install;

/// <summary>A file the agent copied into its own protected folder: everything that runs or is checked is this copy.</summary>
public sealed record StagedFile(Guid Id, string Path, string FileName, string Sha256, string? Signer, long Size, string Scan, string? Threat);

/// <summary>
/// Technician installs: copies the chosen file into a folder only SYSTEM and Administrators can write, hashes and scans
/// the copy, redeems the technician's code with ServerGuard and starts the copy elevated in the technician's session.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class InstallBroker(
    string dataDir, Func<(ServerClient Client, Guid Id, string Secret)?> server, bool protect = true,
    Func<string, CancellationToken, Task<(string Outcome, string? Threat)>>? scan = null,
    Func<bool, ExclusionLedger.Entry, CancellationToken, Task<bool>>? apply = null,
    long maxBytes = InstallBroker.DefaultMaxBytes)
{
    public const long DefaultMaxBytes = 4L * 1024 * 1024 * 1024;
    public static readonly TimeSpan InstallLimit = TimeSpan.FromHours(2);
    private static readonly TimeSpan StagedLife = TimeSpan.FromHours(3);

    private sealed record Slot(StagedFile File, int Session, DateTimeOffset Created);

    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, Slot> _staged = [];
    private readonly HashSet<Guid> _running = [];
    private readonly Func<string, CancellationToken, Task<(string, string?)>> _scan = scan ?? DefenderScan.RunAsync;
    private readonly Func<bool, ExclusionLedger.Entry, CancellationToken, Task<bool>> _apply = apply ?? ExclusionLedger.ApplyAsync;

    public string Root => Path.Combine(dataDir, "install");
    public ExclusionLedger Ledger { get; } = new(Path.Combine(dataDir, "install"));

    /// <summary>
    /// Called at agent start before anything else touches the folder: the parent folder inherits "Users may create" from
    /// ProgramData, so a user could have made <c>install</c> first (as a junction, or a folder they own). Such a folder is
    /// removed without following it (the ledger inside it is not trusted either) and made again, owned by SYSTEM.
    /// </summary>
    public void PrepareRoot()
    {
        var info = new DirectoryInfo(Root);
        if (info.Exists && (info.Attributes.HasFlag(FileAttributes.ReparsePoint) || (protect && !OwnedByAdmins(info))))
        {
            AgentLog.Write($"Install folder {Root} was not made by ServerGuard: removing it.");
            if (info.Attributes.HasFlag(FileAttributes.ReparsePoint)) Directory.Delete(Root, recursive: false); // the link only
            else Directory.Delete(Root, recursive: true); // .NET deletes links inside, never what they point to
        }
        Directory.CreateDirectory(Root);
        if (protect) Protect(Root);
    }

    private static bool OwnedByAdmins(DirectoryInfo d)
    {
        var owner = d.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        return owner is not null && (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
    }

    public async Task<StagedFile> StageAsync(string sourcePath, int sessionId, CancellationToken ct)
    {
        CheckExtension(sourcePath);
        await using var src = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return await StageAsync(src, Path.GetFileName(sourcePath), sessionId, ct);
    }

    private static void CheckExtension(string name)
    {
        var ext = Path.GetExtension(name);
        if (!ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) && !ext.Equals(".msi", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Only .exe and .msi files can be installed this way.");
    }

    /// <summary>Copies an already opened file (the pipe opens it as the technician, not as SYSTEM) into the protected folder.</summary>
    public async Task<StagedFile> StageAsync(Stream src, string fileName, int sessionId, CancellationToken ct)
    {
        CheckExtension(fileName);
        fileName = Path.GetFileName(fileName);
        if (src.CanSeek && src.Length > maxBytes) throw new ArgumentException($"The file is larger than {maxBytes / 1024 / 1024} MB.");
        if (new DirectoryInfo(Root) is { Exists: true } r && r.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("The install folder is not safe.");

        // One staged file per session: a new one replaces the previous (unless that one is installing).
        List<Slot> old;
        lock (_gate)
        {
            old = [.. _staged.Values.Where(s => s.Session == sessionId && !_running.Contains(s.File.Id))];
            foreach (var o in old) _staged.Remove(o.File.Id);
        }
        foreach (var o in old) TryDelete(Path.GetDirectoryName(o.File.Path)!);

        var id = Guid.NewGuid();
        var folder = Path.Combine(Root, id.ToString("N"));
        Directory.CreateDirectory(folder);
        if (protect) Protect(folder);
        var copy = Path.Combine(folder, fileName);
        await using (var dst = new FileStream(copy, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            var buffer = new byte[81920];
            long total = 0;
            int n;
            while ((n = await src.ReadAsync(buffer, ct)) > 0)
            {
                total += n;
                if (total > maxBytes)
                {
                    await dst.DisposeAsync();
                    TryDelete(folder);
                    throw new ArgumentException($"The file is larger than {maxBytes / 1024 / 1024} MB.");
                }
                await dst.WriteAsync(buffer.AsMemory(0, n), ct);
            }
        }

        var (sha, size) = await HashAsync(copy, ct);
        var (outcome, threat) = await _scan(copy, ct);
        var f = new StagedFile(id, copy, fileName, sha, Signer(copy), size, outcome, threat);
        lock (_gate) _staged[id] = new Slot(f, sessionId, DateTimeOffset.UtcNow);
        return f;
    }

    private static async Task<(string Sha, long Size)> HashAsync(string path, CancellationToken ct)
    {
        await using var read = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return (Convert.ToHexString(await SHA256.HashDataAsync(read, ct)), read.Length);
    }

    /// <summary>The staged copy is still the file the server approved: not a link, and the same SHA-256.</summary>
    public async Task<bool> VerifyAsync(StagedFile f, CancellationToken ct)
    {
        try
        {
            var dir = new DirectoryInfo(Path.GetDirectoryName(f.Path)!);
            if (new DirectoryInfo(Root).Attributes.HasFlag(FileAttributes.ReparsePoint) || dir.Attributes.HasFlag(FileAttributes.ReparsePoint)
                || new FileInfo(f.Path).Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
            return (await HashAsync(f.Path, ct)).Sha == f.Sha256;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>A staged file, only for the session that staged it.</summary>
    public StagedFile? Find(Guid id, int sessionId)
    {
        lock (_gate) return _staged.TryGetValue(id, out var s) && s.Session == sessionId ? s.File : null;
    }

    private static void Protect(string folder)
    {
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        sec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        const InheritanceFlags both = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, both, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, both, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(folder).SetAccessControl(sec);
    }

    /// <summary>The signer's name for display (the server records it; trust is not decided from it).</summary>
    private static string? Signer(string file)
    {
        try
        {
#pragma warning disable SYSLIB0057 // Authenticode signer of a PE file: there is no X509CertificateLoader equivalent.
            using var cert = X509Certificate.CreateFromSignedFile(file);
#pragma warning restore SYSLIB0057
            using var c2 = new X509Certificate2(cert);
            return c2.GetNameInfo(X509NameType.SimpleName, false) is { Length: > 0 } n ? n : c2.Subject;
        }
        catch (CryptographicException) { return null; }
    }

    /// <summary>
    /// The process to exclude with the folder: the installer itself for an .exe; none for an .msi, because msiexec.exe is
    /// shared by every Windows Installer job on the PC and must never be excluded.
    /// </summary>
    public static string? ExclusionProcess(string stagedPath) =>
        stagedPath.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) ? null : stagedPath;

    private static InstallRedeemRequest Request(StagedFile f, string code, string? pin) =>
        new(code, f.FileName, f.Sha256, f.Signer, f.Size, f.Scan, f.Threat, pin);

    public async Task<InstallRedeemResponse> RedeemAsync(StagedFile f, string code, string? pin, CancellationToken ct) =>
        server() is { } s ? await s.Client.RedeemInstallAsync(s.Id, s.Secret, Request(f, code, pin), ct) : new(false, InstallReasons.Unreachable, null);

    public async Task<InstallOverrideResponse> OverrideAsync(StagedFile f, string code, CancellationToken ct) =>
        server() is { } s
            ? await s.Client.RequestOverrideAsync(s.Id, s.Secret, new InstallOverrideRequest(code, f.FileName, f.Sha256, f.Threat ?? "unknown threat"), ct)
            : new(false, InstallReasons.Unreachable);

    public async Task DoneAsync(string code, CancellationToken ct)
    {
        if (server() is { } s) await s.Client.RevokeInstallAsync(s.Id, s.Secret, new InstallRevokeRequest(code), ct);
    }

    /// <summary>
    /// Runs the staged copy as SYSTEM in the given session (an .msi through msiexec), waits up to 2 hours (then ends it),
    /// removes the exclusions (if any) and the copy and reports the result. Returns the exit code, or null if it did not finish.
    /// </summary>
    public async Task<int?> RunAsync(StagedFile f, int sessionId, string code, bool excluded, CancellationToken ct)
    {
        var folder = Path.GetDirectoryName(f.Path)!;
        var msi = f.Path.EndsWith(".msi", StringComparison.OrdinalIgnoreCase);
        var exe = msi ? Path.Combine(Environment.SystemDirectory, "msiexec.exe") : f.Path;
        var entry = new ExclusionLedger.Entry(folder, ExclusionProcess(f.Path));
        int? exit = null;
        var outcome = "failed";
        lock (_gate) _running.Add(f.Id);
        try
        {
            if (!await VerifyAsync(f, ct))
            {
                outcome = "changedAfterCheck";
                AgentLog.Write($"Technician install refused: {f.Path} changed after it was checked.");
                return null;
            }
            if (excluded)
            {
                Ledger.Add(entry.Path, entry.Process);
                await _apply(true, entry, ct);
            }
            using var p = SessionLauncher.Start(exe, msi ? $"/i \"{f.Path}\"" : "", sessionId);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(InstallLimit);
            try
            {
                exit = await p.WaitAsync(cts.Token);
                outcome = "finished";
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                p.Kill();
                outcome = "timedOut";
            }
        }
        catch (System.ComponentModel.Win32Exception) { outcome = "couldNotStart"; }
        finally
        {
            if (excluded && await _apply(false, entry, CancellationToken.None)) Ledger.Remove(entry.Path); // else retried hourly
            lock (_gate)
            {
                _running.Remove(f.Id);
                _staged.Remove(f.Id);
            }
            TryDelete(folder);
            if (server() is { } s)
                await s.Client.ReportInstallAsync(s.Id, s.Secret, new InstallResultReport(code, f.FileName, f.Sha256, exit, outcome), CancellationToken.None);
        }
        return exit;
    }

    /// <summary>
    /// Agent start and every hour: exclusions not yet removed are removed (kept in the ledger until that works), and
    /// staged copies that are neither installing nor fresh are deleted.
    /// </summary>
    public async Task CleanupAsync(bool atStart, CancellationToken ct)
    {
        if (new DirectoryInfo(Root) is not { Exists: true } root || root.Attributes.HasFlag(FileAttributes.ReparsePoint)) return;
        HashSet<string> runningFolders;
        HashSet<string> keep;
        lock (_gate)
        {
            foreach (var old in _staged.Where(kv => !_running.Contains(kv.Key) && DateTimeOffset.UtcNow - kv.Value.Created > StagedLife).Select(kv => kv.Key).ToList())
                _staged.Remove(old);
            keep = [.. _staged.Keys.Select(k => k.ToString("N"))];
            runningFolders = [.. _staged.Where(kv => _running.Contains(kv.Key)).Select(kv => Path.GetDirectoryName(kv.Value.File.Path)!)];
        }
        foreach (var e in Ledger.Pending())
        {
            if (!atStart && runningFolders.Contains(e.Path)) continue;
            if (await _apply(false, e, ct)) Ledger.Remove(e.Path);
            else AgentLog.Write($"Could not remove the Defender exclusion for {e.Path}: will retry.");
        }
        foreach (var d in Directory.GetDirectories(Root))
            if (!keep.Contains(Path.GetFileName(d))) TryDelete(d);
    }

    private static void TryDelete(string folder)
    {
        try
        {
            if (new DirectoryInfo(folder).Attributes.HasFlag(FileAttributes.ReparsePoint)) Directory.Delete(folder, recursive: false);
            else Directory.Delete(folder, true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Trace.TraceWarning($"Could not delete {folder}: {ex.Message}"); }
    }
}
