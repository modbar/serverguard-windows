using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Files;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Security;

/// <summary>A decoy file. State is ok, changed or missing; Last is the latest access read from the Security log.</summary>
public sealed record Canary(string Share, string SharePath, string Path, string Sha256, DateTimeOffset CreatedUtc,
    string State = "ok", DecoyAccess? Last = null);

public sealed record CanaryTrip(Canary Canary, string Change, DateTimeOffset At);

public sealed record DecoyAuditStatus(bool Share, bool FileSystem, string? Error);

/// <summary>
/// Ransomware early warning: hidden decoy files in each share root. Nobody has a reason to open them, so a change,
/// rename or deletion is treated as ransomware (watched live + verified by hash every minute), and every open is read
/// from the Security log (5145 over a share, 4663 on the server) to show who, from which IP and with which program.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class CanaryService(FileServerService files, TimeProvider clock, ILogger<CanaryService> logger) : IDisposable
{
    public const string Prefix = "!ServerGuard-canary";
    /// <summary>Audit subcategories "Detailed File Share" and "File System".</summary>
    public const string DetailedFileShareGuid = "{0CCE9244-69AE-11D9-BED3-505054503030}", FileSystemGuid = "{0CCE921D-69AE-11D9-BED3-505054503030}";
    private static readonly (string Ext, byte[] Magic)[] Kinds =
    [
        (".docx", [0x50, 0x4B, 0x03, 0x04]), (".xlsx", [0x50, 0x4B, 0x03, 0x04]), (".pdf", "%PDF-1.7\n"u8.ToArray()),
    ];

    private readonly string _file = JsonFile.PathOf("security", "canaries.json");
    private readonly Lock _gate = new();
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private long? _cursor5145, _cursor4663;

    public event Action<CanaryTrip>? Tripped;

    public IReadOnlyList<Canary> List() => JsonFile.Load<List<Canary>>(_file) ?? [];

    /// <summary>Places decoys in every non-system share (or refreshes them), turns on auditing and starts watching.</summary>
    public async Task<IReadOnlyList<Canary>> DeployAsync(CancellationToken ct = default)
    {
        StopWatching(); // our own writes must not look like ransomware
        var shares = (await files.GetSharesAsync(ct)).Where(s => !s.IsSystem && Directory.Exists(s.Path)).ToList();
        var old = List();
        var list = new List<Canary>();
        foreach (var share in shares)
            foreach (var (ext, _) in Kinds)
            {
                var path = Path.Combine(share.Path, Prefix + ext);
                var sha = await WriteAsync(path, ext, ct);
                var last = old.FirstOrDefault(c => c.Path.Equals(path, StringComparison.OrdinalIgnoreCase))?.Last;
                list.Add(new Canary(share.Name, share.Path, path, sha, clock.GetUtcNow(), "ok", last));
            }
        lock (_gate) JsonFile.Save(_file, list);
        try { await ApplyAuditAsync(ct); }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { logger.LogWarning(ex, "Decoy auditing could not be turned on"); }
        StartWatching();
        return list;
    }

    /// <summary>Writes one decoy again (new content and hash) and marks it ok.</summary>
    public async Task<Canary> RestoreAsync(string path, CancellationToken ct = default)
    {
        var c = List().FirstOrDefault(x => x.Path.Equals(path, StringComparison.OrdinalIgnoreCase)) ?? throw new KeyNotFoundException("Decoy not found.");
        StopWatching();
        var ext = Path.GetExtension(c.Path);
        var sha = await WriteAsync(c.Path, ext, ct);
        var restored = c with { Sha256 = sha, CreatedUtc = clock.GetUtcNow(), State = "ok" };
        Update(c.Path, _ => restored);
        try { SetAuditRule(c.Path); }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PrivilegeNotHeldException or IOException) { logger.LogWarning(ex, "Audit rule on {Path} failed", c.Path); }
        StartWatching();
        return restored;
    }

    public void Remove()
    {
        StopWatching();
        foreach (var c in List())
        {
            try
            {
                if (File.Exists(c.Path)) { File.SetAttributes(c.Path, FileAttributes.Normal); File.Delete(c.Path); }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { logger.LogWarning(ex, "Could not delete canary {Path}", c.Path); }
        }
        lock (_gate) JsonFile.Save(_file, new List<Canary>());
    }

    /// <summary>Remembers the latest access of a decoy.</summary>
    public void RecordAccess(DecoyAccess a) => Update(a.Path, c => c with { Last = a });

    private static async Task<string> WriteAsync(string path, string ext, CancellationToken ct)
    {
        var magic = Kinds.First(k => k.Ext.Equals(ext, StringComparison.OrdinalIgnoreCase)).Magic;
        if (File.Exists(path)) File.SetAttributes(path, FileAttributes.Normal);
        var content = magic.Concat(RandomNumberGenerator.GetBytes(4096)).ToArray();
        await File.WriteAllBytesAsync(path, content, ct);
        File.SetAttributes(path, FileAttributes.Hidden | FileAttributes.ReadOnly);
        return Convert.ToHexString(SHA256.HashData(content));
    }

    private void Update(string path, Func<Canary, Canary> change)
    {
        lock (_gate)
        {
            var list = List().ToList();
            var i = list.FindIndex(c => c.Path.Equals(path, StringComparison.OrdinalIgnoreCase));
            if (i < 0) return;
            list[i] = change(list[i]);
            JsonFile.Save(_file, list);
        }
    }

    // ---------------- watching (changes) ----------------

    public void StartWatching()
    {
        StopWatching();
        lock (_watchers)
            foreach (var root in List().Select(c => c.SharePath).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!Directory.Exists(root)) continue;
                var w = new FileSystemWatcher(root, Prefix + ".*")
                {
                    IncludeSubdirectories = false,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.Attributes,
                    InternalBufferSize = 64 * 1024,
                };
                w.Changed += (_, e) => Check(e.FullPath, "modified");
                w.Deleted += (_, e) => Check(e.FullPath, "deleted");
                w.Renamed += (_, e) => Check(e.OldFullPath, $"renamed to {Path.GetFileName(e.FullPath)}");
                w.EnableRaisingEvents = true;
                _watchers[root] = w;
            }
    }

    private void StopWatching()
    {
        lock (_watchers)
        {
            foreach (var w in _watchers.Values) w.Dispose();
            _watchers.Clear();
        }
    }

    /// <summary>Hash check of every decoy (catches changes missed while the watcher was not running).</summary>
    public void Verify()
    {
        foreach (var c in List()) Check(c.Path, null);
    }

    /// <summary>Works out the decoy's state from disk and fires only when it moves away from ok (one alert, not one every few minutes).</summary>
    private void Check(string path, string? change)
    {
        var canary = List().FirstOrDefault(c => c.Path.Equals(path, StringComparison.OrdinalIgnoreCase));
        if (canary is null) return;
        string state;
        if (!File.Exists(path)) state = "missing";
        else if (Hash(path) is { } h) state = h == canary.Sha256 ? "ok" : "changed"; // an attribute-only change keeps the same content
        else return; // locked right now: check again next time
        if (state == canary.State) return;
        Update(path, c => c with { State = state });
        if (state == "ok") return;
        var why = change is { } ch && ch != "modified" ? ch : state == "missing" ? "deleted" : "modified";
        logger.LogCritical("Ransomware canary {Path} was {Change}", canary.Path, why);
        Tripped?.Invoke(new CanaryTrip(canary with { State = state }, why, clock.GetUtcNow()));
    }

    private static string? Hash(string path)
    {
        try
        {
            using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexString(SHA256.HashData(s));
        }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    // ---------------- auditing (who opened it) ----------------

    /// <summary>Turns on success auditing of share access (5145) and file access (4663), and audits every decoy for Everyone.</summary>
    public async Task<string> ApplyAuditAsync(CancellationToken ct = default)
    {
        var log = new StringBuilder();
        log.AppendLine(await AuditPolAsync(["/set", $"/subcategory:{DetailedFileShareGuid}", "/success:enable"], ct));
        log.AppendLine(await AuditPolAsync(["/set", $"/subcategory:{FileSystemGuid}", "/success:enable"], ct));
        var failed = 0;
        foreach (var c in List().Where(c => File.Exists(c.Path)))
        {
            try { SetAuditRule(c.Path); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or PrivilegeNotHeldException or IOException)
            {
                failed++;
                logger.LogWarning(ex, "Audit rule on {Path} failed", c.Path);
            }
        }
        if (failed > 0) log.AppendLine($"{failed} decoy file(s) could not be audited (run as administrator / SYSTEM).");
        return log.ToString().Trim();
    }

    private static void SetAuditRule(string path)
    {
        var info = new FileInfo(path);
        var sec = info.GetAccessControl(AccessControlSections.Audit);
        var rights = FileSystemRights.ReadData | FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete;
        sec.SetAuditRule(new FileSystemAuditRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), rights, AuditFlags.Success));
        info.SetAccessControl(sec);
    }

    public DecoyAuditStatus AuditStatus()
    {
        try
        {
            var psi = new ProcessStartInfo("auditpol.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in new[] { "/get", $"/subcategory:{DetailedFileShareGuid},{FileSystemGuid}", "/r" }) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(10_000);
            if (p.ExitCode != 0) return new(false, false, output.Trim() is { Length: > 0 } o ? o : "auditpol failed (run as administrator / SYSTEM).");
            bool On(string guid) => output.Split('\n').FirstOrDefault(l => l.Contains(guid, StringComparison.OrdinalIgnoreCase)) is { } line
                && line.Contains("Success", StringComparison.OrdinalIgnoreCase);
            return new(On(DetailedFileShareGuid), On(FileSystemGuid), null);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { return new(false, false, ex.Message); }
    }

    private async Task<string> AuditPolAsync(string[] args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo("auditpol.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var output = await p.StandardOutput.ReadToEndAsync(ct) + await p.StandardError.ReadToEndAsync(ct);
        await p.WaitForExitAsync(ct);
        if (p.ExitCode != 0)
        {
            logger.LogWarning("auditpol failed ({Code}): {Output}", p.ExitCode, output);
            throw new InvalidOperationException($"auditpol failed: {output.Trim()}");
        }
        return output.Trim();
    }

    /// <summary>New accesses to the decoys since the last call (first call: the last 10 minutes), bursts folded into one.</summary>
    public IReadOnlyList<DecoyAccess> ReadEvents()
    {
        var decoys = List();
        if (decoys.Count == 0) return [];
        var paths = new HashSet<string>(decoys.Select(c => c.Path), StringComparer.OrdinalIgnoreCase);
        var own = Environment.ProcessPath ?? "";
        var names = string.Join(" or ", Kinds.Select(k => $"Data[@Name='RelativeTargetName']='{Prefix}{k.Ext}'"));
        var objects = string.Join(" or ", paths.Select(p => $"Data[@Name='ObjectName']='{p.Replace("'", "&apos;")}'"));
        var found = new List<DecoyAccess>();
        found.AddRange(Read(5145, ref _cursor5145, names, (xml, t) => DecoyEvents.Parse5145(xml, t, paths)));
        found.AddRange(Read(4663, ref _cursor4663, objects, (xml, t) => DecoyEvents.Parse4663(xml, t, paths, own)));
        return DecoyEvents.Merge(found, TimeSpan.FromSeconds(10));
    }

    private static List<DecoyAccess> Read(int id, ref long? cursor, string dataFilter, Func<string, DateTime?, DecoyAccess?> parse)
    {
        var result = new List<DecoyAccess>();
        var position = cursor is { } c ? $"EventRecordID>{c}" : "TimeCreated[timediff(@SystemTime) <= 600000]";
        var query = $"*[System[EventID={id} and {position}]] and *[EventData[{dataFilter}]]";
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, query));
        long last = cursor ?? 0;
        for (var rec = reader.ReadEvent(); rec is not null && result.Count < 5000; rec = reader.ReadEvent())
            using (rec)
            {
                if (rec.RecordId is { } rid && rid > last) last = rid;
                if (parse(rec.ToXml(), rec.TimeCreated) is { } a) result.Add(a);
            }
        cursor = last > 0 ? last : cursor ?? LatestRecordId();
        return result;
    }

    private static long LatestRecordId()
    {
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName) { ReverseDirection = true });
        using var rec = reader.ReadEvent();
        return rec?.RecordId ?? 0;
    }

    public void Dispose() => StopWatching();
}
