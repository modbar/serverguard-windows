using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Text.Json;
using ServerGuard.Core.Activity;

namespace ServerGuard.Agent.Activity;

/// <summary>
/// Collects user activity when the server's policy enables it: browser visits and downloads, files downloaded from the
/// internet (Zone.Identifier), recently opened files (the Windows "Recent" shortcuts) and changes in Desktop / Documents /
/// Downloads. Events queue up locally and are sent with the next report; cursors survive restarts.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ActivityCollector : IDisposable
{
    private const int MaxQueue = 20_000;
    private static readonly TimeSpan ScanInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan FirstRunLookback = TimeSpan.FromHours(24);

    private sealed class State
    {
        public Dictionary<string, DateTimeOffset> Cursors { get; set; } = [];
    }

    private readonly string _stateFile;
    private readonly State _state;
    private readonly ConcurrentQueue<ActivityEvent> _queue = new();
    private readonly List<ActivityEvent> _inFlight = [];
    private readonly ConcurrentDictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentChanges = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _reportedDownloads = new(StringComparer.OrdinalIgnoreCase);
    private ActivityPolicy _policy = ActivityPolicy.Off;
    private DateTimeOffset _lastScan = DateTimeOffset.MinValue;
    private DateTimeOffset _lastWatcherRefresh = DateTimeOffset.MinValue;
    private int _dropped;

    public ActivityCollector(string? stateFile = null)
    {
        _stateFile = stateFile ?? Path.Combine(AgentConfig.DataDirectory, "activity-state.json");
        _state = Load(_stateFile);
    }

    public ActivityPolicy Policy => _policy;

    /// <summary>Applies the policy from the server's last report response (starts/stops folder watchers).</summary>
    public void Apply(ActivityPolicy? policy)
    {
        var p = policy ?? ActivityPolicy.Off;
        if (p == _policy) return;
        AgentLog.Write($"Activity policy: web={p.Web} downloads={p.Downloads} recent={p.RecentFiles} folders={p.FolderChanges}");
        _policy = p;
        if (!p.FolderChanges) StopWatchers();
        else _lastWatcherRefresh = DateTimeOffset.MinValue;
        if (!p.Any)
        {
            _queue.Clear();
            _inFlight.Clear();
        }
    }

    /// <summary>Periodic work; cheap when nothing is due. Called before every report.</summary>
    public void Poll()
    {
        if (!_policy.Any) return;
        var now = DateTimeOffset.UtcNow;
        if (_policy.FolderChanges && now - _lastWatcherRefresh > TimeSpan.FromMinutes(10))
        {
            _lastWatcherRefresh = now;
            RefreshWatchers();
        }
        if (now - _lastScan < ScanInterval) return;
        _lastScan = now;
        var profiles = UserProfiles.List();
        foreach (var profile in profiles)
        {
            if (_policy.Web || _policy.Downloads) Safe(() => ScanBrowsers(profile));
            if (_policy.Downloads) Safe(() => ScanDownloadsFolder(profile));
            if (_policy.RecentFiles) Safe(() => ScanRecent(profile));
        }
        Save();
    }

    /// <summary>The batch to send now: events already sent but not acknowledged first, then new ones.</summary>
    public (IReadOnlyList<ActivityEvent> Events, int Dropped) NextBatch(int max = 3000)
    {
        while (_inFlight.Count < max && _queue.TryDequeue(out var e)) _inFlight.Add(e);
        return ([.. _inFlight], _dropped);
    }

    /// <summary>The server accepted the last batch.</summary>
    public void Acknowledge()
    {
        _inFlight.Clear();
        _dropped = 0;
    }

    // ---------------- browsers ----------------

    private void ScanBrowsers(UserProfile profile)
    {
        foreach (var db in BrowserHistory.Find(profile.Root))
        {
            var key = $"browser|{db.Path}";
            var since = Cursor(key);
            var (events, cursor) = BrowserHistory.Read(db, profile.User, since);
            foreach (var e in events)
            {
                if (e.Kind == ActivityKinds.Web && !_policy.Web) continue;
                if (e.Kind == ActivityKinds.Download)
                {
                    if (!_policy.Downloads) continue;
                    lock (_reportedDownloads) _reportedDownloads.Add(e.Target);
                }
                Enqueue(e);
            }
            _state.Cursors[key] = cursor;
        }
    }

    // ---------------- downloads (Mark of the Web) ----------------

    private void ScanDownloadsFolder(UserProfile profile)
    {
        var key = $"downloads|{profile.Sid}";
        var since = Cursor(key);
        var newest = since;
        foreach (var dir in Existing(profile.Root, "Downloads"))
        {
            foreach (var file in Files(dir, maxDepth: 2))
            {
                DateTimeOffset written;
                try { written = new DateTimeOffset(File.GetLastWriteTimeUtc(file), TimeSpan.Zero); }
                catch (IOException) { continue; }
                var created = new DateTimeOffset(File.GetCreationTimeUtc(file), TimeSpan.Zero);
                var at = created > written ? created : written;
                if (at <= since || FileNoise.IsNoise(file)) continue;
                if (at > newest) newest = at;
                lock (_reportedDownloads) if (_reportedDownloads.Contains(file)) continue;

                ZoneIdentifier.Info? zone = null;
                try { zone = ZoneIdentifier.Parse(File.ReadAllText(file + ":Zone.Identifier")); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException) { }
                if (zone is null || zone.ZoneId < 3) continue; // not from the internet
                long? size = null;
                try { size = new FileInfo(file).Length; } catch (IOException) { }
                Enqueue(new ActivityEvent(at, ActivityKinds.Download, profile.User, file, zone.HostUrl ?? zone.ReferrerUrl, "zone", size));
                lock (_reportedDownloads) _reportedDownloads.Add(file);
            }
        }
        _state.Cursors[key] = newest;
        lock (_reportedDownloads) if (_reportedDownloads.Count > 5000) _reportedDownloads.Clear();
    }

    // ---------------- recently opened files ----------------

    private void ScanRecent(UserProfile profile)
    {
        var recent = Path.Combine(profile.Root, @"AppData\Roaming\Microsoft\Windows\Recent");
        if (!Directory.Exists(recent)) return;
        var key = $"recent|{profile.Sid}";
        var since = Cursor(key);
        var newest = since;
        foreach (var lnk in Directory.EnumerateFiles(recent, "*.lnk"))
        {
            DateTimeOffset at;
            try { at = new DateTimeOffset(File.GetLastWriteTimeUtc(lnk), TimeSpan.Zero); }
            catch (IOException) { continue; }
            if (at <= since) continue;
            if (at > newest) newest = at;
            ShellLink.Target? target;
            try { target = ShellLink.Read(File.ReadAllBytes(lnk)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            if (target is null || target.IsDirectory) continue;
            Enqueue(new ActivityEvent(at, ActivityKinds.FileOpen, profile.User, target.Path, null, "recent"));
        }
        _state.Cursors[key] = newest;
    }

    // ---------------- changes in user folders ----------------

    private void RefreshWatchers()
    {
        var wanted = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var profile in UserProfiles.List())
        {
            foreach (var dir in Existing(profile.Root, "Desktop", "Documents", "Downloads"))
                wanted[dir] = profile.User;
            foreach (var oneDrive in SafeDirs(profile.Root).Where(d => Path.GetFileName(d).StartsWith("OneDrive", StringComparison.OrdinalIgnoreCase)))
                foreach (var dir in Existing(oneDrive, "Desktop", "Documents"))
                    wanted[dir] = profile.User;
        }
        foreach (var gone in _watchers.Keys.Where(k => !wanted.ContainsKey(k)).ToList())
            if (_watchers.TryRemove(gone, out var w)) w.Dispose();
        foreach (var (dir, user) in wanted)
        {
            if (_watchers.ContainsKey(dir)) continue;
            try
            {
                var w = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024,
                };
                w.Created += (_, e) => OnChange(user, e.FullPath, "created", null);
                w.Changed += (_, e) => OnChange(user, e.FullPath, "modified", null);
                w.Deleted += (_, e) => OnChange(user, e.FullPath, "deleted", null);
                w.Renamed += (_, e) => OnChange(user, e.FullPath, "renamed", e.OldFullPath);
                w.EnableRaisingEvents = true;
                _watchers[dir] = w;
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
            {
                AgentLog.Write($"Cannot watch {dir}: {ex.Message}");
            }
        }
    }

    private void OnChange(string user, string path, string change, string? oldPath)
    {
        // Runs on a thread-pool thread: never let an exception escape (it would kill the service).
        try
        {
            if (FileNoise.IsNoise(path) && change != "renamed") return;
            if (change is "created" or "modified" && Directory.Exists(path)) return;
            var now = DateTimeOffset.UtcNow;
            // Saving a document fires several events; report a file at most once a minute unless it was deleted/renamed.
            if (change is "created" or "modified" && _recentChanges.TryGetValue(path, out var last) && now - last < TimeSpan.FromMinutes(1)) return;
            _recentChanges[path] = now;
            if (_recentChanges.Count > 10_000) _recentChanges.Clear();
            if (change == "renamed" && FileNoise.IsNoise(path)) return;
            long? size = null;
            if (change != "deleted") { try { size = new FileInfo(path).Length; } catch (Exception) { } }
            Enqueue(new ActivityEvent(now, ActivityKinds.FileChange, user, path, oldPath is null ? change : $"{change} from {oldPath}", "watcher", size));
        }
        catch (Exception ex)
        {
            AgentLog.Write($"Folder event failed for {path}: {ex.Message}");
        }
    }

    private void StopWatchers()
    {
        foreach (var w in _watchers.Values) w.Dispose();
        _watchers.Clear();
    }

    // ---------------- helpers ----------------

    private void Enqueue(ActivityEvent e)
    {
        _queue.Enqueue(e);
        while (_queue.Count > MaxQueue && _queue.TryDequeue(out _)) Interlocked.Increment(ref _dropped);
    }

    private DateTimeOffset Cursor(string key) =>
        _state.Cursors.TryGetValue(key, out var c) ? c : DateTimeOffset.UtcNow - FirstRunLookback;

    private static IEnumerable<string> Existing(string root, params string[] names) =>
        names.Select(n => Path.Combine(root, n)).Where(Directory.Exists);

    private static string[] SafeDirs(string dir)
    {
        try { return Directory.GetDirectories(dir); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }

    private static IEnumerable<string> Files(string dir, int maxDepth)
    {
        string[] files;
        try { files = Directory.GetFiles(dir); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { yield break; }
        foreach (var f in files) yield return f;
        if (maxDepth <= 1) yield break;
        foreach (var sub in SafeDirs(dir))
            foreach (var f in Files(sub, maxDepth - 1)) yield return f;
    }

    private static void Safe(Action action)
    {
        try { action(); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AgentLog.Write($"Activity scan failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private static State Load(string file)
    {
        try { return File.Exists(file) ? JsonSerializer.Deserialize<State>(File.ReadAllText(file)) ?? new State() : new State(); }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { return new State(); }
    }

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_stateFile)!);
            var tmp = _stateFile + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(_state));
            File.Move(tmp, _stateFile, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AgentLog.Write($"Cannot save activity state: {ex.Message}"); }
    }

    public void Dispose() => StopWatchers();
}
