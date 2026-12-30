using System.Security.Cryptography;
using System.Text;
using ServerGuard.Agent.Backup;
using ServerGuard.Agent.ResetJoin;
using ServerGuard.Core.Backup;

namespace ServerGuard.Core.Tests;

/// <summary>The agent's nightly backup and its restores, through fakes (no shadow copy or ACL on the developer's PC).</summary>
public sealed class BranchBackupRunnerTests
{
    private const string Sid = "S-1-5-21-1000-2000-3000-1104";
    private static readonly byte[] Key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    private static readonly DateTimeOffset Now = new(2026, 12, 30, 23, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Old = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    private static BackupPlan Plan(long maxFile = 2L << 30) => new(Guid.NewGuid(), Convert.ToBase64String(Key),
        new BackupStoreRef(BackupStoreKinds.Dp, "https://192.168.20.11:8531/sg-dp/backup/x/", "t", "THUMB"), new(22, 0), new(6, 0), 30, maxFile,
        [".iso", ".vhd", ".vhdx", ".tmp", ".ost"], 0);

    private static UserProfile Ali(string? documents = null) => new("ali", Sid, new Dictionary<string, string>
    {
        ["Desktop"] = @"C:\Users\ali\Desktop", ["Documents"] = documents ?? @"C:\Users\ali\Documents", ["Downloads"] = @"C:\Users\ali\Downloads",
    });

    private sealed class Files : IBackupFiles
    {
        public List<UserProfile> Profiles { get; } = [];
        public Dictionary<string, (byte[] Data, DateTimeOffset Mtime)> All { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Locked { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> Enumerated { get; } = [];
        public List<string> Read { get; } = [];
        public List<string>? Shadowed { get; private set; }
        public bool Power { get; set; } = true;

        public void Add(string path, string text, DateTimeOffset? mtime = null) => All[path] = (Encoding.UTF8.GetBytes(text), mtime ?? Old);

        public Task<IReadOnlyList<UserProfile>> ProfilesAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<UserProfile>>(Profiles);

        public Task<IBackupShadow> OpenShadowAsync(IReadOnlyList<string> volumes, CancellationToken ct)
        {
            Shadowed = [.. volumes];
            return Task.FromResult<IBackupShadow>(new Shadow());
        }

        public IEnumerable<(string RelPath, long Size, DateTimeOffset MtimeUtc)> EnumerateFiles(string folder)
        {
            Enumerated.Add(folder);
            var shadowRoot = folder;
            var live = folder.Replace(@"\\?\SHADOW\", "", StringComparison.Ordinal);
            foreach (var (p, f) in All)
                if (p.StartsWith(live + @"\", StringComparison.OrdinalIgnoreCase))
                    yield return (p[(live.Length + 1)..], f.Data.Length, f.Mtime);
            _ = shadowRoot;
        }

        public Stream OpenRead(string path)
        {
            var live = path.Replace(@"\\?\SHADOW\", "", StringComparison.Ordinal);
            Read.Add(live);
            if (Locked.Contains(live)) throw new IOException("The process cannot access the file because it is being used by another process.");
            return new MemoryStream(All[live].Data);
        }

        public bool PowerOk() => Power;

        private sealed class Shadow : IBackupShadow
        {
            public string Map(string path) => @"\\?\SHADOW\" + path;
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class Store : IBackupStoreClient
    {
        public Dictionary<string, byte[]> Blobs { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<SnapshotEnvelope> Snapshots { get; } = [];
        public List<string> Puts { get; } = [];
        public bool Full { get; set; }
        public List<string> Calls { get; } = [];

        public Task<bool> HasBlobAsync(string id, CancellationToken ct) => Task.FromResult(Blobs.ContainsKey(id));

        public async Task PutBlobAsync(string id, long length, Func<Stream, CancellationToken, Task> write, CancellationToken ct)
        {
            if (Full) throw new BackupStoreFullException("The distribution point is full.");
            using var ms = new MemoryStream();
            await write(ms, ct);
            Assert.Equal(length, ms.Length);
            Blobs[id] = ms.ToArray();
            Puts.Add(id);
            Calls.Add("blob");
        }

        public Task PutSnapshotAsync(SnapshotEnvelope envelope, CancellationToken ct)
        {
            Snapshots.Add(envelope);
            Calls.Add("snapshot");
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<(Guid Id, DateTimeOffset Received)>> ListSnapshotsAsync(CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<(Guid, DateTimeOffset)>>([.. Snapshots.Select(s => (s.Id, Now))]);

        public Task<SnapshotEnvelope?> GetSnapshotAsync(Guid id, CancellationToken ct) => Task.FromResult(Snapshots.FirstOrDefault(s => s.Id == id));

        public Task<Stream> GetBlobAsync(string id, CancellationToken ct) => Task.FromResult<Stream>(new MemoryStream(Blobs[id]));
    }

    private sealed class Target : IRestoreTarget
    {
        public Dictionary<string, byte[]> Written { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Existing { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<(string Path, string Sid)> Secured { get; } = [];

        public bool Exists(string path) => Existing.Contains(path) || Written.ContainsKey(path);

        public async Task CreateAsync(string path, DateTimeOffset mtimeUtc, Func<Stream, CancellationToken, Task> write, CancellationToken ct)
        {
            using var ms = new MemoryStream();
            await write(ms, ct); // a throw: nothing kept
            Written[path] = ms.ToArray();
        }

        public Task SecureUserFolderAsync(string path, string sid, CancellationToken ct)
        {
            Secured.Add((path, sid));
            return Task.CompletedTask;
        }
    }

    private static Task<BackupDoneReport> Run(BackupPlan plan, Files f, Store s, BackupSnapshot? last = null) =>
        BranchBackupRunner.RunAsync(plan, last, f, s, "BR1-PC-002", Now, default);

    private static BackupSnapshot Opened(Store s) => BranchBackupFormat.OpenSnapshot(s.Snapshots.Last(), Key);

    [Fact]
    public async Task Run_SkipsUncFolders()
    {
        var f = new Files();
        f.Profiles.Add(Ali(documents: @"\\fs01\home$\ali\Documents"));
        f.Add(@"C:\Users\ali\Desktop\a.txt", "a");
        var s = new Store();
        var r = await Run(Plan(), f, s);
        Assert.Null(r.Error);
        Assert.DoesNotContain(f.Enumerated, e => e.Contains("fs01", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(f.Shadowed!, v => v.StartsWith(@"\\", StringComparison.Ordinal));
        Assert.Equal(1, r.Files);
    }

    [Fact]
    public async Task Run_FolderOnD_ShadowsBothVolumes()
    {
        var f = new Files();
        f.Profiles.Add(Ali(documents: @"D:\Data\ali\Documents"));
        f.Add(@"D:\Data\ali\Documents\report.docx", "report");
        await Run(Plan(), f, new Store());
        Assert.Equal([@"C:\", @"D:\"], f.Shadowed!.Order(StringComparer.OrdinalIgnoreCase));
        Assert.Contains(@"D:\Data\ali\Documents\report.docx", f.Read);
    }

    [Fact]
    public async Task Run_SystemProfiles_NotBackedUp()
    {
        var f = new Files();
        f.Profiles.Add(new UserProfile("systemprofile", "S-1-5-18", new Dictionary<string, string> { ["Desktop"] = @"C:\Windows\system32\config\systemprofile\Desktop" }));
        f.Add(@"C:\Windows\system32\config\systemprofile\Desktop\x.txt", "x");
        var r = await Run(Plan(), f, new Store());
        Assert.Equal(0, r.Files);
        Assert.Empty(f.Enumerated);
    }

    [Fact]
    public async Task Run_SkipsBigAndExtensions_CountsSkipped()
    {
        var f = new Files();
        f.Profiles.Add(Ali());
        f.Add(@"C:\Users\ali\Downloads\win.iso", "iso");
        f.Add(@"C:\Users\ali\Documents\big.bin", new string('x', 100));
        f.Add(@"C:\Users\ali\Documents\ok.txt", "ok");
        var r = await Run(Plan(maxFile: 50), f, new Store());
        Assert.Equal(1, r.Files);
        Assert.Equal(2, r.Skipped);
        Assert.DoesNotContain(@"C:\Users\ali\Downloads\win.iso", f.Read);
    }

    [Fact]
    public async Task Run_UnchangedFile_NotRead()
    {
        var f = new Files();
        f.Profiles.Add(Ali());
        f.Add(@"C:\Users\ali\Documents\a.txt", "alpha");
        var plan = Plan();
        var s = new Store();
        await Run(plan, f, s);
        f.Read.Clear();
        var r = await Run(plan, f, s, Opened(s));
        Assert.Empty(f.Read);
        Assert.Equal(1, r.Files);
        Assert.Equal(0, r.NewBytes);
        Assert.Equal(Opened(s).Items.Single().BlobId, BranchBackupFormat.OpenSnapshot(s.Snapshots[0], Key).Items.Single().BlobId);
    }

    [Fact]
    public async Task Run_BlobExists_NotSent()
    {
        var f = new Files();
        f.Profiles.Add(Ali());
        f.Add(@"C:\Users\ali\Documents\a.txt", "alpha");
        f.Add(@"C:\Users\ali\Desktop\copy of a.txt", "alpha"); // same content: one blob
        var s = new Store();
        var r = await Run(Plan(), f, s);
        Assert.Single(s.Puts);
        Assert.Equal(2, r.Files);
        // A run cut short and started again: what is stored is not sent again.
        s.Puts.Clear();
        s.Snapshots.Clear();
        await Run(Plan() with { SetId = Guid.NewGuid() }, f, s);
        Assert.Empty(s.Puts);
    }

    [Fact]
    public async Task Run_NewFile_EncryptedAndSent()
    {
        var f = new Files();
        f.Profiles.Add(Ali());
        f.Add(@"C:\Users\ali\Documents\secret.txt", "the quarterly numbers");
        var s = new Store();
        var r = await Run(Plan(), f, s);
        var (id, cipher) = s.Blobs.Single();
        Assert.DoesNotContain("quarterly", Encoding.UTF8.GetString(cipher));
        var sha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("the quarterly numbers"))).ToLowerInvariant();
        Assert.Equal(BranchBackupFormat.BlobId(Key, sha), id);
        using var plain = new MemoryStream();
        await BranchBackupFormat.DecryptAsync(new MemoryStream(cipher), plain, Key, id, default);
        Assert.Equal("the quarterly numbers", Encoding.UTF8.GetString(plain.ToArray()));
        Assert.Equal(21, r.NewBytes);
        Assert.DoesNotContain("secret", s.Snapshots.Single().Payload);
    }

    [Fact]
    public async Task Run_LockedFile_Skipped_NotFailed()
    {
        var f = new Files();
        f.Profiles.Add(Ali());
        f.Add(@"C:\Users\ali\Documents\a.txt", "a");
        f.Add(@"C:\Users\ali\Documents\locked.pst", "b");
        f.Locked.Add(@"C:\Users\ali\Documents\locked.pst");
        var r = await Run(Plan(), f, new Store());
        Assert.Null(r.Error);
        Assert.Equal(1, r.Files);
        Assert.Equal(1, r.Skipped);
    }

    [Fact]
    public async Task Run_StoreFull_ReportsFull_NoSnapshot()
    {
        var f = new Files();
        f.Profiles.Add(Ali());
        f.Add(@"C:\Users\ali\Documents\a.txt", "a");
        var s = new Store { Full = true };
        var r = await Run(Plan(), f, s);
        Assert.True(r.Full);
        Assert.Null(r.SnapshotId);
        Assert.Contains("full", r.Error);
        Assert.Empty(s.Snapshots);
    }

    [Fact]
    public async Task Run_WritesSnapshot_LastStep()
    {
        var f = new Files();
        f.Profiles.Add(Ali());
        f.Add(@"C:\Users\ali\Documents\a.txt", "a");
        f.Add(@"C:\Users\ali\Documents\sub\b.txt", "b");
        var s = new Store();
        var r = await Run(Plan(), f, s);
        Assert.Equal("snapshot", s.Calls.Last());
        Assert.Equal(1, s.Calls.Count(c => c == "snapshot"));
        var snap = Opened(s);
        Assert.Equal(r.SnapshotId, snap.Id);
        Assert.Equal("BR1-PC-002", snap.Machine);
        Assert.Contains(snap.Items, i => i is { User: "ali", Folder: "Documents", Path: @"sub\b.txt", Sid: Sid });
    }

    [Fact]
    public async Task Run_OnBattery_Waits()
    {
        var f = new Files { Power = false };
        f.Profiles.Add(Ali());
        var r = await Run(Plan(), f, new Store());
        Assert.Null(r.SnapshotId);
        Assert.Contains("battery", r.Error);
    }

    [Fact]
    public void Due_WindowAcrossMidnight()
    {
        var p = Plan() with { StartMinute = 30 };
        Assert.False(BranchBackupRunner.Due(p, new DateTimeOffset(2026, 12, 30, 22, 10, 0, TimeSpan.Zero), null));
        Assert.True(BranchBackupRunner.Due(p, new DateTimeOffset(2026, 12, 30, 22, 31, 0, TimeSpan.Zero), null));
        // After midnight it is still the night of the 30th.
        Assert.True(BranchBackupRunner.Due(p, new DateTimeOffset(2026, 12, 31, 3, 0, 0, TimeSpan.Zero), null));
        Assert.False(BranchBackupRunner.Due(p, new DateTimeOffset(2026, 12, 31, 3, 0, 0, TimeSpan.Zero), new DateOnly(2026, 12, 30)));
        Assert.False(BranchBackupRunner.Due(p, new DateTimeOffset(2026, 12, 31, 7, 0, 0, TimeSpan.Zero), null));
        Assert.Equal(new DateOnly(2026, 12, 30), BranchBackupRunner.NightOf(p, new DateTimeOffset(2026, 12, 31, 3, 0, 0, TimeSpan.Zero)));
    }

    [Fact]
    public void Due_OncePerNight()
    {
        var p = Plan() with { StartMinute = 0 };
        var t = new DateTimeOffset(2026, 12, 30, 23, 0, 0, TimeSpan.Zero);
        Assert.True(BranchBackupRunner.Due(p, t, new DateOnly(2026, 12, 29)));
        Assert.False(BranchBackupRunner.Due(p, t, new DateOnly(2026, 12, 30)));
        Assert.True(BranchBackupRunner.Due(p, t.AddDays(1), new DateOnly(2026, 12, 30)));
    }

    // ---------------- restore ----------------

    private static async Task<(Store Store, BackupSnapshot Snap)> Backed(params (string User, string Path, string Text)[] files)
    {
        var f = new Files();
        foreach (var u in files.Select(x => x.User).Distinct())
            f.Profiles.Add(new UserProfile(u, Sid + u.Length, new Dictionary<string, string> { ["Documents"] = $@"C:\Users\{u}\Documents" }));
        foreach (var (u, p, t) in files) f.Add($@"C:\Users\{u}\Documents\{p}", t);
        var s = new Store();
        await Run(Plan(), f, s);
        return (s, Opened(s));
    }

    private static RestoreAccess Access => new(Convert.ToBase64String(Key), new BackupStoreRef(BackupStoreKinds.Dp, "u", "t", "THUMB"), 0);

    [Fact]
    public void Restore_ExistingFile_GetsNewName()
    {
        HashSet<string> taken = new(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\Restored-2026-12-30\ali\Documents\report.docx", @"C:\Restored-2026-12-30\ali\Documents\report (2).docx",
        };
        Assert.Equal(@"C:\Restored-2026-12-30\ali\Documents\report (3).docx",
            BackupRestoreRunner.TargetPath(Now, "ali", "Documents", "report.docx", taken.Contains));
        Assert.Equal(@"C:\Restored-2026-12-30\ali\Documents\sub\new.txt", BackupRestoreRunner.TargetPath(Now, "ali", "Documents", @"sub\new.txt", taken.Contains));
        Assert.Equal(@"C:\Restored-2026-12-30\ali\Documents\noext (2)",
            BackupRestoreRunner.TargetPath(Now, "ali", "Documents", "noext", p => p.EndsWith(@"\noext", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Restore_NeverOverwrites()
    {
        var (s, snap) = await Backed(("ali", "a.txt", "new"));
        var t = new Target();
        t.Existing.Add(@"C:\Restored-2026-12-30\ali\Documents\a.txt");
        var (ok, _) = await BackupRestoreRunner.RunAsync(new BackupRestoreOrder(Guid.NewGuid(), snap.Id, null), Access, t, s, Now, default);
        Assert.True(ok);
        Assert.Equal("new", Encoding.UTF8.GetString(t.Written[@"C:\Restored-2026-12-30\ali\Documents\a (2).txt"]));
        Assert.DoesNotContain(@"C:\Restored-2026-12-30\ali\Documents\a.txt", t.Written.Keys);
    }

    [Fact]
    public async Task Restore_OneUser_Only()
    {
        var (s, snap) = await Backed(("ali", "a.txt", "a"), ("mona", "m.txt", "m"));
        var t = new Target();
        var (ok, summary) = await BackupRestoreRunner.RunAsync(new BackupRestoreOrder(Guid.NewGuid(), snap.Id, "mona"), Access, t, s, Now, default);
        Assert.True(ok);
        Assert.Equal([@"C:\Restored-2026-12-30\mona\Documents\m.txt"], t.Written.Keys);
        Assert.Contains("1 file", summary);
    }

    [Fact]
    public async Task Restore_SecuresEachUserFolder()
    {
        var (s, snap) = await Backed(("ali", "a.txt", "a"), ("ali", "b.txt", "b"), ("mona", "m.txt", "m"));
        var t = new Target();
        await BackupRestoreRunner.RunAsync(new BackupRestoreOrder(Guid.NewGuid(), snap.Id, null), Access, t, s, Now, default);
        Assert.Equal([(@"C:\Restored-2026-12-30\ali", Sid + 3), (@"C:\Restored-2026-12-30\mona", Sid + 4)], t.Secured.OrderBy(x => x.Path));
    }

    [Fact]
    public async Task Restore_TamperedBlob_CountsFailed_GoesOn()
    {
        var (s, snap) = await Backed(("ali", "a.txt", "aaa"), ("ali", "b.txt", "bbb"));
        var bad = snap.Items.Single(i => i.Path == "a.txt").BlobId;
        s.Blobs[bad][^1] ^= 0xFF;
        var t = new Target();
        var (ok, summary) = await BackupRestoreRunner.RunAsync(new BackupRestoreOrder(Guid.NewGuid(), snap.Id, null), Access, t, s, Now, default);
        Assert.False(ok);
        Assert.Contains("1 failed", summary);
        Assert.Equal([@"C:\Restored-2026-12-30\ali\Documents\b.txt"], t.Written.Keys);
    }

    [Fact]
    public async Task Restore_PathEscape_Refused()
    {
        var snap = new BackupSnapshot(Guid.NewGuid(), Now, "BR1-PC-002",
            [new BackupItem("ali", Sid, "Documents", @"..\..\Windows\evil.dll", 1, Old, new string('a', 64)),
             new BackupItem(@"..\x", Sid, "Documents", "a.txt", 1, Old, new string('a', 64)),
             new BackupItem("ali", Sid, "Documents", @"C:\evil.txt", 1, Old, new string('a', 64))]);
        var s = new Store();
        s.Snapshots.Add(BranchBackupFormat.SealSnapshot(snap, Key));
        var t = new Target();
        var (ok, summary) = await BackupRestoreRunner.RunAsync(new BackupRestoreOrder(Guid.NewGuid(), snap.Id, null), Access, t, s, Now, default);
        Assert.False(ok);
        Assert.Empty(t.Written);
        Assert.Contains("3 failed", summary);
    }
}
