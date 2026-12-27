using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Backup;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Files;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
public class RansomRecoveryTests : IDisposable
{
    private static readonly byte[] Key = RandomNumberGenerator.GetBytes(32);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-ransom-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 12, 27, 12, 0, 0, TimeSpan.Zero));

    public RansomRecoveryTests()
    {
        System.IO.Directory.CreateDirectory(_dir);
        JsonFile.DataDirectory = Path.Combine(_dir, "data");
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static readonly DateTimeOffset T = new(2026, 12, 27, 11, 45, 0, TimeSpan.Zero);
    private static ArchiveEntry E(string path, long size, DateTimeOffset modified) => new(path, size, "00", modified);

    [Fact]
    public void Prefix_is_the_folder_or_a_backed_up_parent()
    {
        string[] paths = ["files/D__Shares/Finance/a.xlsx", "files/D__Shares/HR/b.docx", "config/x.json"];
        Assert.Equal("files/D__Shares/Finance/", RecoveryScan.Prefix(paths, @"D:\Shares\Finance"));
        Assert.Equal("files/D__Shares/", RecoveryScan.Prefix(paths, @"D:\Shares\"));
        Assert.Equal("files/D__Finance/", RecoveryScan.Prefix(["files/D__Finance/q.txt"], @"d:\finance"), ignoreCase: true);
        Assert.Null(RecoveryScan.Prefix(paths, @"D:\Shares\Sales"));
        Assert.Null(RecoveryScan.Prefix(paths, @"E:\Shares\Finance"));
        // Two folders can share one label (D:\Shares\Finance and D:\Shares_Finance): the job's real folders decide.
        string[] other = ["files/D__Shares_Finance/a.xlsx"];
        Assert.Equal("files/D__Shares_Finance/", RecoveryScan.Prefix(other, @"D:\Shares_Finance", [@"D:\Shares_Finance"]));
        Assert.Null(RecoveryScan.Prefix(other, @"D:\Shares\Finance", [@"D:\Shares_Finance"]));
    }

    [Fact]
    public void Compare_finds_changed_missing_and_new_since_the_attack()
    {
        var old = T.AddDays(-1);
        var entries = new[]
        {
            E("files/D__Shares/Finance/ok.xlsx", 10, old),
            E("files/D__Shares/Finance/enc.xlsx", 10, old),
            E("files/D__Shares/Finance/sub/gone.docx", 5, old),
            E("files/D__Shares/Finance/before.txt", 3, old),
            E("files/D__Shares/HR/other.txt", 3, old),
        };
        var live = new[]
        {
            new LiveFile("ok.xlsx", 10, old),                    // untouched
            new LiveFile("enc.xlsx", 4096, T.AddMinutes(20)),    // encrypted after the attack started
            new LiveFile("before.txt", 9, T.AddMinutes(-5)),     // edited before: kept
            new LiveFile("README_DECRYPT.txt", 900, T.AddMinutes(21)),
            new LiveFile("work-from-yesterday.docx", 50, T.AddHours(-3)), // new since the backup, before the attack: kept
        };
        var plan = RecoveryScan.Compare(entries, "files/D__Shares/Finance/", live, T);
        Assert.Equal([("files/D__Shares/Finance/enc.xlsx", "enc.xlsx")], plan.Changed);
        Assert.Equal([("files/D__Shares/Finance/sub/gone.docx", @"sub\gone.docx")], plan.Missing);
        Assert.Equal(["README_DECRYPT.txt"], plan.New);
    }

    [Fact]
    public void Cases_merge_by_device_or_folder_within_a_day()
    {
        var cases = new RansomCases(_clock);
        var (a, created) = cases.Add(new RansomSignal(null, null, [], null, T.AddMinutes(5), "decoy", [@"D:\Shares\Finance\"]));
        Assert.True(created);
        // The same folder, no device yet: same case. Then Defender names the device.
        var (b, again) = cases.Add(new RansomSignal(null, null, ["10.147.17.20"], "ali", T, "decoy", [@"d:\shares\finance"]));
        Assert.False(again);
        Assert.Equal(a.Id, b.Id);
        Assert.Equal(T, b.StartedUtc);
        Assert.Equal([@"D:\Shares\Finance"], b.Folders);
        var agent = Guid.NewGuid();
        var (c, _) = cases.Add(new RansomSignal("PC01", agent, ["10.147.17.20"], null, T.AddMinutes(1), "defender", [@"D:\Shares\HR"]));
        Assert.Equal(a.Id, c.Id);
        Assert.Equal("PC01", c.Device);
        Assert.Equal(["decoy", "defender"], c.Sources);
        Assert.Equal(2, c.Folders.Count);

        // Another device is another case; a day later or after closing, a new one.
        Assert.NotEqual(a.Id, cases.Add(new RansomSignal("PC02", null, [], null, T, "defender", [])).Case.Id);
        cases.Close(a.Id, "mod");
        Assert.NotEqual(a.Id, cases.Add(new RansomSignal("PC01", agent, [], null, T, "defender", [])).Case.Id);
        Assert.False(cases.Get(a.Id)!.Open);
    }

    private async Task<string> BackupAsync(string folder, string archivePath)
    {
        await using var fs = File.Create(archivePath);
        await using var w = new ArchiveWriter(fs, Key, new ArchiveHeader(1, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "Nightly", "DC01", T.AddHours(-2), "test"));
        foreach (var f in System.IO.Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
            await w.AddFileAsync(f, "files/" + BackupEngine.FolderLabel(folder) + "/" + Path.GetRelativePath(folder, f).Replace('\\', '/'));
        await w.CompleteAsync();
        return archivePath;
    }

    [Fact]
    public async Task Extract_selected_writes_only_the_chosen_files_to_their_paths()
    {
        var src = Path.Combine(_dir, "src");
        System.IO.Directory.CreateDirectory(src);
        await File.WriteAllTextAsync(Path.Combine(src, "a.txt"), "A");
        await File.WriteAllTextAsync(Path.Combine(src, "b.txt"), "B");
        var archive = await BackupAsync(src, Path.Combine(_dir, "x.sgbak"));
        var label = "files/" + BackupEngine.FolderLabel(src) + "/";
        var target = Path.Combine(_dir, "elsewhere", "deep", "a-again.txt");
        await using var s = File.OpenRead(archive);
        var r = await SgArchive.ExtractSelectedAsync(s, Key, new Dictionary<string, string> { [label + "a.txt"] = target });
        Assert.Equal(1, r.FilesRestored);
        Assert.Equal("A", await File.ReadAllTextAsync(target));
        Assert.False(File.Exists(Path.Combine(_dir, "elsewhere", "deep", "b.txt")));
    }

    private sealed class Archives(params (string Path, DateTimeOffset Created)[] list) : IRecoveryArchives
    {
        public Archives(string path) : this((path, T.AddHours(-2))) { }
        public IReadOnlyList<string>? JobFolders { get; init; }
        public Func<Task>? DuringExtract { get; init; }
        public bool Broken { get; init; }
        public IReadOnlyList<ArchiveInfo> List() => list.Select(a =>
            new ArchiveInfo(a.Path, Path.GetFileName(a.Path), Path.GetDirectoryName(a.Path)!, 1, Guid.Empty, Guid.Empty, Guid.Empty, "Nightly", "DC01", a.Created, true, null)).ToList();
        public IReadOnlyList<string>? Folders(ArchiveInfo a) => JobFolders;
        public ArchiveManifest Manifest(string p) { using var s = File.OpenRead(p); return SgArchive.ReadManifest(s, Key); }
        public async Task<RestoreResult> ExtractAsync(string p, IReadOnlyDictionary<string, string> targets, CancellationToken ct)
        {
            if (Broken) throw new ArchiveCorruptException("Chunk 3 is damaged.");
            RestoreResult r;
            await using (var s = File.OpenRead(p)) r = await SgArchive.ExtractSelectedAsync(s, Key, targets, ct);
            if (DuringExtract is not null) await DuringExtract();
            return r;
        }
    }

    private sealed class Shares : IRecoveryShares
    {
        public List<string> Disconnected { get; } = [];
        public List<OpenFileInfo> Open { get; } = [];
        public List<ShareInfo> List { get; } = [];
        public Task<IReadOnlyList<OpenFileInfo>> OpenFilesAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<OpenFileInfo>>(Open);
        public Task<IReadOnlyList<ShareInfo>> SharesAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<ShareInfo>>(List);
        public Task DisconnectAsync(string computer, CancellationToken ct) { Disconnected.Add(computer); return Task.CompletedTask; }
    }

    [Fact]
    public async Task Restore_in_place_quarantines_what_it_replaces_and_keeps_untouched_files()
    {
        var share = Path.Combine(_dir, "Shares", "Finance");
        System.IO.Directory.CreateDirectory(Path.Combine(share, "sub"));
        string P(string rel) => Path.Combine(share, rel);
        void Write(string rel, string text, DateTimeOffset at) { File.WriteAllText(P(rel), text); File.SetLastWriteTimeUtc(P(rel), at.UtcDateTime); }
        Write("budget.xlsx", "budget v1", T.AddDays(-1));
        Write(@"sub\plan.docx", "plan v1", T.AddDays(-1));
        Write("ok.txt", "fine", T.AddDays(-1));
        var archive = await BackupAsync(share, Path.Combine(_dir, "nightly.sgbak"));

        // The attack: budget encrypted, plan renamed with a new extension, a ransom note.
        Write("budget.xlsx", "ENCRYPTED!!", T.AddMinutes(30));
        File.Move(P(@"sub\plan.docx"), P(@"sub\plan.docx.locked"));
        File.SetLastWriteTimeUtc(P(@"sub\plan.docx.locked"), T.AddMinutes(31).UtcDateTime);
        Write("README_DECRYPT.txt", "pay us", T.AddMinutes(32));

        var shares = new Shares();
        shares.List.Add(new ShareInfo("Finance", share, null, true, false, 1, false));
        shares.Open.Add(new OpenFileInfo("1", P("budget.xlsx"), @"CONTOSO\ali", "10.147.17.20", 0));
        var recovery = new RansomRecovery(new RansomCases(_clock), new Archives(archive), shares, _clock, NullLogger<RansomRecovery>.Instance);
        // Defender names the device; the share it had files open in joins the case on its own.
        var c = await recovery.SignalAsync(new RansomSignal("PC01", null, ["::ffff:10.147.17.20"], null, T.AddMinutes(20), "defender", []), CancellationToken.None);
        Assert.Equal([RansomCases.Norm(share)], c.Folders);

        var scan = Assert.Single(recovery.Scan(c.Id));
        Assert.Null(scan.Error);
        Assert.Equal((1, 1, 2), (scan.Changed, scan.Missing, scan.New));

        var report = await recovery.RestoreAsync(c, RansomCases.Norm(share), includeMissing: true, CancellationToken.None);
        Assert.Equal(2, report.Restored);
        Assert.Equal(3, report.Quarantined);
        Assert.Empty(report.Skipped);
        Assert.Equal("budget v1", File.ReadAllText(P("budget.xlsx")));
        Assert.Equal("plan v1", File.ReadAllText(P(@"sub\plan.docx")));
        Assert.Equal("fine", File.ReadAllText(P("ok.txt")));
        Assert.False(File.Exists(P("README_DECRYPT.txt")));
        // Nothing deleted: the encrypted versions and the note are in quarantine, outside the share.
        Assert.StartsWith(Path.Combine(_dir, "Shares", RecoveryScan.QuarantineName), report.QuarantineFolder);
        Assert.Equal("ENCRYPTED!!", File.ReadAllText(Path.Combine(report.QuarantineFolder, "budget.xlsx")));
        Assert.True(File.Exists(Path.Combine(report.QuarantineFolder, @"sub\plan.docx.locked")));
        Assert.True(File.Exists(Path.Combine(report.QuarantineFolder, "README_DECRYPT.txt")));

        // A second scan finds nothing left to do.
        var after = Assert.Single(recovery.Scan(c.Id));
        Assert.Equal((0, 0, 0), (after.Changed, after.Missing, after.New));

        Assert.Equal(1, await recovery.DisconnectAsync(c.Id, CancellationToken.None));
        Assert.Equal(["10.147.17.20"], shares.Disconnected);
    }

    [Fact]
    public async Task A_locked_file_is_skipped_not_overwritten_and_drive_roots_are_refused()
    {
        var share = Path.Combine(_dir, "Shares", "Sales");
        System.IO.Directory.CreateDirectory(share);
        var file = Path.Combine(share, "deal.xlsx");
        File.WriteAllText(file, "v1");
        File.SetLastWriteTimeUtc(file, T.AddDays(-1).UtcDateTime);
        var archive = await BackupAsync(share, Path.Combine(_dir, "nightly2.sgbak"));
        File.WriteAllText(file, "ENCRYPTED");
        File.SetLastWriteTimeUtc(file, T.AddMinutes(30).UtcDateTime);

        var recovery = new RansomRecovery(new RansomCases(_clock), new Archives(archive), new Shares(), _clock, NullLogger<RansomRecovery>.Instance);
        var c = await recovery.SignalAsync(new RansomSignal("PC02", null, [], null, T.AddMinutes(20), "defender", [share, @"D:\"]), CancellationToken.None);
        using (File.Open(file, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var report = await recovery.RestoreAsync(c, RansomCases.Norm(share), true, CancellationToken.None);
            Assert.Equal(0, report.Restored);
            Assert.Contains(report.Skipped, s => s.StartsWith("deal.xlsx"));
        }
        Assert.Equal("ENCRYPTED", File.ReadAllText(file));
        Assert.Throws<ArgumentException>(() => recovery.StartRestore(c.Id, @"D:\", true, "mod"));
        Assert.Throws<ArgumentException>(() => recovery.StartRestore(c.Id, @"C:\Elsewhere", true, "mod"));
    }

    /// <summary>A share hit by ransomware: budget.xlsx encrypted, plan.docx renamed (missing), a note added.</summary>
    private async Task<(string Share, string Archive)> AttackedShareAsync(string name)
    {
        var share = Path.Combine(_dir, "Shares", name);
        System.IO.Directory.CreateDirectory(Path.Combine(share, "sub"));
        Write(share, "budget.xlsx", "budget v1", T.AddDays(-1));
        Write(share, @"sub\plan.docx", "plan v1", T.AddDays(-1));
        var archive = await BackupAsync(share, Path.Combine(_dir, name + ".sgbak"));
        Write(share, "budget.xlsx", "ENCRYPTED!!", T.AddMinutes(30));
        File.Move(Path.Combine(share, @"sub\plan.docx"), Path.Combine(share, @"sub\plan.docx.locked"));
        Write(share, "README_DECRYPT.txt", "pay us", T.AddMinutes(32));
        return (share, archive);
    }

    private static void Write(string root, string rel, string text, DateTimeOffset at)
    {
        File.WriteAllText(Path.Combine(root, rel), text);
        File.SetLastWriteTimeUtc(Path.Combine(root, rel), at.UtcDateTime);
    }

    private async Task<(RansomRecovery, RansomCase)> CaseAsync(IRecoveryArchives archives, string share)
    {
        var recovery = new RansomRecovery(new RansomCases(_clock), archives, new Shares(), _clock, NullLogger<RansomRecovery>.Instance);
        return (recovery, await recovery.SignalAsync(new RansomSignal("PC01", null, [], null, T.AddMinutes(20), "defender", [share]), CancellationToken.None));
    }

    [Fact]
    public async Task A_backup_that_cannot_be_read_changes_nothing_in_the_folder()
    {
        var (share, archive) = await AttackedShareAsync("Broken");
        var (recovery, c) = await CaseAsync(new Archives(archive) { Broken = true }, share);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => recovery.RestoreAsync(c, RansomCases.Norm(share), true, CancellationToken.None));
        Assert.Contains("Nothing in the folder was changed", ex.Message);
        Assert.Equal("ENCRYPTED!!", File.ReadAllText(Path.Combine(share, "budget.xlsx")));
        Assert.True(File.Exists(Path.Combine(share, "README_DECRYPT.txt")));
    }

    [Fact]
    public async Task A_file_written_during_the_restore_is_never_overwritten()
    {
        var (share, archive) = await AttackedShareAsync("Busy");
        var plan = Path.Combine(share, @"sub\plan.docx");
        // While the backup is being read, someone saves a new plan.docx where the missing one was.
        var (recovery, c) = await CaseAsync(new Archives(archive) { DuringExtract = () => File.WriteAllTextAsync(plan, "new work") }, share);
        var report = await recovery.RestoreAsync(c, RansomCases.Norm(share), true, CancellationToken.None);
        Assert.Equal("new work", File.ReadAllText(plan));
        Assert.Contains(report.Skipped, x => x.StartsWith(@"sub\plan.docx"));
        Assert.Equal("budget v1", File.ReadAllText(Path.Combine(share, "budget.xlsx")));
        Assert.Equal(1, report.Restored);
        // The backup copy it could not place is kept in quarantine.
        Assert.Equal("plan v1", File.ReadAllText(Path.Combine(report.QuarantineFolder, RecoveryScan.BackupCopies, @"sub\plan.docx")));
    }

    [Fact]
    public async Task A_backup_still_running_when_the_attack_started_is_passed_over()
    {
        var (share, good) = await AttackedShareAsync("Late");
        // A job that started 20 minutes before the first sign but read the folder after encryption had begun.
        var late = await BackupAsync(share, Path.Combine(_dir, "still-running.sgbak"));
        var (recovery, c) = await CaseAsync(new Archives((good, T.AddHours(-2)), (late, T.AddMinutes(-5))), share);
        var scan = Assert.Single(recovery.Scan(c.Id));
        Assert.True(scan.Error is null, scan.Error);
        Assert.Equal(Path.GetFileName(good), scan.Archive);
        Assert.Equal(1, scan.Changed);
    }

    [Fact]
    public async Task Only_the_folder_the_job_backed_up_counts_as_its_backup()
    {
        var (share, archive) = await AttackedShareAsync("Labels");
        var (recovery, c) = await CaseAsync(new Archives(archive) { JobFolders = [@"D:\Elsewhere"] }, share);
        Assert.NotNull(Assert.Single(recovery.Scan(c.Id)).Error);
    }

    [Fact]
    public void A_start_in_the_future_or_from_a_name_variant_is_handled()
    {
        var cases = new RansomCases(_clock);
        // A device clock two hours fast must not move the start past now.
        var (a, _) = cases.Add(new RansomSignal("PC01", null, [], null, _clock.Now.AddHours(2), "defender", []));
        Assert.Equal(_clock.Now, a.StartedUtc);
        var (b, created) = cases.Add(new RansomSignal("pc01.contoso.local", null, ["::ffff:10.147.17.9"], null, _clock.Now, "decoy", []));
        Assert.False(created);
        Assert.Equal(a.Id, b.Id);
        Assert.Equal(["10.147.17.9"], b.Ips);
    }
}
