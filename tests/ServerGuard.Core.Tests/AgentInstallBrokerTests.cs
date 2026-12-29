using System.Runtime.Versioning;
using System.Security.Cryptography;
using ServerGuard.Agent.Install;
using ServerGuard.Core.Software;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public sealed class AgentInstallBrokerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-ib-" + Guid.NewGuid().ToString("N"));

    public AgentInstallBrokerTests() => System.IO.Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private const string Detected = """
        Scan starting...
        Scan finished.
        Scanning C:\ProgramData\ServerGuard Agent\install\x\setup.exe found 1 threats.

        <===========================LIST OF DETECTED THREATS==========================>
        ----------------------------- Threat information ------------------------------
        Threat                  : Trojan:Win32/Contoso.A
        Resources               : 1 total
            file                : C:\ProgramData\ServerGuard Agent\install\x\setup.exe
        """;

    [Fact]
    public void Scan_output_is_parsed()
    {
        Assert.Equal((ScanOutcomes.Clean, (string?)null), DefenderScan.Parse(0, "Scan starting...\nScan finished."));
        Assert.Equal((ScanOutcomes.Detected, "Trojan:Win32/Contoso.A"), DefenderScan.Parse(2, Detected));
        Assert.Equal((ScanOutcomes.Detected, "unknown threat"), DefenderScan.Parse(2, "found 1 threats"));
        Assert.Equal((ScanOutcomes.Unavailable, (string?)null), DefenderScan.Parse(-1, ""));
        Assert.Equal((ScanOutcomes.Unavailable, (string?)null), DefenderScan.Parse(5, "Scan failed"));
    }

    [Fact]
    public async Task Stage_hashes_the_copy_and_ignores_later_changes_to_the_source()
    {
        var source = Path.Combine(_dir, "Setup.EXE");
        await File.WriteAllBytesAsync(source, [1, 2, 3, 4]);
        var broker = new InstallBroker(Path.Combine(_dir, "data"), () => null, protect: false, scan: (_, _) => Task.FromResult((ScanOutcomes.Clean, (string?)null)));
        var f = await broker.StageAsync(source, sessionId: 2, CancellationToken.None);

        Assert.Equal("Setup.EXE", f.FileName);
        Assert.Equal(4, f.Size);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(new byte[] { 1, 2, 3, 4 })), f.Sha256);
        Assert.Null(f.Signer);
        Assert.Equal(ScanOutcomes.Clean, f.Scan);
        Assert.True(File.Exists(f.Path));
        Assert.StartsWith(Path.Combine(_dir, "data", "install"), f.Path);

        await File.WriteAllBytesAsync(source, [9, 9, 9]);
        Assert.Equal([1, 2, 3, 4], await File.ReadAllBytesAsync(f.Path));
        Assert.Same(f, broker.Find(f.Id, 2));
        Assert.Null(broker.Find(f.Id, 3)); // another session cannot use it
    }

    [Fact]
    public async Task Only_exe_and_msi_are_accepted()
    {
        var source = Path.Combine(_dir, "notes.txt");
        await File.WriteAllTextAsync(source, "x");
        var broker = new InstallBroker(Path.Combine(_dir, "data"), () => null, protect: false);
        await Assert.ThrowsAsync<ArgumentException>(() => broker.StageAsync(source, 2, CancellationToken.None));
    }

    [Fact]
    public void Ledger_survives_a_new_instance_until_removed()
    {
        var a = new ExclusionLedger(_dir);
        a.Add(@"C:\ProgramData\ServerGuard Agent\install\x", @"C:\ProgramData\ServerGuard Agent\install\x\setup.exe");
        var b = new ExclusionLedger(_dir);
        var p = Assert.Single(b.Pending());
        Assert.Equal(@"C:\ProgramData\ServerGuard Agent\install\x", p.Path);
        b.Remove(p.Path);
        Assert.Empty(new ExclusionLedger(_dir).Pending());
    }

    [Fact]
    public void Exclusion_scripts_name_only_the_folder_and_the_process()
    {
        var add = ExclusionLedger.Script(true, @"C:\ProgramData\ServerGuard Agent\install\x", @"C:\ProgramData\ServerGuard Agent\install\x\set'up.exe");
        Assert.Contains("Add-MpPreference", add);
        Assert.Contains("-ExclusionPath 'C:\\ProgramData\\ServerGuard Agent\\install\\x'", add);
        Assert.Contains("set''up.exe", add);
        Assert.DoesNotContain("DisableRealtimeMonitoring", add);
        Assert.Contains("Remove-MpPreference", ExclusionLedger.Script(false, @"C:\a", @"C:\a\b.exe"));
    }

    // ---------------- review fixes ----------------

    private static Func<string, CancellationToken, Task<(string, string?)>> Clean => (_, _) => Task.FromResult((ScanOutcomes.Clean, (string?)null));

    [Fact]
    public async Task C1_root_that_is_a_junction_is_replaced_and_its_target_untouched()
    {
        var data = Path.Combine(_dir, "data");
        var target = Path.Combine(_dir, "victim");
        System.IO.Directory.CreateDirectory(target);
        await File.WriteAllTextAsync(Path.Combine(target, "keep.txt"), "x");
        System.IO.Directory.CreateDirectory(Path.Combine(target, "sub"));
        System.IO.Directory.CreateDirectory(data);
        // A junction (what a standard user can make, unlike a symbolic link).
        using (var mk = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{Path.Combine(data, "install")}\" \"{target}\"") { CreateNoWindow = true, UseShellExecute = false })!)
            mk.WaitForExit();
        Assert.True(new DirectoryInfo(Path.Combine(data, "install")).Attributes.HasFlag(FileAttributes.ReparsePoint));
        var broker = new InstallBroker(data, () => null, protect: false, scan: Clean);

        broker.PrepareRoot();
        await broker.CleanupAsync(atStart: true, CancellationToken.None);

        Assert.False(new DirectoryInfo(broker.Root).Attributes.HasFlag(FileAttributes.ReparsePoint));
        Assert.True(File.Exists(Path.Combine(target, "keep.txt")));
        Assert.True(System.IO.Directory.Exists(Path.Combine(target, "sub")));
    }

    [Fact]
    public async Task C1_a_staged_copy_changed_after_staging_does_not_verify()
    {
        var source = Path.Combine(_dir, "setup.exe");
        await File.WriteAllBytesAsync(source, [1, 2, 3]);
        var broker = new InstallBroker(Path.Combine(_dir, "data"), () => null, protect: false, scan: Clean);
        broker.PrepareRoot();
        var f = await broker.StageAsync(source, 2, CancellationToken.None);
        Assert.True(await broker.VerifyAsync(f, CancellationToken.None));
        await File.WriteAllBytesAsync(f.Path, [6, 6, 6]);
        Assert.False(await broker.VerifyAsync(f, CancellationToken.None));
    }

    [Fact]
    public async Task I1_failed_removal_keeps_the_exclusion_for_a_retry()
    {
        var ok = false;
        var broker = new InstallBroker(Path.Combine(_dir, "data"), () => null, protect: false, scan: Clean, apply: (_, _, _) => Task.FromResult(ok));
        broker.PrepareRoot();
        broker.Ledger.Add(Path.Combine(broker.Root, "x"), null);
        await broker.CleanupAsync(atStart: true, CancellationToken.None);
        Assert.Single(broker.Ledger.Pending());
        ok = true;
        await broker.CleanupAsync(atStart: false, CancellationToken.None);
        Assert.Empty(broker.Ledger.Pending());
    }

    [Fact]
    public void I2_msi_exclusion_names_only_the_folder()
    {
        var s = ExclusionLedger.Script(true, @"C:\ProgramData\ServerGuard Agent\install\x", null);
        Assert.Contains("-ExclusionPath", s);
        Assert.DoesNotContain("-ExclusionProcess", s);
        Assert.Null(InstallBroker.ExclusionProcess(@"C:\ProgramData\ServerGuard Agent\install\x\setup.msi"));
        Assert.Equal(@"C:\ProgramData\ServerGuard Agent\install\x\setup.exe", InstallBroker.ExclusionProcess(@"C:\ProgramData\ServerGuard Agent\install\x\setup.exe"));
    }

    [Fact]
    public async Task I6_too_big_files_are_refused_and_one_staged_file_per_session()
    {
        var big = Path.Combine(_dir, "big.exe");
        await File.WriteAllBytesAsync(big, new byte[2048]);
        var small = Path.Combine(_dir, "small.exe");
        await File.WriteAllBytesAsync(small, [1]);
        var broker = new InstallBroker(Path.Combine(_dir, "data"), () => null, protect: false, scan: Clean, maxBytes: 1024);
        broker.PrepareRoot();
        await Assert.ThrowsAsync<ArgumentException>(() => broker.StageAsync(big, 2, CancellationToken.None));
        var first = await broker.StageAsync(small, 2, CancellationToken.None);
        var second = await broker.StageAsync(small, 2, CancellationToken.None);
        Assert.Null(broker.Find(first.Id, 2));
        Assert.False(File.Exists(first.Path));
        Assert.Same(second, broker.Find(second.Id, 2));
        Assert.Single(System.IO.Directory.GetDirectories(broker.Root));
    }
}
