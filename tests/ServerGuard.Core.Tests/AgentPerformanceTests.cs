using System.Text.Json;
using ServerGuard.Core.Agents;

namespace ServerGuard.Core.Tests;

/// <summary>Heavy programs, the automatic actions and the close-program command, decided without touching real processes.</summary>
public class AgentPerformanceTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 22, 9, 0, 0, TimeSpan.Zero);
    private static readonly PerformancePolicy Policy = new();
    private static ProcessSample P(int pid, string name, double cpu, long mem = 100_000_000) => new(pid, name, cpu, mem);

    [Fact]
    public void Defaults_match_the_agreed_limits()
    {
        Assert.True(Policy.LowerPriority);
        Assert.Equal(80, Policy.CpuPercent);
        Assert.Equal(10, Policy.Minutes);
        Assert.Equal(90, Policy.MemoryPercent);
        Assert.True(Policy.CleanTemp);
        Assert.Equal(10, Policy.FreePercent);
        Assert.Equal(7, Policy.TempAgeDays);
    }

    [Fact]
    public void A_program_is_heavy_only_after_the_time_limit_and_is_lowered_once()
    {
        var w = new PerformanceWatch();
        var s = w.Update(T0, [P(10, "miner", 95)], 50, Policy);
        Assert.Empty(s.Heavy);
        s = w.Update(T0.AddMinutes(9), [P(10, "miner", 92)], 50, Policy);
        Assert.Empty(s.Heavy);

        s = w.Update(T0.AddMinutes(10), [P(10, "miner", 90)], 50, Policy);
        var heavy = Assert.Single(s.Heavy);
        Assert.Equal(("miner", T0, 90.0, false), (heavy.Name, heavy.Since, heavy.CpuPercent, heavy.Lowered));
        Assert.Equal(10, Assert.Single(s.ToLower).Pid);

        w.MarkLowered(10);
        s = w.Update(T0.AddMinutes(11), [P(10, "miner", 90)], 50, Policy);
        Assert.True(Assert.Single(s.Heavy).Lowered);
        Assert.Empty(s.ToLower);
    }

    [Fact]
    public void A_dip_below_the_limit_or_an_exit_starts_over()
    {
        var w = new PerformanceWatch();
        w.Update(T0, [P(10, "app", 95)], 50, Policy);
        w.Update(T0.AddMinutes(5), [P(10, "app", 20)], 50, Policy);
        Assert.Empty(w.Update(T0.AddMinutes(12), [P(10, "app", 95)], 50, Policy).Heavy);

        w.Update(T0.AddMinutes(13), [], 50, Policy);                       // exited
        Assert.Empty(w.Update(T0.AddMinutes(24), [P(10, "app", 95)], 50, Policy).Heavy);

        // The same id now belongs to another program: it is a new program.
        var x = new PerformanceWatch();
        x.Update(T0, [P(10, "app", 95)], 50, Policy);
        Assert.Empty(x.Update(T0.AddMinutes(10), [P(10, "other", 95)], 50, Policy).Heavy);
    }

    [Fact]
    public void Protected_programs_are_reported_but_never_lowered()
    {
        var policy = Policy with { NeverTouch = ["Excel.EXE", "erp"] };
        var w = new PerformanceWatch();
        ProcessSample[] all = [P(1, "MsMpEng", 99), P(2, "ServerGuard.Agent", 99), P(3, "excel", 99), P(4, "ERP", 99), P(5, "svchost", 99), P(6, "game", 99)];
        w.Update(T0, all, 50, policy);
        var s = w.Update(T0.AddMinutes(10), all, 50, policy);
        Assert.Equal(6, s.Heavy.Count);
        Assert.Equal(6, Assert.Single(s.ToLower).Pid);

        Assert.True(ProtectedProcesses.IsProtected("csrss.exe", null));
        Assert.True(ProtectedProcesses.IsProtected("System", null));
        Assert.False(ProtectedProcesses.IsProtected("chrome", null));
        Assert.True(ProtectedProcesses.IsProtected("CHROME.exe", ["chrome"]));
    }

    [Fact]
    public void Lowering_off_still_reports_heavy_programs()
    {
        var policy = Policy with { LowerPriority = false };
        var w = new PerformanceWatch();
        w.Update(T0, [P(6, "game", 99)], 50, policy);
        var s = w.Update(T0.AddMinutes(10), [P(6, "game", 99)], 50, policy);
        Assert.Single(s.Heavy);
        Assert.Empty(s.ToLower);
    }

    [Fact]
    public void Memory_is_high_only_when_it_stays_high()
    {
        var w = new PerformanceWatch();
        Assert.Null(w.Update(T0, [], 95, Policy).MemoryHighSince);
        Assert.Null(w.Update(T0.AddMinutes(9), [], 93, Policy).MemoryHighSince);
        Assert.Equal(T0, w.Update(T0.AddMinutes(10), [], 91, Policy).MemoryHighSince);
        Assert.Null(w.Update(T0.AddMinutes(11), [], 60, Policy).MemoryHighSince);
    }

    [Fact]
    public void Temp_cleanup_removes_only_old_files_and_skips_locked_ones()
    {
        var root = Path.Combine(Path.GetTempPath(), "sg-temp-" + Guid.NewGuid().ToString("N"));
        var sub = System.IO.Directory.CreateDirectory(Path.Combine(root, "old-dir")).FullName;
        try
        {
            string Make(string path, int daysOld, int bytes)
            {
                File.WriteAllBytes(path, new byte[bytes]);
                File.SetLastWriteTimeUtc(path, T0.UtcDateTime.AddDays(-daysOld));
                return path;
            }
            var old1 = Make(Path.Combine(root, "a.tmp"), 8, 100);
            var old2 = Make(Path.Combine(sub, "b.tmp"), 30, 50);
            var fresh = Make(Path.Combine(root, "c.tmp"), 2, 70);
            var locked = Make(Path.Combine(root, "d.tmp"), 9, 10);
            System.IO.Directory.SetLastWriteTimeUtc(sub, T0.UtcDateTime.AddDays(-30));

            using (File.Open(locked, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                var (files, bytes) = TempCleaner.Clean([root, Path.Combine(root, "missing")], T0, 7);
                Assert.Equal((2, 150L), (files, bytes));
            }
            Assert.False(File.Exists(old1));
            Assert.False(File.Exists(old2));
            Assert.False(System.IO.Directory.Exists(sub));   // emptied, so removed
            Assert.True(File.Exists(fresh));
            Assert.True(File.Exists(locked));
            Assert.True(System.IO.Directory.Exists(root));   // the root itself stays
        }
        finally { System.IO.Directory.Delete(root, true); }
    }

    [Theory]
    [InlineData("1234:chrome", true, 1234, "chrome")]
    [InlineData(" 88:My App.exe ", true, 88, "My App.exe")]
    [InlineData("0:chrome", false, 0, "")]
    [InlineData("12:", false, 0, "")]
    [InlineData("abc:chrome", false, 0, "")]
    [InlineData("12:chrome & del", false, 0, "")]
    [InlineData(null, false, 0, "")]
    public void Close_program_argument_is_checked(string? arg, bool ok, int pid, string name)
    {
        Assert.Equal(ok, CloseProgramArgument.TryParse(arg, out var p, out var n));
        Assert.Equal((pid, name), (p, n));
    }

    [Fact]
    public void Older_agents_and_servers_still_read_the_new_contracts()
    {
        var web = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        var oldMetric = JsonSerializer.Deserialize<ProcessMetric>("""{"name":"x","pid":1,"memoryBytes":5}""", web)!;
        Assert.Equal(0, oldMetric.CpuPercent);
        var oldResponse = JsonSerializer.Deserialize<ReportResponse>("""{"commands":[],"intervalSeconds":60}""", web)!;
        Assert.Null(oldResponse.Performance);   // an older server: the agent takes no automatic action
        Assert.Contains(AgentCommandTypes.CloseProgram, AgentCommandTypes.All);
        Assert.All(AgentCommandTypes.Repairs, r => Assert.Contains(r, AgentCommandTypes.All));
    }
}
