using System.Diagnostics;
using System.Runtime.Versioning;
using ServerGuard.Agent.Activity;
using ServerGuard.Core.Agents;

namespace ServerGuard.Agent.Performance;

/// <summary>
/// Measures each program's CPU between reports, and does the safe things on its own (as the server's policy allows): lowers the
/// priority of a program that keeps the CPU busy, and cleans old temp files when the system drive is nearly full. Called from the
/// report loop only.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PerformanceManager
{
    private sealed record Seen(DateTime Start, TimeSpan Cpu);

    public sealed record Snapshot(
        IReadOnlyList<ProcessMetric> TopMemory, IReadOnlyList<ProcessMetric> TopCpu, IReadOnlyList<HeavyProcess>? Heavy,
        DateTimeOffset? MemoryHighSince, IReadOnlyList<PerformanceAction>? Actions);

    /// <summary>Automatic cleanups are at least this far apart (a drive that stays full is not rescanned every minute).</summary>
    private static readonly TimeSpan CleanEvery = TimeSpan.FromHours(6);

    private readonly PerformanceWatch _watch = new();
    private readonly List<PerformanceAction> _pending = [];
    private Dictionary<int, Seen> _last = [];
    private DateTime _lastAt;
    private int _sent;
    private DateTimeOffset _lastClean = DateTimeOffset.MinValue;

    /// <summary>The server's policy from the last report response (null = an older server: nothing is done on its own).</summary>
    public PerformancePolicy? Policy { get; set; }

    public Snapshot Tick(double memoryPercent, DateTimeOffset now)
    {
        var samples = Sample();
        IReadOnlyList<HeavyProcess>? heavy = null;
        DateTimeOffset? memoryHigh = null;
        if (Policy is { } policy)
        {
            var state = _watch.Update(now, samples, memoryPercent, policy);
            var lowered = state.ToLower.Where(h => Lower(h, policy, now)).Select(h => h.Pid).ToHashSet();
            heavy = [.. state.Heavy.Select(h => lowered.Contains(h.Pid) ? h with { Lowered = true } : h)];
            memoryHigh = state.MemoryHighSince;
            if (policy.CleanTemp) CleanIfLow(policy, now);
        }
        static ProcessMetric M(ProcessSample s) => new(s.Name, s.Pid, s.MemoryBytes, Math.Round(s.CpuPercent, 1));
        _sent = _pending.Count;
        return new Snapshot(
            [.. samples.OrderByDescending(s => s.MemoryBytes).Take(5).Select(M)],
            [.. samples.Where(s => s.CpuPercent >= 1).OrderByDescending(s => s.CpuPercent).Take(5).Select(M)],
            heavy is { Count: > 0 } ? heavy : null, memoryHigh, _pending.Count > 0 ? [.. _pending] : null);
    }

    /// <summary>The server accepted the report: forget the actions it carried.</summary>
    public void Acknowledge()
    {
        _pending.RemoveRange(0, Math.Min(_sent, _pending.Count));
        _sent = 0;
    }

    /// <summary>Old temp files of Windows and of every user profile.</summary>
    public static (int Files, long Bytes) CleanTemp(int ageDays, DateTimeOffset now)
    {
        var roots = new List<string> { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp") };
        roots.AddRange(UserProfiles.List().Select(p => Path.Combine(p.Root, "AppData", "Local", "Temp")));
        return TempCleaner.Clean(roots, now, ageDays);
    }

    /// <summary>Free share of the system drive, 0-100 (null if it cannot be read).</summary>
    public static double? SystemDriveFreePercent()
    {
        try
        {
            var d = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory)!);
            return d.TotalSize > 0 ? 100.0 * d.AvailableFreeSpace / d.TotalSize : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
    }

    public static string Size(long bytes) => bytes >= 1L << 30 ? $"{bytes / (double)(1L << 30):0.0} GB" : $"{bytes / (double)(1L << 20):0} MB";

    private List<ProcessSample> Sample()
    {
        var now = DateTime.UtcNow;
        var elapsed = (now - _lastAt).TotalMilliseconds * Environment.ProcessorCount;
        var seen = new Dictionary<int, Seen>();
        var list = new List<ProcessSample>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.Id == 0) continue; // Idle: its "CPU" is the free CPU
                long memory = p.WorkingSet64;
                double cpu = 0;
                try
                {
                    var used = p.TotalProcessorTime;
                    var start = p.StartTime;
                    seen[p.Id] = new Seen(start, used);
                    if (_last.TryGetValue(p.Id, out var before) && before.Start == start && elapsed > 0)
                        cpu = Math.Clamp((used - before.Cpu).TotalMilliseconds / elapsed * 100, 0, 100);
                }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or NotSupportedException) { } // no access: memory only
                list.Add(new ProcessSample(p.Id, p.ProcessName, cpu, memory));
            }
            catch (InvalidOperationException) { } // exited meanwhile
            finally { p.Dispose(); }
        }
        _last = seen;
        _lastAt = now;
        return list;
    }

    /// <summary>True when the program now runs below normal priority.</summary>
    private bool Lower(HeavyProcess h, PerformancePolicy policy, DateTimeOffset now)
    {
        _watch.MarkLowered(h.Pid); // tried once per run of the program, whatever happens
        try
        {
            using var p = Process.GetProcessById(h.Pid);
            if (!string.Equals(p.ProcessName, h.Name, StringComparison.OrdinalIgnoreCase)) return false;
            if (p.PriorityClass is ProcessPriorityClass.BelowNormal or ProcessPriorityClass.Idle) return true;
            p.PriorityClass = ProcessPriorityClass.BelowNormal;
            var mins = (int)(now - h.Since).TotalMinutes;
            _pending.Add(new PerformanceAction(now, "lower-priority", h.Name, $"{h.CpuPercent:0}% CPU for {mins} min (limit {policy.CpuPercent}%)"));
            AgentLog.Write($"Lowered the priority of {h.Name} ({h.Pid}): {h.CpuPercent:0}% CPU for {mins} min.");
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            AgentLog.Write($"Could not lower {h.Name} ({h.Pid}): {ex.Message}");
            return false;
        }
    }

    private void CleanIfLow(PerformancePolicy policy, DateTimeOffset now)
    {
        if (now - _lastClean < CleanEvery || SystemDriveFreePercent() is not { } free || free >= policy.FreePercent) return;
        _lastClean = now;
        var (files, bytes) = CleanTemp(policy.TempAgeDays, now);
        var drive = Path.GetPathRoot(Environment.SystemDirectory)!.TrimEnd('\\');
        _pending.Add(new PerformanceAction(now, "clean-temp", drive, $"{files} files, {Size(bytes)} freed ({free:0}% was free)"));
        AgentLog.Write($"Cleaned temp files on {drive}: {files} files, {Size(bytes)} ({free:0}% was free).");
    }
}
