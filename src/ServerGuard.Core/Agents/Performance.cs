using System.Text.RegularExpressions;

namespace ServerGuard.Core.Agents;

/// <summary>
/// What the agent may do on its own about slow PCs, sent by the server with every report response. Null from an older server:
/// the agent then takes no automatic action.
/// </summary>
/// <param name="LowerPriority">Lower a heavy program to "Below normal" (it is not closed).</param>
/// <param name="CpuPercent">A program above this share of the whole PC's CPU ...</param>
/// <param name="Minutes">... for this long is heavy; memory above <paramref name="MemoryPercent"/> for this long is high.</param>
/// <param name="CleanTemp">Delete temp files older than <paramref name="TempAgeDays"/> when the system drive has less than <paramref name="FreePercent"/> free.</param>
/// <param name="NeverTouch">Program names the agent never lowers or closes, besides the built-in system list.</param>
public sealed record PerformancePolicy(
    bool LowerPriority = true, int CpuPercent = 80, int Minutes = 10, int MemoryPercent = 90,
    bool CleanTemp = true, int FreePercent = 10, int TempAgeDays = 7, IReadOnlyList<string>? NeverTouch = null)
{
    /// <summary>Limits kept in a sane range, whatever was saved.</summary>
    public PerformancePolicy Normalized() => this with
    {
        CpuPercent = Math.Clamp(CpuPercent, 20, 100), Minutes = Math.Clamp(Minutes, 2, 240), MemoryPercent = Math.Clamp(MemoryPercent, 50, 100),
        FreePercent = Math.Clamp(FreePercent, 1, 50), TempAgeDays = Math.Clamp(TempAgeDays, 1, 365),
        NeverTouch = [.. (NeverTouch ?? []).Select(ProtectedProcesses.Normalize).Where(n => n.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(200)],
    };
}

/// <summary>One program at one moment: CPU is its share of the whole PC (all cores) since the previous sample.</summary>
public sealed record ProcessSample(int Pid, string Name, double CpuPercent, long MemoryBytes);

/// <summary>A program above the CPU limit for at least the time limit.</summary>
public sealed record HeavyProcess(int Pid, string Name, double CpuPercent, DateTimeOffset Since, bool Lowered);

/// <summary>Something the agent did on its own. Kind: lower-priority or clean-temp.</summary>
public sealed record PerformanceAction(DateTimeOffset Time, string Kind, string Target, string Detail);

public sealed record PerformanceState(IReadOnlyList<HeavyProcess> Heavy, DateTimeOffset? MemoryHighSince, IReadOnlyList<HeavyProcess> ToLower);

/// <summary>Programs the agent never lowers or closes: Windows itself, the antivirus, ServerGuard, and the admin's list.</summary>
public static class ProtectedProcesses
{
    private static readonly HashSet<string> BuiltIn = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Idle", "Registry", "Memory Compression", "Secure System", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "LsaIso",
        "svchost", "dwm", "fontdrvhost", "explorer", "sihost", "taskhostw", "ctfmon", "conhost", "audiodg", "spoolsv", "WmiPrvSE", "SgrmBroker",
        "MsMpEng", "NisSrv", "MpDefenderCoreService", "SecurityHealthService", "SecurityHealthSystray", "MsSense", "SenseIR",
        "ServerGuard", "ServerGuard.Agent", "ServerGuard.Api", "ServerGuard.Join",
    };

    public static string Normalize(string? name)
    {
        var n = (name ?? "").Trim();
        return n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? n[..^4] : n;
    }

    public static bool IsProtected(string name, IEnumerable<string>? neverTouch)
    {
        var n = Normalize(name);
        return BuiltIn.Contains(n) || (neverTouch?.Any(x => string.Equals(Normalize(x), n, StringComparison.OrdinalIgnoreCase)) ?? false);
    }
}

/// <summary>Follows programs between samples and says which are heavy and which to lower. Not thread-safe (one agent loop).</summary>
public sealed class PerformanceWatch
{
    private sealed record Track(string Name, DateTimeOffset Since, bool Lowered);
    private readonly Dictionary<int, Track> _over = [];
    private DateTimeOffset? _memorySince;

    public PerformanceState Update(DateTimeOffset now, IReadOnlyList<ProcessSample> samples, double memoryPercent, PerformancePolicy policy)
    {
        var limit = TimeSpan.FromMinutes(policy.Minutes);
        var seen = new HashSet<int>();
        var heavy = new List<HeavyProcess>();
        foreach (var s in samples)
        {
            if (s.CpuPercent < policy.CpuPercent) continue;
            seen.Add(s.Pid);
            // The same id now running another program counts as a new program.
            if (!_over.TryGetValue(s.Pid, out var t) || !string.Equals(t.Name, s.Name, StringComparison.OrdinalIgnoreCase))
                _over[s.Pid] = t = new Track(s.Name, now, false);
            if (now - t.Since >= limit) heavy.Add(new HeavyProcess(s.Pid, s.Name, Math.Round(s.CpuPercent, 1), t.Since, t.Lowered));
        }
        foreach (var gone in _over.Keys.Where(k => !seen.Contains(k)).ToList()) _over.Remove(gone);

        _memorySince = memoryPercent >= policy.MemoryPercent ? _memorySince ?? now : null;
        var toLower = policy.LowerPriority
            ? heavy.Where(h => !h.Lowered && !ProtectedProcesses.IsProtected(h.Name, policy.NeverTouch)).ToList()
            : [];
        return new PerformanceState(heavy, _memorySince is { } m && now - m >= limit ? m : null, toLower);
    }

    public void MarkLowered(int pid)
    {
        if (_over.TryGetValue(pid, out var t)) _over[pid] = t with { Lowered = true };
    }
}

/// <summary>Deletes old files under temp folders. Locked files and links (junctions) are skipped; the folders themselves stay.</summary>
public static class TempCleaner
{
    public static (int Files, long Bytes) Clean(IEnumerable<string> roots, DateTimeOffset now, int ageDays)
    {
        var cutoff = now.UtcDateTime.AddDays(-ageDays);
        int files = 0; long bytes = 0;
        foreach (var root in roots)
        {
            var dir = new DirectoryInfo(root);
            if (dir.Exists && !dir.Attributes.HasFlag(FileAttributes.ReparsePoint)) CleanDir(dir, cutoff, ref files, ref bytes);
        }
        return (files, bytes);
    }

    private static void CleanDir(DirectoryInfo dir, DateTime cutoff, ref int files, ref long bytes)
    {
        try
        {
            foreach (var f in dir.EnumerateFiles())
            {
                try
                {
                    if (f.LastWriteTimeUtc >= cutoff || f.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                    var size = f.Length;
                    f.Delete();
                    files++; bytes += size;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
            foreach (var d in dir.EnumerateDirectories())
            {
                if (d.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                var old = d.LastWriteTimeUtc < cutoff; // read before cleaning: deleting files inside updates it
                CleanDir(d, cutoff, ref files, ref bytes);
                try { if (old && !d.EnumerateFileSystemInfos().Any()) d.Delete(); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}

/// <summary>The close-program command's argument: "&lt;process id&gt;:&lt;program name&gt;". The agent checks both before closing.</summary>
public static partial class CloseProgramArgument
{
    [GeneratedRegex(@"^[\w.\- ]{1,100}$")]
    private static partial Regex NamePattern();

    public static string Format(int pid, string name) => $"{pid}:{name}";

    public static bool TryParse(string? argument, out int pid, out string name)
    {
        pid = 0; name = "";
        var a = (argument ?? "").Trim();
        var i = a.IndexOf(':');
        if (i <= 0 || !int.TryParse(a[..i], out var p) || p <= 0) return false;
        var n = a[(i + 1)..].Trim();
        if (!NamePattern().IsMatch(n)) return false;
        (pid, name) = (p, n);
        return true;
    }
}
