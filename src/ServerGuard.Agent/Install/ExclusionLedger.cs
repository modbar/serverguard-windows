using System.Runtime.Versioning;
using System.Text.Json;

namespace ServerGuard.Agent.Install;

/// <summary>
/// The Defender exclusions this agent added for an antivirus-override install (the staged folder and the installer
/// process only). Written before they are added, so a crash or restart never leaves one behind: the next start removes them.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ExclusionLedger(string dir)
{
    public sealed record Entry(string Path, string? Process);

    private readonly Lock _gate = new();
    private string FilePath => System.IO.Path.Combine(dir, "exclusions.json");

    private List<Entry> Load()
    {
        try { return File.Exists(FilePath) ? JsonSerializer.Deserialize<List<Entry>>(File.ReadAllText(FilePath)) ?? [] : []; }
        catch (JsonException) { return []; }
    }

    private void Save(List<Entry> list)
    {
        Directory.CreateDirectory(dir);
        File.WriteAllText(FilePath, JsonSerializer.Serialize(list));
    }

    public void Add(string path, string? process)
    {
        lock (_gate)
        {
            var list = Load();
            list.RemoveAll(e => e.Path.Equals(path, StringComparison.OrdinalIgnoreCase));
            list.Add(new Entry(path, process));
            Save(list);
        }
    }

    public IReadOnlyList<Entry> Pending()
    {
        lock (_gate) return Load();
    }

    public void Remove(string path)
    {
        lock (_gate)
        {
            var list = Load();
            list.RemoveAll(e => e.Path.Equals(path, StringComparison.OrdinalIgnoreCase));
            Save(list);
        }
    }

    private static string Quote(string s) => "'" + s.Replace("'", "''", StringComparison.Ordinal) + "'";

    /// <summary>The PowerShell that adds or removes exactly these two exclusions (real-time protection is never touched).</summary>
    public static string Script(bool add, string path, string? process) =>
        $"{(add ? "Add" : "Remove")}-MpPreference -ExclusionPath {Quote(path)}{(process is null ? "" : $" -ExclusionProcess {Quote(process)}")} -ErrorAction Stop";

    public static async Task<bool> ApplyAsync(bool add, Entry e, CancellationToken ct)
    {
        var (ok, _) = await Probes.RunAsync("powershell.exe",
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Probes.Encode(Script(add, e.Path, e.Process))],
            TimeSpan.FromMinutes(2), ct);
        return ok;
    }
}
