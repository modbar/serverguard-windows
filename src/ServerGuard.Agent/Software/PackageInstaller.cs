using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Software;

namespace ServerGuard.Agent.Software;

/// <summary>
/// Installs the Software Center packages assigned to this computer (or to users signing in here): downloads the installer
/// from ServerGuard, checks its SHA-256, runs it silently as SYSTEM, checks it is now installed, reports the result.
/// One installation at a time, in the background; a failing package is retried at most 3 times a day.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PackageInstaller(string? dataDir = null)
{
    private static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan InstallTimeout = TimeSpan.FromHours(2);

    private sealed class State
    {
        /// <summary>packageId → (day, attempts) to stop retrying a broken installer all day long.</summary>
        public Dictionary<Guid, (DateOnly Day, int Attempts)> Attempts { get; set; } = [];
        /// <summary>packageId → last state reported, so unchanged states are not re-sent every cycle.</summary>
        public Dictionary<Guid, string> Reported { get; set; } = [];
    }

    private readonly string _dir = dataDir ?? Path.Combine(AgentConfig.DataDirectory, "software");
    private DateTimeOffset _lastCheck = DateTimeOffset.MinValue;
    private Task? _running;
    private readonly Distribution.SourceDownloader _downloader = new();
    /// <summary>packageId → when to ask the busy branch distribution point again, and how many times it was busy.</summary>
    private readonly Dictionary<Guid, (DateTimeOffset Until, int Times)> _busy = [];

    private string StateFile => Path.Combine(_dir, "state.json");

    /// <summary>Called every agent cycle; starts a background check every 5 minutes (never two at once).</summary>
    public void Tick(ServerClient client, Guid agentId, string secret, IReadOnlyList<string> users, CancellationToken ct)
    {
        if (_running is { IsCompleted: false } || DateTimeOffset.UtcNow - _lastCheck < CheckInterval) return;
        _lastCheck = DateTimeOffset.UtcNow;
        _running = Task.Run(async () =>
        {
            try { await SyncAsync(client, agentId, secret, users, ct); }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or UnauthorizedAccessException or JsonException)
            {
                AgentLog.Write($"Software sync failed: {ex.Message}");
            }
        }, ct);
    }

    public async Task SyncAsync(ServerClient client, Guid agentId, string secret, IReadOnlyList<string> users, CancellationToken ct)
    {
        var packages = await client.GetSoftwareAsync(agentId, secret, users, ct);
        if (packages is null || packages.Count == 0) return;
        var state = Load();
        var reports = new List<PackageStatusReport>();
        foreach (var p in packages)
        {
            if (p.Action == PackageActions.Uninstall)
            {
                await RemoveAsync(client, agentId, secret, p, state, reports, ct);
                continue;
            }
            if (IsInstalled(p.Detection, MetricsCollector.Software()))
            {
                Report(state, reports, p.Id, PackageStates.Installed, null, null);
                continue;
            }
            if (_busy.TryGetValue(p.Id, out var busy) && DateTimeOffset.UtcNow < busy.Until) continue; // the branch distribution point was busy
            var today = DateOnly.FromDateTime(DateTime.UtcNow);
            var tries = state.Attempts.TryGetValue(p.Id, out var a) && a.Day == today ? a.Attempts : 0;
            if (tries >= 3) continue; // tried 3 times today: wait for tomorrow (or a new package version)
            state.Attempts[p.Id] = (today, tries + 1);
            Save(state);

            await client.ReportSoftwareAsync(agentId, secret, [new PackageStatusReport(p.Id, PackageStates.Installing, null, $"attempt {tries + 1}", DateTimeOffset.UtcNow)], ct);
            var (ok, exit, message, wasBusy) = await InstallAsync(client, agentId, secret, p, ct);
            if (wasBusy)
            {
                // Not a failed attempt: ask the distribution point again in 1, 2, 4, 8, then every 15 minutes (never HQ for this).
                state.Attempts[p.Id] = (today, tries);
                var times = _busy.TryGetValue(p.Id, out var b) ? b.Times : 0;
                var wait = ServerGuard.Core.Distribution.DpRules.BusyDelay(times);
                _busy[p.Id] = (DateTimeOffset.UtcNow + wait, times + 1);
                state.Reported.Remove(p.Id);
                Report(state, reports, p.Id, PackageStates.Installing, null, $"The branch distribution point is busy; trying again in {wait.TotalMinutes:0} min.");
                continue;
            }
            _busy.Remove(p.Id);
            if (ok && !IsInstalled(p.Detection, MetricsCollector.Software()))
                (ok, message) = (false, $"Installer finished (exit {exit}) but '{p.Detection.DisplayName}' is not listed in Apps & features: check the package's detection name.");
            AgentLog.Write($"Package {p.Name} {p.Version}: {(ok ? "installed" : "failed")} (exit {exit}) {message}");
            state.Reported.Remove(p.Id);
            Report(state, reports, p.Id, ok ? PackageStates.Installed : PackageStates.Failed, exit, message);
        }
        if (reports.Count > 0) await client.ReportSoftwareAsync(agentId, secret, reports, ct);
        Save(state);
    }

    private static void Report(State state, List<PackageStatusReport> reports, Guid id, string s, int? exit, string? message)
    {
        if (state.Reported.TryGetValue(id, out var last) && last == s && s is PackageStates.Installed or PackageStates.Removed) return;
        state.Reported[id] = s;
        reports.Add(new PackageStatusReport(id, s, exit, message, DateTimeOffset.UtcNow));
    }

    /// <summary>Removes a program assigned for removal (same 3-attempts-a-day limit as installs).</summary>
    private async Task RemoveAsync(ServerClient client, Guid agentId, string secret, AgentPackage p, State state, List<PackageStatusReport> reports, CancellationToken ct)
    {
        if (!IsInstalled(p.Detection with { MinVersion = null }, MetricsCollector.Software()))
        {
            Report(state, reports, p.Id, PackageStates.Removed, null, null);
            return;
        }
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var tries = state.Attempts.TryGetValue(p.Id, out var a) && a.Day == today ? a.Attempts : 0;
        if (tries >= 3) return;
        state.Attempts[p.Id] = (today, tries + 1);
        Save(state);
        await client.ReportSoftwareAsync(agentId, secret, [new PackageStatusReport(p.Id, PackageStates.Removing, null, $"attempt {tries + 1}", DateTimeOffset.UtcNow)], ct);

        int? exit = null;
        string? message = null;
        var ok = false;
        var entry = Uninstaller.Find(p.Detection.DisplayName);
        var dir = Path.Combine(_dir, "cache", p.Id.ToString("N"));
        Directory.CreateDirectory(dir);
        var psi = entry is null ? null : Uninstaller.Command(entry, p.UninstallArgs, Path.Combine(dir, "uninstall.log"));
        if (psi is null) message = $"No uninstall command found for '{p.Detection.DisplayName}'.";
        else
        {
            try
            {
                using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Uninstaller did not start.");
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(InstallTimeout);
                try { await proc.WaitForExitAsync(timeout.Token); }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    try { proc.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                    message = "Uninstaller did not finish within 2 hours (waiting for input? set the package's silent uninstall switches).";
                }
                if (message is null)
                {
                    exit = proc.ExitCode;
                    ok = proc.ExitCode is 0 or 3010 or 1641;
                    message = ok ? null : $"Uninstaller exit code {proc.ExitCode}.";
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidOperationException)
            {
                message = ex.Message;
            }
        }
        // Some uninstallers return immediately and finish in the background: give them a moment before checking.
        if (ok) await Task.Delay(TimeSpan.FromSeconds(20), ct);
        if (ok && IsInstalled(p.Detection with { MinVersion = null }, MetricsCollector.Software()))
            (ok, message) = (false, $"Uninstaller finished (exit {exit}) but '{p.Detection.DisplayName}' is still listed in Apps & features.");
        AgentLog.Write($"Package {p.Name}: {(ok ? "removed" : "removal failed")} (exit {exit}) {message}");
        state.Reported.Remove(p.Id);
        Report(state, reports, p.Id, ok ? PackageStates.Removed : PackageStates.Failed, exit, message);
    }

    /// <summary>Installed = a program whose name contains the detection name, at the minimum version or newer.</summary>
    public static bool IsInstalled(PackageDetection d, IEnumerable<SoftwareItem> installed) =>
        installed.Any(s => s.Name.Contains(d.DisplayName, StringComparison.OrdinalIgnoreCase) && PackageRules.VersionAtLeast(s.Version, d.MinVersion));

    /// <summary>msiexec for MSI packages; the installer itself with the package's silent arguments for EXE packages.</summary>
    public static ProcessStartInfo Command(AgentPackage p, string file, string logFile) => p.Kind == PackageKinds.Msi
        ? new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
            $"/i \"{file}\" /qn /norestart /l*v \"{logFile}\" {p.InstallArgs}".Trim()) { UseShellExecute = false, CreateNoWindow = true }
        : new ProcessStartInfo(file, p.InstallArgs) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(file)! };

    private async Task<(bool Ok, int? Exit, string? Message, bool Busy)> InstallAsync(ServerClient client, Guid agentId, string secret, AgentPackage p, CancellationToken ct)
    {
        var dir = Path.Combine(_dir, "cache", p.Id.ToString("N"));
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, p.FileName);
        try
        {
            if (!File.Exists(file) || new FileInfo(file).Length != p.Size || Sha256(file) != p.Sha256)
            {
                // The branch distribution point first when the server offers it (agents 1.26+), else HQ.
                var outcome = await _downloader.DownloadAsync(p.Sources, p.Sha256, file, c => client.DownloadPackageAsync(agentId, secret, p.Id, file, c),
                    r => client.ReportDpFallbackAsync(agentId, secret, r, ct), ct);
                if (outcome == Distribution.SourceOutcome.Busy) return (false, null, null, true);
                var hash = Sha256(file);
                if (!string.Equals(hash, p.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    File.Delete(file);
                    return (false, null, "Downloaded file does not match the catalogue SHA-256; not run.", false);
                }
            }
            using var proc = Process.Start(Command(p, file, Path.Combine(dir, "install.log"))) ?? throw new InvalidOperationException("Installer did not start.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(InstallTimeout);
            try { await proc.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                try { proc.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                return (false, null, "Installer did not finish within 2 hours (waiting for input? check the silent arguments).", false);
            }
            // 0 = success, 3010 = success, restart required, 1641 = success, restart started.
            var ok = proc.ExitCode is 0 or 3010 or 1641;
            if (ok) { try { File.Delete(file); } catch (IOException) { } }
            return (ok, proc.ExitCode, proc.ExitCode == 3010 ? "Installed; a restart is required." : ok ? null : $"Installer exit code {proc.ExitCode}.", false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or HttpRequestException or InvalidOperationException)
        {
            return (false, null, ex.Message, false);
        }
    }

    private static string Sha256(string file)
    {
        using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    private State Load()
    {
        try { return File.Exists(StateFile) ? JsonSerializer.Deserialize<State>(File.ReadAllText(StateFile), Json) ?? new State() : new State(); }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { return new State(); }
    }

    private void Save(State s)
    {
        try
        {
            Directory.CreateDirectory(_dir);
            File.WriteAllText(StateFile, JsonSerializer.Serialize(s, Json));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AgentLog.Write($"Cannot save software state: {ex.Message}"); }
    }

    private static readonly JsonSerializerOptions Json = new() { IncludeFields = true };
}
