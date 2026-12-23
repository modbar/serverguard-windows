using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Text.Json;
using ServerGuard.Core.Agents;

namespace ServerGuard.Agent.Security;

/// <summary>
/// Cuts the PC off the network through Windows Firewall, except the ServerGuard servers (so it stays manageable), its DNS
/// and DHCP servers and ZeroTier, and puts the firewall back exactly as it was. The state is kept on disk, so isolation
/// survives a restart; until a report reaches the server it undoes itself after 15 minutes (a wrong allow list must not
/// lock the PC out for good).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class Isolation(string directory)
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    private readonly Lock _gate = new();

    public Isolation() : this(AgentConfig.DataDirectory) { }

    private string StatePath => Path.Combine(directory, "isolation.json");

    public IsolationSaved? Load()
    {
        lock (_gate)
        {
            try { return File.Exists(StatePath) ? JsonSerializer.Deserialize<IsolationSaved>(File.ReadAllText(StatePath)) : null; }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { return null; }
        }
    }

    private void Save(IsolationSaved s)
    {
        lock (_gate)
        {
            Directory.CreateDirectory(directory);
            var tmp = StatePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(s, Json));
            File.Move(tmp, StatePath, overwrite: true);
        }
    }

    private void Delete()
    {
        lock (_gate) { try { File.Delete(StatePath); } catch (IOException) { } }
    }

    public IsolationState Current() => Load() is { } s ? new(true, s.Since, s.By, s.Allowed) : new(false, null, null, []);

    public async Task<CommandResult> IsolateAsync(AgentCommand cmd, IEnumerable<string> serverUrls, CancellationToken ct)
    {
        var fromServer = IsolationAllowList.Decode(cmd.Argument);
        if (fromServer.Count == 0) return Result(cmd.Id, false, "No ServerGuard server address was sent; nothing was changed.");
        var allowed = IsolationAllowList.Build([.. fromServer, .. await ResolveAsync(serverUrls, ct), .. LocalServers()]);

        var existing = Load();
        FirewallSnapshot? captured = null;
        if (existing is null)
        {
            var cap = await RunScriptAsync(IsolationScripts.Capture(), ct);
            if (!cap.Ok) return Result(cmd.Id, false, $"Could not read the firewall settings; nothing was changed. {cap.Output}");
            try { captured = FirewallSnapshot.Parse(LastJson(cap.Output)); }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
            { return Result(cmd.Id, false, $"Could not read the firewall settings; nothing was changed. {ex.Message}"); }
        }
        var saved = IsolationSaved.Next(existing, captured, allowed, cmd.Id, cmd.CreatedBy, DateTimeOffset.UtcNow);
        Save(saved); // first, so a crash half way can still be undone

        var zeroTier = new[] { @"ZeroTier\One\zerotier-one_x64.exe", @"ZeroTier\One\zerotier-one_x86.exe" }
            .Select(p => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), p)).FirstOrDefault(File.Exists);
        var apply = await RunScriptAsync(IsolationScripts.Apply(allowed, saved.DisabledRules, zeroTier, Environment.ProcessPath ?? "ServerGuard.Agent.exe"), ct);
        if (!apply.Ok)
        {
            var back = await RestoreAsync(saved, ct);
            return Result(cmd.Id, false, $"Isolation failed and was undone{(back.Ok ? "" : " (undo failed: " + back.Output + ")")}: {apply.Output}");
        }
        AgentLog.Write($"Isolated by {cmd.CreatedBy}. Reachable: {string.Join(", ", allowed)}");
        return Result(cmd.Id, true, $"Isolated. The PC can reach only: {string.Join(", ", allowed)}");
    }

    public async Task<CommandResult> UnisolateAsync(Guid commandId, CancellationToken ct)
    {
        var saved = Load();
        if (saved is null) return Result(commandId, true, "Not isolated.");
        var r = await RestoreAsync(saved, ct);
        if (r.Ok) AgentLog.Write("Isolation lifted.");
        return Result(commandId, r.Ok, r.Ok ? "Isolation lifted: the firewall is back as it was." : $"Could not lift the isolation: {r.Output}");
    }

    /// <summary>A report reached the server while isolated: the allow list works, so the isolation stays.</summary>
    public void ReportSucceeded()
    {
        if (Load() is { Confirmed: false } s) Save(s with { Confirmed = true });
    }

    /// <summary>Undoes an isolation that never reached the server in time; returns the failed result for the isolate command.</summary>
    public async Task<CommandResult?> CheckRollbackAsync(CancellationToken ct)
    {
        if (Load() is not { } s || !s.ShouldRollBack(DateTimeOffset.UtcNow)) return null;
        var r = await RestoreAsync(s, ct);
        if (!r.Ok) { AgentLog.Write($"Undoing the isolation failed (tried again next time): {r.Output}"); return null; }
        AgentLog.Write($"Isolation undone: no ServerGuard server answered within {IsolationSaved.RollbackAfter.TotalMinutes:0} minutes.");
        return Result(s.CommandId, false, $"Isolation undone after {IsolationSaved.RollbackAfter.TotalMinutes:0} minutes: the PC could not reach ServerGuard through it.");
    }

    private async Task<(bool Ok, string Output)> RestoreAsync(IsolationSaved saved, CancellationToken ct)
    {
        string script;
        try { script = IsolationScripts.Restore(saved); }
        catch (ArgumentException ex) { return (false, ex.Message); }
        var r = await RunScriptAsync(script, ct);
        if (r.Ok) Delete();
        return r;
    }

    private async Task<(bool Ok, string Output)> RunScriptAsync(string script, CancellationToken ct)
    {
        Directory.CreateDirectory(directory);
        var file = Path.Combine(directory, $"isolation-{Guid.NewGuid():N}.ps1");
        await File.WriteAllTextAsync(file, script, new System.Text.UTF8Encoding(true), ct);
        try { return await Probes.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file], TimeSpan.FromMinutes(3), ct); }
        finally { try { File.Delete(file); } catch (IOException) { } }
    }

    private static string LastJson(string output) =>
        output.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.StartsWith('{')) ?? throw new InvalidOperationException("No JSON in the output.");

    private static async Task<IEnumerable<string>> ResolveAsync(IEnumerable<string> urls, CancellationToken ct)
    {
        var ips = new List<string>();
        foreach (var url in urls)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) continue;
            if (IPAddress.TryParse(u.Host.Trim('[', ']'), out var direct)) { ips.Add(direct.ToString()); continue; }
            try { ips.AddRange((await Dns.GetHostAddressesAsync(u.Host, ct)).Select(a => a.ToString())); }
            catch (Exception ex) when (ex is System.Net.Sockets.SocketException or ArgumentException) { }
        }
        return ips;
    }

    /// <summary>The DNS and DHCP servers of the PC's connected adapters.</summary>
    private static IEnumerable<string> LocalServers()
    {
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
        {
            var p = ni.GetIPProperties();
            foreach (var a in p.DnsAddresses) yield return a.ToString();
            foreach (var a in p.DhcpServerAddresses) yield return a.ToString();
        }
    }

    private static CommandResult Result(Guid id, bool ok, string text) => new(id, ok, text, DateTimeOffset.UtcNow);
}
