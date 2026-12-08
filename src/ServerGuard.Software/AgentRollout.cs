using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Crypto;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Software;

public sealed record RolloutRequest(IReadOnlyList<string> TargetDns);

public sealed record RolloutStatus(
    bool Deployed, Guid? GpoId, IReadOnlyList<string> LinkedTo, string? ScriptPath, string? AgentVersion, DateTimeOffset? DeployedUtc,
    int AdComputers, int WithAgent, IReadOnlyList<MissingAgent> Missing, string? Error);

public sealed record MissingAgent(string Name, string? Os, DateTimeOffset? LastLogon, string DistinguishedName);

/// <summary>
/// Puts the agent on every domain computer: a GPO with a computer startup script that copies ServerGuard.Agent.exe from
/// NETLOGON and installs it (or updates an older one). Startup scripts run as SYSTEM, so nothing is needed on the PCs and
/// no administrator password is stored anywhere; computers install it at their next restart.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class AgentRollout(
    IPowerShellExecutor ps, GpoService gpo, DomainService domain, DirectoryService directory, AgentRegistry agents, ILogger<AgentRollout> logger)
{
    public const string GpoName = "ServerGuard Agent Deployment";
    public const string ScriptsCse = "[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]";

    private sealed class State
    {
        public Guid? GpoId { get; set; }
        public List<string> LinkedTo { get; set; } = [];
        public string? AgentVersion { get; set; }
        public DateTimeOffset? DeployedUtc { get; set; }
    }

    private readonly string _stateFile = JsonFile.PathOf("software", "rollout.json");

    // ---------------- pure helpers (unit-tested) ----------------

    /// <summary>gPCMachineExtensionNames: "[{CSE}{tool}][{CSE}{tool}]" sorted by CSE GUID, without duplicates.</summary>
    public static string MergeExtensionNames(string? existing, string add)
    {
        var pairs = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in Pair().Matches((existing ?? "") + add)) pairs.Add(m.Value.ToUpperInvariant());
        return string.Concat(pairs);
    }

    [GeneratedRegex(@"\[\{[0-9A-Fa-f-]{36}\}(\{[0-9A-Fa-f-]{36}\})+\]")]
    private static partial Regex Pair();

    /// <summary>A GPO's version: user changes in the high 16 bits, computer changes in the low 16 bits.</summary>
    public static int NextMachineVersion(int current)
    {
        var user = (current >> 16) & 0xFFFF;
        var machine = (current & 0xFFFF) + 1;
        return (user << 16) | (machine & 0xFFFF);
    }

    public static string ScriptsIni(string scriptUnc) =>
        $"\r\n[Startup]\r\n0CmdLine=powershell.exe\r\n0Parameters=-NoProfile -ExecutionPolicy Bypass -File \"{scriptUnc}\"\r\n";

    [GeneratedRegex(@"^https://[A-Za-z0-9.\-]+(:\d{1,5})?$")]
    private static partial Regex ServerRx();

    [GeneratedRegex(@"^[A-Za-z0-9\-]{4,64}$")]
    private static partial Regex KeyRx();

    [GeneratedRegex(@"^[0-9A-Fa-f]{40,64}$")]
    private static partial Regex ThumbRx();

    /// <summary>
    /// The startup script. Values are validated before they are embedded (they end up in single-quoted strings).
    /// <paramref name="signer"/>: thumbprint of the certificate that signed the agent; when set, a copy in NETLOGON that is not
    /// validly signed with it (replaced or altered) is never run as SYSTEM.
    /// </summary>
    public static string InstallScript(string server, string key, string? thumbprint, string? signer = null)
    {
        if (!ServerRx().IsMatch(server)) throw new ArgumentException($"Invalid server address '{server}'.");
        if (!KeyRx().IsMatch(key)) throw new ArgumentException("Invalid enrollment key.");
        if (thumbprint is { Length: > 0 } && !ThumbRx().IsMatch(thumbprint)) throw new ArgumentException("Invalid certificate thumbprint.");
        if (signer is { Length: > 0 } && !ThumbRx().IsMatch(signer)) throw new ArgumentException("Invalid signer thumbprint.");
        signer = signer?.ToUpperInvariant();
        return $$"""
            # ServerGuard agent deployment: computer startup script (runs as SYSTEM). Installs the agent, or updates an older one.
            $ErrorActionPreference = 'Stop'
            $log = Join-Path $env:ProgramData 'ServerGuard Agent\deploy.log'
            New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null
            function Write-Log([string]$m) { Add-Content -Path $log -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $m) }
            try {
                $source = Join-Path $PSScriptRoot 'ServerGuard.Agent.exe'
                $installed = Join-Path $env:ProgramFiles 'ServerGuard Agent\ServerGuard.Agent.exe'
                $service = Get-Service -Name ServerGuardAgent -ErrorAction SilentlyContinue
                if ($service -and (Test-Path $installed)) {
                    $have = [version](Get-Item $installed).VersionInfo.FileVersion
                    $new = [version](Get-Item $source).VersionInfo.FileVersion
                    if ($have -ge $new) { exit 0 }
                    Write-Log "updating agent $have -> $new"
                }
                $copy = Join-Path $env:TEMP 'ServerGuard.Agent.exe'
                Copy-Item -LiteralPath $source -Destination $copy -Force
                if ('{{signer}}') {
                    $sig = Get-AuthenticodeSignature -LiteralPath $copy
                    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne '{{signer}}') {
                        Write-Log ("refused: the agent in NETLOGON is not signed by the ServerGuard publisher ({0} {1})" -f $sig.Status, $sig.SignerCertificate.Thumbprint)
                        Remove-Item -LiteralPath $copy -Force
                        exit 1
                    }
                }
                $arguments = @('install', '--server', '{{server}}', '--key', '{{key}}')
                if ('{{thumbprint}}') { $arguments += @('--thumbprint', '{{thumbprint}}') }
                $output = & $copy @arguments 2>&1 | Out-String
                Write-Log ("install exit {0}: {1}" -f $LASTEXITCODE, $output.Trim())
            } catch {
                Write-Log "failed: $_"
            }
            """;
    }

    // ---------------- deployment ----------------

    private State Load() => JsonFile.Load<State>(_stateFile) ?? new State();

    /// <summary>SYSVOL folder (from the Netlogon service) and the domain's DNS name.</summary>
    private async Task<(string SysvolDomain, string DnsDomain, string DomainDn)> SysvolAsync(CancellationToken ct)
    {
        var info = await domain.GetDomainInfoAsync(ct);
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters");
        var sysvol = key?.GetValue("SysVol") as string ?? throw new InvalidOperationException("This server is not a domain controller (no SYSVOL).");
        var path = Path.Combine(sysvol, info.DnsRoot);
        if (!Directory.Exists(Path.Combine(path, "scripts"))) throw new InvalidOperationException($"SYSVOL scripts folder not found: {path}\\scripts");
        return (path, info.DnsRoot, info.DistinguishedName);
    }

    public async Task<RolloutStatus> DeployAsync(RolloutRequest req, string server, string enrollmentKey, string? thumbprint, string agentExe, CancellationToken ct)
    {
        if (req.TargetDns.Count == 0) throw new ArgumentException("Choose at least one OU (or the domain).");
        if (!File.Exists(agentExe)) throw new InvalidOperationException($"Agent installer not found: {agentExe}");
        // A signed agent is pinned to its signer, so a swapped or altered copy in NETLOGON is not installed.
        var signature = Authenticode.Inspect(agentExe);
        var signer = signature.Valid ? signature.Thumbprint : null;
        var script = InstallScript(server, enrollmentKey, thumbprint, signer);
        var (sysvol, dns, domainDn) = await SysvolAsync(ct);

        // 1. Files in NETLOGON (readable by every domain computer).
        var folder = Path.Combine(sysvol, "scripts", "ServerGuard");
        Directory.CreateDirectory(folder);
        File.Copy(agentExe, Path.Combine(folder, "ServerGuard.Agent.exe"), overwrite: true);
        await File.WriteAllTextAsync(Path.Combine(folder, "install-agent.ps1"), script, new UTF8Encoding(true), ct);
        var scriptUnc = $"\\\\{dns}\\NETLOGON\\ServerGuard\\install-agent.ps1";

        // 2. The GPO (created once) + "always wait for the network at computer startup" so the script runs reliably.
        var state = Load();
        var existing = (await gpo.ListAsync(ct)).FirstOrDefault(g => g.Name.Equals(GpoName, StringComparison.OrdinalIgnoreCase));
        var id = existing?.Id ?? await gpo.CreateAsync(new NewGpoRequest(GpoName, "Installs and updates the ServerGuard agent (startup script). Managed by ServerGuard.", null), ct);
        (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").InWindowsPowerShell().With("Guid", id)
            .With("Key", @"HKLM\Software\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon").With("ValueName", "SyncForegroundPolicy")
            .With("Type", "DWord").With("Value", 1), ct)).EnsureSuccess();

        // 3. The startup script in the GPO (SYSVOL part) ...
        var gpoFolder = Path.Combine(sysvol, "Policies", $"{{{id.ToString().ToUpperInvariant()}}}");
        Directory.CreateDirectory(Path.Combine(gpoFolder, "Machine", "Scripts", "Startup"));
        Directory.CreateDirectory(Path.Combine(gpoFolder, "Machine", "Scripts", "Shutdown"));
        await File.WriteAllTextAsync(Path.Combine(gpoFolder, "Machine", "Scripts", "scripts.ini"), ScriptsIni(scriptUnc), new UnicodeEncoding(false, true), ct);

        // ... and the AD part: register the scripts extension and bump the computer version so clients re-read the GPO.
        var gpoDn = $"CN={{{id.ToString().ToUpperInvariant()}}},CN=Policies,CN=System,{domainDn}";
        var read = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule("ActiveDirectory").With("Identity", gpoDn)
            .With("Properties", new[] { "versionNumber", "gPCMachineExtensionNames" }), ct);
        read.EnsureSuccess();
        var obj = read.Objects.FirstOrDefault() ?? throw new InvalidOperationException($"GPO object not found in AD: {gpoDn}");
        var version = NextMachineVersion(int.TryParse(obj.GetValueOrDefault("versionNumber")?.ToString(), out var v) ? v : 0);
        var extensions = MergeExtensionNames(obj.GetValueOrDefault("gPCMachineExtensionNames")?.ToString(), ScriptsCse);
        (await ps.InvokeAsync(PsCommand.Of("Set-ADObject").FromModule("ActiveDirectory").With("Identity", gpoDn)
            .With("Replace", new System.Collections.Hashtable { ["versionNumber"] = version, ["gPCMachineExtensionNames"] = extensions }), ct)).EnsureSuccess();
        await File.WriteAllTextAsync(Path.Combine(gpoFolder, "GPT.INI"), $"[General]\r\nVersion={version}\r\ndisplayName={GpoName}\r\n", Encoding.ASCII, ct);

        // 4. Links.
        var links = (await gpo.GetLinksAsync(ct)).GetValueOrDefault(id) ?? [];
        foreach (var target in req.TargetDns.Distinct(StringComparer.OrdinalIgnoreCase))
            if (!links.Any(l => l.TargetDn.Equals(target, StringComparison.OrdinalIgnoreCase)))
                await gpo.LinkAsync(id, new LinkRequest(target, true, false), ct);

        state.GpoId = id;
        state.LinkedTo = [.. state.LinkedTo.Union(req.TargetDns, StringComparer.OrdinalIgnoreCase)];
        state.AgentVersion = System.Diagnostics.FileVersionInfo.GetVersionInfo(agentExe).FileVersion;
        state.DeployedUtc = DateTimeOffset.UtcNow;
        JsonFile.Save(_stateFile, state);
        logger.LogInformation("Agent rollout GPO {Id} updated (version {Version}), linked to {Targets}; agent signature: {Signature}", id, version,
            string.Join("; ", state.LinkedTo), signer is null ? signature.Problem : signature.Subject);
        return await StatusAsync(ct);
    }

    public async Task<RolloutStatus> StatusAsync(CancellationToken ct)
    {
        var s = Load();
        string? error = null;
        IReadOnlyList<AdComputer> computers = [];
        try { computers = await directory.GetComputersAsync(ct); }
        catch (Exception ex) when (ex is PowerShellExecutionException or DirectoryValidationException) { error = ex.Message; }
        var withAgent = new HashSet<string>(agents.List().Select(a => a.MachineName), StringComparer.OrdinalIgnoreCase);
        var candidates = computers.Where(c => c.Enabled && !c.DistinguishedName.Contains("OU=Domain Controllers,", StringComparison.OrdinalIgnoreCase)).ToList();
        var missing = candidates.Where(c => !withAgent.Contains(c.Name))
            .Select(c => new MissingAgent(c.Name, c.OperatingSystem, c.LastLogon, c.DistinguishedName)).OrderBy(c => c.Name).ToList();
        return new RolloutStatus(s.GpoId is not null, s.GpoId, s.LinkedTo, s.GpoId is null ? null : "\\\\<domain>\\NETLOGON\\ServerGuard\\install-agent.ps1",
            s.AgentVersion, s.DeployedUtc, candidates.Count, candidates.Count - missing.Count, missing, error);
    }
}
