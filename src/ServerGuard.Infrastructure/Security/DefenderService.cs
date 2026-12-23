using ServerGuard.Core.Execution;

namespace ServerGuard.Infrastructure.Security;

public sealed record DefenderOverview(
    bool Available, bool AntivirusEnabled, bool RealTimeProtection, bool BehaviorMonitor, bool IoavProtection, bool TamperProtected,
    int SignatureAgeDays, string? SignatureVersion, string? EngineVersion, DateTimeOffset? QuickScanEnd, DateTimeOffset? FullScanEnd,
    string? CloudProtection, string? Pua, string? NetworkProtection, string? ControlledFolderAccess, int AsrRulesEnabled, string? Error);

/// <param name="Category">The kind of threat, from <see cref="ServerGuard.Core.Security.ThreatCategories"/> (e.g. ransomware, trojan, pua).</param>
public sealed record ThreatInfo(string ThreatId, string? Name, string? Severity, DateTimeOffset? Detected, bool Resolved, IReadOnlyList<string> Resources, string? User, string? Process,
    string Category);

/// <summary>Microsoft Defender on the server (Defender module). Agents get scans/updates through agent commands.</summary>
public sealed class DefenderService(IPowerShellExecutor ps)
{
    /// <summary>Recommended Attack Surface Reduction rules (Microsoft baseline). PSExec/WMI blocking is excluded: it breaks remote management.</summary>
    public static readonly IReadOnlyDictionary<string, string> RecommendedAsr = new Dictionary<string, string>
    {
        ["BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550"] = "Block executable content from email and webmail",
        ["D4F940AB-401B-4EFC-AADC-AD5F3C50688A"] = "Block Office apps from creating child processes",
        ["3B576869-A4EC-4529-8536-B80A7769E899"] = "Block Office apps from creating executable content",
        ["75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84"] = "Block Office apps from injecting code into other processes",
        ["D3E037E1-3EB8-44C8-A917-57927947596D"] = "Block JavaScript/VBScript from launching downloaded executables",
        ["5BEB7EFE-FD9A-4556-801D-275E5FFC04CC"] = "Block execution of potentially obfuscated scripts",
        ["92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B"] = "Block Win32 API calls from Office macros",
        ["9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2"] = "Block credential stealing from LSASS",
        ["E6DB77E5-3DF2-4CF1-B95A-636979351E5B"] = "Block persistence through WMI event subscription",
        ["C1DB55AB-C21A-4637-BB3F-A12568109D35"] = "Use advanced protection against ransomware",
        ["56A863A9-875E-4185-98A7-B882C64B5CE5"] = "Block abuse of exploited vulnerable signed drivers",
        ["B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4"] = "Block untrusted and unsigned processes that run from USB",
    };

    public async Task<DefenderOverview> StatusAsync(CancellationToken ct = default)
    {
        var s = await ps.InvokeAsync(PsCommand.Of("Get-MpComputerStatus"), ct);
        if (!s.Success || s.Objects.Count == 0)
            return new DefenderOverview(false, false, false, false, false, false, 0, null, null, null, null, null, null, null, null, 0,
                string.Join(" ", s.Errors));
        var p = (await ps.InvokeAsync(PsCommand.Of("Get-MpPreference"), ct)).Objects.FirstOrDefault() ?? new Dictionary<string, object?>();
        var o = s.Objects[0];
        var actions = p.List("AttackSurfaceReductionRules_Actions");
        return new DefenderOverview(true, o.Bool("AntivirusEnabled"), o.Bool("RealTimeProtectionEnabled"), o.Bool("BehaviorMonitorEnabled"),
            o.Bool("IoavProtectionEnabled"), o.Bool("IsTamperProtected"), o.Int("AntivirusSignatureAge") ?? 0, o.Str("AntivirusSignatureVersion"),
            o.Str("AMEngineVersion"), o.Date("QuickScanEndTime"), o.Date("FullScanEndTime"),
            Level(p.Str("MAPSReporting"), "0", "Disabled", "1", "Basic", "2", "Advanced"),
            Level(p.Str("PUAProtection"), "0", "Disabled", "1", "Enabled", "2", "AuditMode"),
            Level(p.Str("EnableNetworkProtection"), "0", "Disabled", "1", "Enabled", "2", "AuditMode"),
            Level(p.Str("EnableControlledFolderAccess"), "0", "Disabled", "1", "Enabled", "2", "AuditMode"),
            actions.Count(a => a is "1" or "Enabled"), null);
    }

    private static string? Level(string? v, params string[] map)
    {
        for (var i = 0; i + 1 < map.Length; i += 2) if (v == map[i]) return map[i + 1];
        return v;
    }

    public async Task<IReadOnlyList<ThreatInfo>> ThreatsAsync(CancellationToken ct = default)
    {
        var det = await ps.InvokeAsync(PsCommand.Of("Get-MpThreatDetection"), ct);
        var names = (await ps.InvokeAsync(PsCommand.Of("Get-MpThreat"), ct)).Objects
            .GroupBy(t => t.Str("ThreatID") ?? "").ToDictionary(g => g.Key, g => g.First());
        return det.Objects.Select(d =>
        {
            var id = d.Str("ThreatID") ?? "";
            names.TryGetValue(id, out var t);
            return new ThreatInfo(id, t?.Str("ThreatName"), t?.Str("SeverityID") switch { "5" => "Severe", "4" => "High", "2" => "Moderate", "1" => "Low", var x => x },
                d.Date("InitialDetectionTime"), d.Bool("ActionSuccess"), d.List("Resources"), d.Str("DomainUser"), d.Str("ProcessName"),
                ServerGuard.Core.Security.ThreatCategories.Of(t?.Str("ThreatName")));
        }).OrderByDescending(t => t.Detected).Take(200).ToList();
    }

    public Task<PsResult> ScanAsync(bool full, CancellationToken ct = default) =>
        ps.InvokeAsync(PsCommand.Of("Start-MpScan").With("ScanType", full ? "FullScan" : "QuickScan").WithTimeout(TimeSpan.FromHours(full ? 12 : 2)), ct);

    /// <summary>Removes every active threat on this server (Remove-MpThreat) and returns the threats still active after it.</summary>
    public async Task<(PsResult Result, IReadOnlyList<ThreatInfo> Left)> RemoveThreatsAsync(CancellationToken ct = default)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Remove-MpThreat").WithTimeout(TimeSpan.FromMinutes(10)), ct);
        await Task.Delay(TimeSpan.FromSeconds(5), ct);
        var left = (await ThreatsAsync(ct)).Where(t => !t.Resolved).ToList();
        return (r, left);
    }

    public Task<PsResult> UpdateSignaturesAsync(CancellationToken ct = default) =>
        ps.InvokeAsync(PsCommand.Of("Update-MpSignature").WithTimeout(TimeSpan.FromMinutes(20)), ct);

    /// <summary>
    /// Recommended protection: real-time + behavior + cloud (Advanced, safe samples), PUA block, network protection,
    /// ASR rules (Block or Audit) and Controlled Folder Access (Audit by default on servers: it can block legitimate apps).
    /// </summary>
    public async Task HardenAsync(bool asrBlock, string controlledFolderAccess, CancellationToken ct = default)
    {
        if (controlledFolderAccess is not ("Disabled" or "AuditMode" or "Enabled")) throw new ArgumentException("Invalid Controlled Folder Access mode.");
        var asrAction = asrBlock ? "Enabled" : "AuditMode";
        var r = await ps.InvokeSequenceAsync([
            PsCommand.Of("Set-MpPreference")
                .With("DisableRealtimeMonitoring", false).With("DisableBehaviorMonitoring", false).With("DisableIOAVProtection", false)
                .With("MAPSReporting", "Advanced").With("SubmitSamplesConsent", "SendSafeSamples").With("PUAProtection", "Enabled")
                .With("EnableNetworkProtection", "Enabled").With("EnableControlledFolderAccess", controlledFolderAccess),
            PsCommand.Of("Add-MpPreference")
                .With("AttackSurfaceReductionRules_Ids", RecommendedAsr.Keys.ToArray())
                .With("AttackSurfaceReductionRules_Actions", RecommendedAsr.Keys.Select(_ => asrAction).ToArray()),
        ], ct);
        r.EnsureSuccess();
    }

    public async Task SetRealTimeAsync(bool on, CancellationToken ct = default) =>
        (await ps.InvokeAsync(PsCommand.Of("Set-MpPreference").With("DisableRealtimeMonitoring", !on), ct)).EnsureSuccess();
}
