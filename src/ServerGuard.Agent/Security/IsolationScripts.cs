using System.Text;
using System.Text.Json;

namespace ServerGuard.Agent.Security;

/// <summary>A firewall profile as it was before isolation (values as Get-NetFirewallProfile prints them).</summary>
public sealed record ProfileSetting(string Name, string Enabled, string DefaultInbound, string DefaultOutbound);

/// <summary>The firewall before isolation: the profiles and the local allow rules that were on.</summary>
public sealed record FirewallSnapshot(IReadOnlyList<ProfileSetting> Profiles, IReadOnlyList<string> Rules)
{
    /// <summary>Reads the JSON of <see cref="IsolationScripts.Capture"/>; PowerShell prints a single item without the array.</summary>
    public static FirewallSnapshot Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var profiles = Items(root.GetProperty("Profiles")).Select(p => new ProfileSetting(
            Str(p, "Name"), Str(p, "Enabled"), Str(p, "DefaultInbound"), Str(p, "DefaultOutbound"))).ToList();
        var rules = root.TryGetProperty("Rules", out var r) ? Items(r).Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList() : [];
        return new(profiles, rules);
    }

    private static IEnumerable<JsonElement> Items(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Array => e.EnumerateArray(),
        JsonValueKind.Null or JsonValueKind.Undefined => [],
        _ => [e],
    };

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) ? (v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.ToString()) : "";
}

/// <summary>
/// Isolation saved on disk: what to put back, what is reachable now, and whether the server was reached since (until then a
/// lockout is assumed possible and the isolation undoes itself after <see cref="RollbackAfter"/>).
/// </summary>
public sealed record IsolationSaved(
    IReadOnlyList<ProfileSetting> Profiles, IReadOnlyList<string> DisabledRules, DateTimeOffset Since, string? By,
    IReadOnlyList<string> Allowed, Guid CommandId, bool Confirmed)
{
    public static readonly TimeSpan RollbackAfter = TimeSpan.FromMinutes(15);

    /// <summary>A new isolation keeps the firewall saved by an earlier one: that is the state to go back to.</summary>
    public static IsolationSaved Next(IsolationSaved? existing, FirewallSnapshot? captured, IReadOnlyList<string> allowed, Guid commandId, string? by, DateTimeOffset now) =>
        existing is not null
            ? existing with { Allowed = allowed, CommandId = commandId, By = by, Since = now, Confirmed = false }
            : new(captured?.Profiles ?? [], captured?.Rules ?? [], now, by, allowed, commandId, false);

    public bool ShouldRollBack(DateTimeOffset now) => !Confirmed && now - Since > RollbackAfter;
}

/// <summary>The fixed PowerShell the agent runs; the only inputs are IP addresses, rule names and paths, all quoted.</summary>
public static class IsolationScripts
{
    public const string Group = "ServerGuard Isolation";
    /// <summary>Windows' "Core Networking" group (DHCP, DNS client, IPv6 neighbor discovery): kept on so the PC keeps its address.</summary>
    private const string CoreNetworking = "@FirewallAPI.dll,-25000";

    private static readonly HashSet<string> Profiles = new(["Domain", "Private", "Public"], StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> Booleans = new(["True", "False", "NotConfigured"], StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> Actions = new(["Allow", "Block", "NotConfigured"], StringComparer.OrdinalIgnoreCase);

    public static string Quote(string s) => "'" + s.Replace("'", "''") + "'";

    private static string List(IEnumerable<string> items) => "@(" + string.Join(",", items.Select(Quote)) + ")";

    public static string Capture() => $$"""
        $ErrorActionPreference = 'Stop'
        $p = @(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {
          [pscustomobject]@{ Name = [string]$_.Name; Enabled = [string]$_.Enabled; DefaultInbound = [string]$_.DefaultInboundAction; DefaultOutbound = [string]$_.DefaultOutboundAction } })
        $r = @(Get-NetFirewallRule -PolicyStore PersistentStore -Enabled True -Action Allow |
          Where-Object { $_.Group -ne {{Quote(Group)}} -and $_.Group -ne {{Quote(CoreNetworking)}} } | ForEach-Object { [string]$_.Name })
        [pscustomobject]@{ Profiles = $p; Rules = $r } | ConvertTo-Json -Depth 4 -Compress
        """;

    public static string Apply(IReadOnlyList<string> allowed, IReadOnlyList<string> disableRules, string? zeroTierExe, string agentExe)
    {
        if (allowed.Count == 0) throw new ArgumentException("Nothing would stay reachable.");
        var sb = new StringBuilder();
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine($"Remove-NetFirewallRule -PolicyStore PersistentStore -Group {Quote(Group)} -ErrorAction SilentlyContinue");
        sb.AppendLine($"$ips = {List(allowed)}");
        sb.AppendLine($"New-NetFirewallRule -PolicyStore PersistentStore -Group {Quote(Group)} -Name 'ServerGuardIsolation-Out' -DisplayName 'ServerGuard Isolation: servers (out)' -Direction Outbound -Action Allow -RemoteAddress $ips | Out-Null");
        sb.AppendLine($"New-NetFirewallRule -PolicyStore PersistentStore -Group {Quote(Group)} -Name 'ServerGuardIsolation-In' -DisplayName 'ServerGuard Isolation: servers (in)' -Direction Inbound -Action Allow -RemoteAddress $ips | Out-Null");
        sb.AppendLine($"New-NetFirewallRule -PolicyStore PersistentStore -Group {Quote(Group)} -Name 'ServerGuardIsolation-Agent' -DisplayName 'ServerGuard Isolation: agent' -Direction Outbound -Action Allow -Program {Quote(agentExe)} | Out-Null");
        if (!string.IsNullOrWhiteSpace(zeroTierExe))
            sb.AppendLine($"New-NetFirewallRule -PolicyStore PersistentStore -Group {Quote(Group)} -Name 'ServerGuardIsolation-ZeroTier' -DisplayName 'ServerGuard Isolation: ZeroTier' -Direction Outbound -Action Allow -Program {Quote(zeroTierExe)} | Out-Null");
        if (disableRules.Count > 0)
            sb.AppendLine($"Disable-NetFirewallRule -PolicyStore PersistentStore -Name {List(disableRules)} -ErrorAction SilentlyContinue");
        sb.AppendLine("Set-NetFirewallProfile -PolicyStore PersistentStore -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block");
        sb.AppendLine("'isolated'");
        return sb.ToString();
    }

    public static string Restore(IsolationSaved saved)
    {
        var sb = new StringBuilder();
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        foreach (var p in saved.Profiles)
        {
            if (!Profiles.Contains(p.Name) || !Booleans.Contains(p.Enabled) || !Actions.Contains(p.DefaultInbound) || !Actions.Contains(p.DefaultOutbound))
                throw new ArgumentException($"Unexpected firewall profile value in the saved state: {p}");
            sb.AppendLine($"Set-NetFirewallProfile -PolicyStore PersistentStore -Name {Quote(p.Name)} -Enabled {p.Enabled} -DefaultInboundAction {p.DefaultInbound} -DefaultOutboundAction {p.DefaultOutbound}");
        }
        if (saved.DisabledRules.Count > 0)
            sb.AppendLine($"Enable-NetFirewallRule -PolicyStore PersistentStore -Name {List(saved.DisabledRules)} -ErrorAction SilentlyContinue");
        sb.AppendLine($"Remove-NetFirewallRule -PolicyStore PersistentStore -Group {Quote(Group)} -ErrorAction SilentlyContinue");
        sb.AppendLine("'restored'");
        return sb.ToString();
    }
}
