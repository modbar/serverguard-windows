using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Agent.CredentialProtection;
using ServerGuard.Core.CredentialProtection;
using ServerGuard.Core.Execution;
using ServerGuard.CredentialProtection;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Storage;
using M = ServerGuard.Agent.CredentialProtection.CredentialProtectionManager;

namespace ServerGuard.Core.Tests;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
internal sealed class FakeRegistry : IRegistryStore
{
    public Dictionary<string, int> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
    public int Writes { get; private set; }
    public int? Get(string key, string name) => Values.TryGetValue(key + "|" + name, out var v) ? v : null;
    public void Set(string key, string name, int value) { Values[key + "|" + name] = value; Writes++; }
    public void Delete(string key, string name) { Values.Remove(key + "|" + name); Writes++; }
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class CredentialProtectionAgentTests
{
    private static readonly M.Facts Pc = new(22631, false, true, true);

    [Fact]
    public void Audit_then_enforce_then_off_restores_originals()
    {
        var reg = new FakeRegistry();
        reg.Set(M.WDigestKey, "UseLogonCredential", 1); // someone turned WDigest on
        var state = new M.State();

        Assert.True(M.Apply(M.Desired(new AgentCredentialOrders(true, LsaModes.Audit, false, true), Pc), reg, state));
        Assert.Equal(8, reg.Get(M.IfeoKey, "AuditLevel"));
        Assert.Null(reg.Get(M.LsaKey, "RunAsPPL"));
        Assert.Equal(0, reg.Get(M.WDigestKey, "UseLogonCredential"));

        Assert.True(M.Apply(M.Desired(new AgentCredentialOrders(true, LsaModes.Enforce, true, true), Pc), reg, state));
        Assert.Equal(2, reg.Get(M.LsaKey, "RunAsPPL")); // 22H2+: no UEFI lock
        Assert.Null(reg.Get(M.IfeoKey, "AuditLevel"));
        Assert.Equal(1, reg.Get(M.DeviceGuardKey, "EnableVirtualizationBasedSecurity"));
        Assert.Equal(2, reg.Get(M.LsaKey, "LsaCfgFlags"));

        var writes = reg.Writes;
        Assert.False(M.Apply(M.Desired(new AgentCredentialOrders(true, LsaModes.Enforce, true, true), Pc), reg, state)); // idempotent
        Assert.Equal(writes, reg.Writes);

        M.Apply(M.Desired(new AgentCredentialOrders(false, LsaModes.Off, false, false), Pc), reg, state);
        Assert.Equal(1, reg.Get(M.WDigestKey, "UseLogonCredential")); // original value put back
        Assert.Single(reg.Values);
        Assert.Empty(state.Originals);
    }

    [Fact]
    public void Values_set_by_someone_else_are_left_alone()
    {
        var reg = new FakeRegistry();
        reg.Set(M.LsaKey, "RunAsPPL", 2); // already protected by a GPO
        var state = new M.State();
        Assert.False(M.Apply(M.Desired(new AgentCredentialOrders(true, LsaModes.Enforce, false, false), Pc), reg, state));
        M.Apply(M.Desired(new AgentCredentialOrders(false, LsaModes.Off, false, false), Pc), reg, state);
        Assert.Equal(2, reg.Get(M.LsaKey, "RunAsPPL"));
    }

    [Fact]
    public void Credential_guard_skipped_where_it_cannot_run()
    {
        var on = new AgentCredentialOrders(true, LsaModes.Off, true, false);
        string? Vbs(M.Facts f) => M.Desired(on, f).Single(c => c.Name == "EnableVirtualizationBasedSecurity").Value?.ToString();
        Assert.Equal("1", Vbs(Pc));
        Assert.Null(Vbs(Pc with { IsDomainController = true }));
        Assert.Null(Vbs(Pc with { EditionSupported = false }));
        Assert.Null(Vbs(Pc with { VbsCapable = false }));
        Assert.Equal("1", Vbs(Pc with { VbsCapable = null })); // unknown: try
        Assert.Equal(1, M.Desired(new AgentCredentialOrders(true, LsaModes.Enforce, false, false), Pc with { Build = 19045 }).Single(c => c.Name == "RunAsPPL").Value);
    }

    [Fact]
    public void Parses_probe_and_events()
    {
        var p = M.ParseProbe("""
            noise
            {"dg":true,"running":[1,2],"configured":[1],"vbs":2,"avail":[1,2,3],"caption":"Microsoft Windows 11 Enterprise","ptype":1,"sb":true,"tpm":true}
            """);
        Assert.True(p.CgRunning && p.CgConfigured && p.VbsRunning && p.EditionSupported);
        Assert.True(p.VbsCapable);
        Assert.False(p.IsDc);
        var pro = M.ParseProbe("""{"dg":false,"running":[],"configured":[],"vbs":0,"avail":[],"caption":"Microsoft Windows 10 Pro","ptype":1,"sb":null,"tpm":false}""");
        Assert.False(pro.EditionSupported);
        Assert.Null(pro.VbsCapable);
        Assert.Null(pro.SecureBoot);
        Assert.True(M.ParseProbe("""{"dg":true,"caption":"Microsoft Windows Server 2022 Standard","ptype":2}""").IsDc);

        var (last, events) = M.ParseEvents("""{"last":91,"events":[{"r":90,"at":"2026-12-08T10:00:00Z","id":3065,"file":"C:\\Windows\\System32\\vendorpf.dll"},{"r":91,"at":"2026-12-08T10:01:00Z","id":3033,"file":"C:\\x\\old.dll"}]}""");
        Assert.Equal(91, last);
        Assert.False(events[0].Blocked);
        Assert.True(events[1].Blocked);
        Assert.Empty(M.ParseEvents("garbage").Events);
    }
}

[Collection("JsonFile")]
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class CredentialProtectionServiceTests : IDisposable
{
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _dir = new();

    public CredentialProtectionServiceTests() => JsonFile.DataDirectory = _dir.Path;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }

    [Fact]
    public void Orders_targeting()
    {
        var s = new CredentialSettings(LsaModes.Enforce, LsaEnforceOnly: ["PC-1"], CredentialGuard: true, CredentialGuardOnly: ["PC-2"], DisableWDigest: true, Excluded: ["PC-9"]);
        Assert.Equal(new AgentCredentialOrders(true, LsaModes.Enforce, false, true), CredentialProtectionService.OrdersFor(s, "pc-1", "Windows 11 Enterprise"));
        Assert.Equal(new AgentCredentialOrders(true, LsaModes.Audit, true, true), CredentialProtectionService.OrdersFor(s, "PC-2", "Windows 11 Enterprise"));
        Assert.False(CredentialProtectionService.OrdersFor(s, "PC-9", null).Managed);
        Assert.False(CredentialProtectionService.OrdersFor(s, "DC1", "Windows Server 2022 Standard").Managed);
        Assert.True(CredentialProtectionService.OrdersFor(s with { IncludeServers = true }, "DC1", "Windows Server 2022 Standard").Managed);
        Assert.False(CredentialProtectionService.OrdersFor(new CredentialSettings(), "PC-1", null).Managed); // defaults change nothing
    }

    [Fact]
    public void Settings_events_and_overview()
    {
        var agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        var svc = new CredentialProtectionService(agents, BitLockerServiceTests.Alerts(), TimeProvider.System);
        Assert.Throws<ArgumentException>(() => svc.SaveSettings(new CredentialSettings(LsaModes.Enforce)));
        Assert.Throws<ArgumentException>(() => svc.SaveSettings(new CredentialSettings("bogus")));
        svc.SaveSettings(new CredentialSettings(LsaModes.Audit, DisableWDigest: true, Excluded: [" PC-9 ", "pc-9"]));
        Assert.Single(svc.Overview().Settings.Skip);
        svc.SaveSettings(new CredentialSettings(LsaModes.Enforce, DisableWDigest: true));

        var report = new AgentCredentialReport(true, LsaModes.Audit, false, false, true, false, false, false, true, true, true, "Windows 11 Enterprise", true, false, true, false, null, 22631,
            [new(DateTimeOffset.UtcNow, false, 3065, @"C:\Windows\System32\vendorpf.dll"), new(DateTimeOffset.UtcNow, false, 3066, @"c:\windows\system32\VENDORPF.dll")]);
        svc.Accept("PC-1", report);
        var g = Assert.Single(svc.Overview().LsaEvents);
        Assert.Equal(2, g.Count);
        Assert.Equal(0, g.Blocked);

        Assert.False(CredentialProtectionService.Matches(svc.Orders("PC-1", "Windows 11 Enterprise"), report)); // wants enforce, has audit
        Assert.True(CredentialProtectionService.Matches(svc.Orders("PC-1", "Windows 11 Enterprise"), report with { LsaConfigured = true, LsaAudit = false }));
        Assert.True(CredentialProtectionService.Matches(new AgentCredentialOrders(true, LsaModes.Off, true, false), report with { EditionSupported = false })); // CG impossible: not pending

        svc.ClearEvents();
        Assert.Empty(svc.Overview().LsaEvents);
    }
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class AuthSiloTests
{
    [Fact]
    public void Domain_level_and_request_checks()
    {
        Assert.False(AuthSiloService.SupportsSilos("Windows2012Domain"));
        Assert.True(AuthSiloService.SupportsSilos("Windows2012R2Domain"));
        Assert.True(AuthSiloService.SupportsSilos("Windows2016Domain"));
        Assert.False(AuthSiloService.SupportsSilos(null));

        Assert.Throws<ArgumentException>(() => AuthSiloService.ValidateRequest(new SiloRequest([], 10), true, false, true));
        Assert.Throws<ArgumentException>(() => AuthSiloService.ValidateRequest(new SiloRequest([], Enforce: true), false, false, true)); // audit first
        Assert.Throws<ArgumentException>(() => AuthSiloService.ValidateRequest(new SiloRequest([], Enforce: true), true, false, false)); // armoring first
        AuthSiloService.ValidateRequest(new SiloRequest([], Enforce: true), true, false, true);
        AuthSiloService.ValidateRequest(new SiloRequest([], Enforce: true), true, true, false); // already enforced: member edits allowed

        var members = new[] { new SiloMember("CN=adm1,OU=T0,DC=c,DC=l", "adm1", "adm1", "user", true, true) };
        Assert.Equal(["breakglass"], AuthSiloService.BreakGlass([("CN=adm1,OU=T0,DC=c,DC=l", "adm1"), ("CN=breakglass,CN=Users,DC=c,DC=l", "breakglass")], members));
        Assert.Equal("adm1", AuthSiloService.NameOf("CN=adm1,OU=T0,DC=c,DC=l"));
    }

    [Fact]
    public async Task Enforce_refused_without_break_glass_account()
    {
        var ps = new FakeExecutor
        {
            Responder = c => c.Name switch
            {
                "Get-ADAuthenticationPolicySilo" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "CN=SG-Tier0,CN=AuthN Silos", ["Enforce"] = false }),
                "Get-GPO" => FakeExecutor.Ok(new Dictionary<string, object?> { ["Id"] = Guid.NewGuid().ToString() }),
                "Get-ADObject" when c.Parameters.ContainsKey("LDAPFilter") && ((string)c.Parameters["LDAPFilter"]!).Contains("adm1") =>
                    FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "CN=adm1,DC=c,DC=l", ["ObjectClass"] = "user", ["sAMAccountName"] = "adm1" }),
                "Get-ADObject" when c.Parameters.ContainsKey("LDAPFilter") && ((string)c.Parameters["LDAPFilter"]!).Contains("DC1") =>
                    FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "CN=DC1,OU=Domain Controllers,DC=c,DC=l", ["ObjectClass"] = "computer", ["sAMAccountName"] = "DC1$" }),
                "Get-ADGroupMember" => FakeExecutor.Ok(new Dictionary<string, object?> { ["distinguishedName"] = "CN=adm1,DC=c,DC=l", ["objectClass"] = "user", ["Name"] = "adm1" }),
                _ => FakeExecutor.Ok(),
            },
        };
        var svc = new AuthSiloService(ps);
        var ex = await Assert.ThrowsAsync<ArgumentException>(() => svc.SaveAsync(new SiloRequest(["adm1", "DC1"], Enforce: true), default));
        Assert.Contains("break-glass", ex.Message);
        Assert.DoesNotContain(ps.Commands, c => c.Name.StartsWith("Set-", StringComparison.Ordinal) || c.Name.StartsWith("New-", StringComparison.Ordinal));
        Assert.Contains(ps.Commands, c => c.Name == "Get-ADObject" && ((string)c.Parameters["LDAPFilter"]!).Contains(@"(sAMAccountName=DC1$)"));
    }
}
