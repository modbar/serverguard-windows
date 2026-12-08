using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Agent.BitLocker;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Operations;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Operations.Assessment;
using ServerGuard.Operations.BitLocker;
using ServerGuard.Operations.Laps;
using ServerGuard.Operations.Resilience;
using ServerGuard.Operations.Updates;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class BitLockerAgentTests
{
    private static BitLockerVolume Vol(string mp, string type, string status, string protection = "Off", bool removable = false, params string[] keys) =>
        new(mp, type, status, protection, status == "FullyEncrypted" ? 100 : 0, null, removable, keys);

    private static readonly AgentBitLockerOrders All = new(true, true);

    [Fact]
    public void System_drive_first_then_fixed_data_drives_never_removable()
    {
        var plain = new[] { Vol("C:", "OperatingSystem", "FullyDecrypted"), Vol("D:", "Data", "FullyDecrypted"), Vol("E:", "Data", "FullyDecrypted", removable: true) };
        Assert.Equal(("C:", true), BitLockerManager.NextAction(All, tpmReady: true, plain));
        Assert.Null(BitLockerManager.NextAction(All, tpmReady: false, plain));             // no TPM: nothing (no PIN prompts for users)
        Assert.Null(BitLockerManager.NextAction(new(false, false), true, plain));           // not ordered

        // Data drives wait until the system drive is fully encrypted and protected (it holds their auto-unlock key).
        var encrypting = new[] { Vol("C:", "OperatingSystem", "EncryptionInProgress", "On"), Vol("D:", "Data", "FullyDecrypted") };
        Assert.Null(BitLockerManager.NextAction(All, true, encrypting));
        var done = new[] { Vol("C:", "OperatingSystem", "FullyEncrypted", "On"), Vol("E:", "Data", "FullyDecrypted", removable: true), Vol("D:", "Data", "FullyDecrypted") };
        Assert.Equal(("D:", false), BitLockerManager.NextAction(All, true, done));
        Assert.Null(BitLockerManager.NextAction(new(true, false), true, done));
        var suspended = new[] { Vol("C:", "OperatingSystem", "FullyEncrypted", "Off"), Vol("D:", "Data", "FullyDecrypted") };
        Assert.Null(BitLockerManager.NextAction(All, true, suspended));
    }

    [Fact]
    public void Scripts_only_accept_a_drive_letter_and_a_guid()
    {
        Assert.Contains("-TpmProtector", BitLockerManager.SystemScript("C:"));
        Assert.Contains("XtsAes256", BitLockerManager.SystemScript("C:"));
        Assert.Contains("Enable-BitLockerAutoUnlock -MountPoint 'D:'", BitLockerManager.DataScript("D:"));
        Assert.Contains("-KeyProtectorId '{11111111-2222-3333-4444-555555555555}'", BitLockerManager.EscrowScript("C:", "11111111-2222-3333-4444-555555555555"));
        Assert.Throws<ArgumentException>(() => BitLockerManager.SystemScript("C:'; Remove-Item x; '"));
        Assert.Throws<ArgumentException>(() => BitLockerManager.DataScript(@"\\?\Volume{abc}\"));
        Assert.Throws<ArgumentException>(() => BitLockerManager.EscrowScript("C:", "x'}; Format-Volume"));
    }

    [Fact]
    public void Status_output_is_parsed()
    {
        const string output = """
            WARNING: something
            {"tpmPresent":true,"tpmReady":true,"volumes":[{"mountPoint":"C:","type":"OperatingSystem","status":"FullyEncrypted","protection":"On","percent":100,"method":"XtsAes256","removable":false,"keys":["4B5C1D2E-0000-1111-2222-333344445555"]},{"mountPoint":"E:","type":"Data","status":"FullyDecrypted","protection":"Off","percent":0,"method":"None","removable":true,"keys":[]}]}
            """;
        var s = BitLockerManager.ParseStatus(output)!.Value;
        Assert.True(s.Ready);
        Assert.Equal(2, s.Volumes.Count);
        Assert.Equal(["4B5C1D2E-0000-1111-2222-333344445555"], s.Volumes[0].RecoveryKeyIds);
        Assert.Equal("XtsAes256", s.Volumes[0].Method);
        Assert.Null(s.Volumes[1].Method);
        Assert.True(s.Volumes[1].Removable);
        // A single volume is written as an object, a single key as a string.
        var one = BitLockerManager.ParseStatus("""{"tpmPresent":false,"tpmReady":false,"volumes":{"mountPoint":"C:","type":"OperatingSystem","status":"FullyDecrypted","protection":"Off","percent":0,"keys":"ABCDEF01-0000-1111-2222-333344445555"}}""")!.Value;
        Assert.Single(one.Volumes);
        Assert.Single(one.Volumes[0].RecoveryKeyIds);
        Assert.Null(BitLockerManager.ParseStatus("Get-Tpm : access denied"));
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class BitLockerServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-bl-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public BitLockerServiceTests() => JsonFile.DataDirectory = _dir;

    internal static AlertService Alerts() =>
        new(new Notifier(new SecretBox(new FakeMachineProtector()), NullLogger<Notifier>.Instance), TimeProvider.System, NullLogger<AlertService>.Instance);

    private static AgentBitLockerReport Report(string status, string protection = "On", bool tpm = true, string? error = null, params string[] keys) =>
        new(tpm, tpm, [new BitLockerVolume("C:", "OperatingSystem", status, protection, 0, null, false, keys)], keys, error, null, status == "EncryptionInProgress");

    [Fact]
    public void Statuses_most_urgent_first()
    {
        Assert.Equal(BitLockerStatuses.Unknown, BitLockerService.Classify(null, false, null));
        Assert.Equal(BitLockerStatuses.Requested, BitLockerService.Classify(null, true, null));
        Assert.Equal(BitLockerStatuses.NoTpm, BitLockerService.Classify(Report("FullyDecrypted", "Off", tpm: false), false, null));
        Assert.Equal(BitLockerStatuses.NotEncrypted, BitLockerService.Classify(Report("FullyDecrypted", "Off"), false, null));
        Assert.Equal(BitLockerStatuses.Error, BitLockerService.Classify(Report("FullyDecrypted", "Off", error: "boom"), true, null));
        Assert.Equal(BitLockerStatuses.Encrypting, BitLockerService.Classify(Report("EncryptionInProgress"), false, null));
        Assert.Equal(BitLockerStatuses.KeyMissing, BitLockerService.Classify(Report("FullyEncrypted"), false, keysInAd: false));
        Assert.Equal(BitLockerStatuses.Suspended, BitLockerService.Classify(Report("FullyEncrypted", "Off"), false, true));
        Assert.Equal(BitLockerStatuses.Encrypted, BitLockerService.Classify(Report("FullyEncrypted"), false, true));
    }

    [Theory]
    [InlineData("2026-12-07T10:00:00-00:00{4b5c1d2e-0000-1111-2222-333344445555}", "4B5C1D2E-0000-1111-2222-333344445555")]
    [InlineData("no braces", null)]
    public void Key_id_from_the_AD_object_name(string name, string? id) => Assert.Equal(id, BitLockerService.KeyIdOf(name));

    [Fact]
    public void Computer_from_the_recovery_object_dn() =>
        Assert.Equal("CAI-PC-001", BitLockerService.ComputerOf("CN=2026-12-07T10:00:00-00:00{4B5C},CN=CAI-PC-001,OU=Cairo,DC=contoso,DC=com"));

    [Fact]
    public async Task Never_encrypts_before_the_AD_backup_policy_and_skips_servers_unless_asked()
    {
        var ps = new FakeExecutor
        {
            Responder = c => c.Name switch
            {
                "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "DC=contoso,DC=com" }),
                "New-GPO" => FakeExecutor.Ok(new Dictionary<string, object?> { ["Id"] = Guid.NewGuid().ToString() }),
                "Get-GPO" => new PsResult(false, [], ["not found"], [], TimeSpan.Zero),
                _ => FakeExecutor.Ok(),
            },
        };
        var agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        var svc = new BitLockerService(ps, agents, Alerts(), TimeProvider.System);
        var pc = agents.Enroll(new EnrollRequest(agents.EnrollmentKey(), "CAI-PC-001", "CONTOSO", "Windows 11 Pro", "1.8.0"), "10.0.0.5")!;

        Assert.Equal(new AgentBitLockerOrders(false, false), svc.Orders("CAI-PC-001", "Windows 11 Pro"));
        Assert.Throws<InvalidOperationException>(() => svc.SaveSettings(new BitLockerSettings(AutoEncrypt: true)));
        Assert.Throws<InvalidOperationException>(() => svc.RequestEncrypt(new BitLockerEncryptRequest([pc.AgentId])));

        await svc.EnableAsync(new BitLockerEnableRequest(["domain"]), default);
        var values = ps.Commands.Where(c => c.Name == "Set-GPRegistryValue").ToList();
        Assert.Equal(BitLockerService.PolicyValues.Count, values.Count);
        Assert.Contains(values, c => (string)c.Parameters["ValueName"]! == "OSActiveDirectoryBackup" && (int)c.Parameters["Value"]! == 1);
        Assert.Contains(ps.Commands, c => c.Name == "New-GPLink" && (string)c.Parameters["Target"]! == "DC=contoso,DC=com");

        svc.SaveSettings(new BitLockerSettings(AutoEncrypt: true, EncryptDataDrives: true));
        Assert.Equal(new AgentBitLockerOrders(true, true), svc.Orders("CAI-PC-001", "Windows 11 Pro"));
        Assert.Equal(new AgentBitLockerOrders(false, false), svc.Orders("FS01", "Windows Server 2022 Standard"));
        svc.SaveSettings(new BitLockerSettings(AutoEncrypt: false, EncryptDataDrives: false));
        Assert.Equal(1, svc.RequestEncrypt(new BitLockerEncryptRequest([pc.AgentId])));
        Assert.Equal(new AgentBitLockerOrders(true, false), svc.Orders("CAI-PC-001", "Windows 11 Pro"));

        // Once the system drive is no longer plain, the request is done.
        svc.Accept("CAI-PC-001", Report("EncryptionInProgress"));
        Assert.Equal(new AgentBitLockerOrders(false, false), svc.Orders("CAI-PC-001", "Windows 11 Pro"));
    }

    [Fact]
    public async Task Recovery_key_search_needs_a_key_id()
    {
        var ps = new FakeExecutor
        {
            Responder = c => c.Name switch
            {
                "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "DC=contoso,DC=com" }),
                "Get-ADObject" => FakeExecutor.Ok(new Dictionary<string, object?>
                {
                    ["Name"] = "2026-12-07T10:00:00-00:00{4B5C1D2E-0000-1111-2222-333344445555}",
                    ["DistinguishedName"] = "CN=2026-12-07T10:00:00-00:00{4B5C1D2E-0000-1111-2222-333344445555},CN=CAI-PC-001,OU=Cairo,DC=contoso,DC=com",
                    ["msFVE-RecoveryPassword"] = "111111-222222-333333-444444-555555-666666-777777-888888",
                }),
                _ => FakeExecutor.Ok(),
            },
        };
        var svc = new BitLockerService(ps, new AgentRegistry(new SecretBox(new FakeMachineProtector()), TimeProvider.System, NullLogger<AgentRegistry>.Instance), Alerts(), TimeProvider.System);
        await Assert.ThrowsAsync<ArgumentException>(() => svc.FindAsync("4B5C", default));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.FindAsync("4B5C1D2E)(objectClass=*", default));
        var key = Assert.Single(await svc.FindAsync("{4b5c1d2e", default));
        Assert.Equal(("CAI-PC-001", "4B5C1D2E-0000-1111-2222-333344445555"), (key.Computer, key.KeyId));
        Assert.Contains(ps.Commands, c => c.Name == "Get-ADObject" && ((string)c.Parameters["LDAPFilter"]!).Contains("(name=*{4B5C1D2E*)"));
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class AssessmentTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-as-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;
    private static readonly DateTimeOffset Now = new(2026, 12, 7, 10, 0, 0, TimeSpan.Zero);

    public AssessmentTests() => JsonFile.DataDirectory = _dir;

    private static UserFact User(string sam, int lastLogonDaysAgo = 1, bool neverExpires = false, bool notRequired = false, bool noPreAuth = false,
        bool spn = false, bool adminCount = false, string rid = "1105", bool enabled = true, int pwdDaysAgo = 10) =>
        new(sam, $"CN={sam},OU=Staff,DC=contoso,DC=com", enabled, Now.AddDays(-lastLogonDaysAgo), Now.AddDays(-pwdDaysAgo), Now.AddYears(-2), neverExpires, notRequired,
            noPreAuth, false, spn, adminCount, false, $"S-1-5-21-1-2-3-{rid}");

    private static AssessmentInput Clean(IReadOnlyList<UserFact>? users = null, IReadOnlyList<string>? dcWarnings = null) => new(
        users ?? [User("administrator", lastLogonDaysAgo: 60, rid: "500"), User("sara"), User("krbtgt", enabled: false, rid: "502", pwdDaysAgo: 30)],
        [new ComputerFact("DC01", "CN=DC01,OU=Domain Controllers,DC=contoso,DC=com", true, Now, Now.AddYears(-1), true, IsDc: true)],
        ["CN=administrator,OU=Staff,DC=contoso,DC=com"], new HashSet<string>(["CN=administrator,OU=Staff,DC=contoso,DC=com"]), 0, 1,
        new PasswordPolicyFact(14, 5, true), dcWarnings ?? [], true, 10, 10, 10, 10, 0);

    [Fact]
    public void A_healthy_domain_scores_100()
    {
        var r = AssessmentService.Evaluate(Clean(), Now);
        Assert.Empty(r.Findings);
        Assert.Equal((100, "A"), (r.Score, r.Grade));
        Assert.Equal(AssessmentService.AllChecks.Length, r.Passed.Count);
    }

    [Fact]
    public void Risky_accounts_and_settings_are_found_and_scored()
    {
        var users = new List<UserFact>
        {
            User("administrator", rid: "500"),                                   // built-in admin used daily
            User("guest", rid: "501"),                                           // guest enabled
            User("svc-sql", spn: true, adminCount: true, neverExpires: true),    // kerberoastable admin
            User("svc-web", spn: true, neverExpires: true),                      // kerberoastable (not admin): not "never expires" (service)
            User("old.user", lastLogonDaysAgo: 200),                             // stale
            User("asrep.user", noPreAuth: true),
            User("nopass", notRequired: true),
            User("forever", neverExpires: true),
            User("krbtgt", enabled: false, rid: "502", pwdDaysAgo: 900),
        };
        var input = Clean(users, ["single-dc", "single-gc", "replication"]) with
        {
            Computers =
            [
                new ComputerFact("DC01", "CN=DC01,OU=Domain Controllers,DC=contoso,DC=com", true, Now, Now.AddYears(-1), true, true),
                new ComputerFact("APP01", "CN=APP01,DC=contoso", true, Now, Now.AddYears(-1), TrustedForDelegation: true, IsDc: false),
                new ComputerFact("OLD-PC", "CN=OLD-PC,DC=contoso", true, Now.AddDays(-300), Now.AddYears(-3), false, false),
            ],
            Privileged = new HashSet<string>(["CN=administrator,OU=Staff,DC=contoso,DC=com"]),
            ProtectedUsers = 0,
            Policy = new PasswordPolicyFact(7, 0, false),
            LapsEnabled = false,
            BitLockerProtected = 3,
            UpdatesStale = 4,
        };
        var r = AssessmentService.Evaluate(input, Now);
        var ids = r.Findings.Select(f => f.Id).ToHashSet();
        foreach (var id in new[]
                 {
                     "unconstrained-delegation", "asrep", "kerberoast-admin", "kerberoast", "pwd-not-required", "guest-enabled", "builtin-admin-used",
                     "protected-users-empty", "policy-complexity", "policy-lockout", "policy-min-length", "single-dc", "replication", "laps-off",
                     "bitlocker-coverage", "updates-stale", "stale-users", "stale-computers", "pwd-never-expires", "krbtgt-old",
                 })
            Assert.Contains(id, ids);
        Assert.DoesNotContain("single-gc", ids);                                  // covered by single-dc
        Assert.Equal(["APP01"], r.Findings.Single(f => f.Id == "unconstrained-delegation").Items.Select(x => x.Name)); // DCs are expected to have it
        Assert.Equal(["old.user"], r.Findings.Single(f => f.Id == "stale-users").Items.Select(x => x.Name)); // built-in admin/guest not listed as stale
        Assert.Equal(["forever"], r.Findings.Single(f => f.Id == "pwd-never-expires").Items.Select(x => x.Name));
        Assert.Equal("critical", r.Findings[0].Severity);                         // most severe first
        Assert.Equal(0, r.Score);
        Assert.Equal("F", r.Grade);
        Assert.Equal("require-preauth", r.Findings.Single(f => f.Id == "asrep").Fix);
    }

    [Fact]
    public async Task Fixes_touch_only_objects_from_the_latest_report()
    {
        var ps = new FakeExecutor
        {
            Responder = c => c.Name switch
            {
                "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DomainSID"] = "S-1-5-21-1-2-3", ["DistinguishedName"] = "DC=contoso,DC=com" }),
                "Get-ADUser" => FakeExecutor.Ok(
                    new Dictionary<string, object?> { ["SamAccountName"] = "old.user", ["DistinguishedName"] = "CN=old.user,DC=contoso,DC=com", ["Enabled"] = true,
                        ["LastLogonDate"] = DateTime.UtcNow.AddDays(-200), ["whenCreated"] = DateTime.UtcNow.AddYears(-2), ["SID"] = "S-1-5-21-1-2-3-1200" },
                    new Dictionary<string, object?> { ["SamAccountName"] = "sara", ["DistinguishedName"] = "CN=sara,DC=contoso,DC=com", ["Enabled"] = true,
                        ["LastLogonDate"] = DateTime.UtcNow, ["whenCreated"] = DateTime.UtcNow.AddYears(-2), ["SID"] = "S-1-5-21-1-2-3-1201" }),
                "Get-ADDefaultDomainPasswordPolicy" => FakeExecutor.Ok(new Dictionary<string, object?> { ["MinPasswordLength"] = 14, ["LockoutThreshold"] = 5, ["ComplexityEnabled"] = true }),
                _ => FakeExecutor.Ok(),
            },
        };
        var agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        var alerts = BitLockerServiceTests.Alerts();
        var svc = new AssessmentService(ps, new LapsService(ps, agents), new DcHealthService(ps), new BitLockerService(ps, agents, alerts, TimeProvider.System),
            new UpdatesService(agents, alerts, TimeProvider.System), alerts, TimeProvider.System);

        await Assert.ThrowsAsync<InvalidOperationException>(() => svc.FixAsync(new FixRequest("disable-stale-users", null), default)); // no report yet
        var report = await svc.RunAsync(default);
        Assert.Null(report.Error);
        Assert.Equal(["old.user"], report.Findings.Single(f => f.Id == "stale-users").Items.Select(x => x.Name));
        Assert.Single(report.History!);

        await Assert.ThrowsAsync<ArgumentException>(() => svc.FixAsync(new FixRequest("delete-everything", null), default));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.FixAsync(new FixRequest("disable-stale-users", ["CN=sara,DC=contoso,DC=com"]), default)); // not in the report
        var fixedResult = await svc.FixAsync(new FixRequest("disable-stale-users", null), default);
        Assert.Equal(["old.user"], fixedResult.Done);
        var disabled = Assert.Single(ps.Commands, c => c.Name == "Disable-ADAccount");
        Assert.Equal("CN=old.user,DC=contoso,DC=com", disabled.Parameters["Identity"]);
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}
