using System.Diagnostics;
using System.Runtime.Versioning;
using System.Xml.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Agent.AppControl;
using ServerGuard.AppControl;
using ServerGuard.Core.AppControl;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

public class AppControlPolicyBuilderTests
{
    private static readonly XNamespace Ns = AppControlPolicyBuilder.Ns;

    // Shape of Microsoft's DefaultWindows example (trimmed).
    private const string Template = """
        <?xml version="1.0" encoding="utf-8"?>
        <SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
          <VersionEx>10.0.0.0</VersionEx>
          <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>
          <PolicyID>{A244370E-44C9-4C06-B551-F6016E563076}</PolicyID>
          <BasePolicyID>{A244370E-44C9-4C06-B551-F6016E563076}</BasePolicyID>
          <Rules>
            <Rule><Option>Enabled:Unsigned System Integrity Policy</Option></Rule>
            <Rule><Option>Enabled:Audit Mode</Option></Rule>
            <Rule><Option>Enabled:UMCI</Option></Rule>
          </Rules>
          <EKUs />
          <FileRules />
          <Signers>
            <Signer ID="ID_SIGNER_WINDOWS" Name="Microsoft Product Root"><CertRoot Type="Wellknown" Value="06" /></Signer>
          </Signers>
          <SigningScenarios>
            <SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1" FriendlyName="Kernel"><ProductSigners /></SigningScenario>
            <SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_WINDOWS" FriendlyName="User">
              <ProductSigners><AllowedSigners><AllowedSigner SignerId="ID_SIGNER_WINDOWS" /></AllowedSigners></ProductSigners>
            </SigningScenario>
          </SigningScenarios>
          <UpdatePolicySigners />
          <CiSigners><CiSigner SignerId="ID_SIGNER_WINDOWS" /></CiSigners>
          <HvciOptions>0</HvciOptions>
        </SiPolicy>
        """;

    private static readonly Guid Id = Guid.Parse("11111111-2222-3333-4444-555555555555");

    private static AppControlRule Rule(string kind, string name, string? pub = null, string? tbs = null, string? sha = null, string? path = null) =>
        new(Guid.NewGuid(), kind, name, pub, "Contoso CA", tbs, sha, null, path, "admin", DateTimeOffset.UtcNow);

    private static List<string?> Options(XDocument d) => [.. d.Root!.Element(Ns + "Rules")!.Elements(Ns + "Rule").Select(r => r.Element(Ns + "Option")?.Value)];

    [Fact]
    public void Enforce_build_sets_identity_and_removes_audit()
    {
        var d = XDocument.Parse(AppControlPolicyBuilder.Build(Template, new(Id, 7, Audit: false, AllowProgramFiles: true, UseIsg: false), []));
        Assert.Equal("{11111111-2222-3333-4444-555555555555}", d.Root!.Element(Ns + "PolicyID")!.Value);
        Assert.Equal("{11111111-2222-3333-4444-555555555555}", d.Root.Element(Ns + "BasePolicyID")!.Value);
        Assert.Equal("10.0.7.0", d.Root.Element(Ns + "VersionEx")!.Value);
        var opts = Options(d);
        Assert.DoesNotContain(AppControlPolicyBuilder.AuditOption, opts);
        foreach (var o in AppControlPolicyBuilder.AlwaysOptions) Assert.Single(opts, x => x == o);
        Assert.Equal(2, d.Descendants(Ns + "Allow").Count(a => ((string?)a.Attribute("FilePath"))?.Contains("Program Files") == true));
        Assert.Contains(d.Descendants(Ns + "String"), s => s.Value == AppControlPolicyBuilder.PolicyName);
    }

    [Fact]
    public void Audit_build_keeps_audit_and_adds_rules_in_the_user_scenario()
    {
        var tbs = new string('A', 64);
        var d = XDocument.Parse(AppControlPolicyBuilder.Build(Template, new(Id, 1, Audit: true, AllowProgramFiles: false, UseIsg: true),
        [
            Rule(AppControlRuleKinds.Publisher, "Contoso", pub: "Contoso Ltd", tbs: tbs),
            Rule(AppControlRuleKinds.Hash, "tool.exe", sha: new string('b', 64)),
            Rule(AppControlRuleKinds.Path, "Accounting", path: @"D:\Apps\Accounting\*"),
        ]));
        var opts = Options(d);
        Assert.Contains(AppControlPolicyBuilder.AuditOption, opts);
        Assert.Contains(AppControlPolicyBuilder.IsgOption, opts);
        Assert.DoesNotContain(d.Descendants(Ns + "Allow"), a => ((string?)a.Attribute("FilePath"))?.Contains("Program Files") == true);

        var signer = Assert.Single(d.Descendants(Ns + "Signer"), s => (string?)s.Attribute("ID") == "ID_SIGNER_SG_1");
        Assert.Equal(tbs, (string?)signer.Element(Ns + "CertRoot")!.Attribute("Value"));
        Assert.Equal("Contoso Ltd", (string?)signer.Element(Ns + "CertPublisher")!.Attribute("Value"));

        var user = d.Descendants(Ns + "SigningScenario").Single(s => (string?)s.Attribute("Value") == "12");
        Assert.Contains(user.Descendants(Ns + "AllowedSigner"), a => (string?)a.Attribute("SignerId") == "ID_SIGNER_SG_1");
        var refs = user.Descendants(Ns + "FileRuleRef").Select(r => (string?)r.Attribute("RuleID")).ToList();
        Assert.Equal(2, refs.Count);
        Assert.Contains(d.Descendants(Ns + "Allow"), a => (string?)a.Attribute("Hash") == new string('B', 64));
        Assert.Contains(d.Descendants(Ns + "CiSigner"), c => (string?)c.Attribute("SignerId") == "ID_SIGNER_SG_1");
        // kernel scenario untouched
        Assert.Empty(d.Descendants(Ns + "SigningScenario").Single(s => (string?)s.Attribute("Value") == "131").Descendants(Ns + "FileRuleRef"));
    }

    [Theory]
    [InlineData(@"C:\Users\Public\tools\*")]
    [InlineData(@"%LOCALAPPDATA%\Programs\*")]
    [InlineData(@"C:\ProgramData\app\*")]
    [InlineData(@"C:\*")]
    [InlineData("tools\\*")]
    public void Unsafe_paths_are_refused(string path) =>
        Assert.Throws<ArgumentException>(() => AppControlPolicyBuilder.Validate(Rule(AppControlRuleKinds.Path, "x", path: path)));

    [Fact]
    public void Rule_validation()
    {
        AppControlPolicyBuilder.Validate(Rule(AppControlRuleKinds.Path, "ok", path: @"%OSDRIVE%\Apps\Accounting\*"));
        AppControlPolicyBuilder.Validate(Rule(AppControlRuleKinds.Hash, "ok", sha: new string('0', 64)));
        Assert.Throws<ArgumentException>(() => AppControlPolicyBuilder.Validate(Rule(AppControlRuleKinds.Hash, "bad", sha: "1234")));
        Assert.Throws<ArgumentException>(() => AppControlPolicyBuilder.Validate(Rule(AppControlRuleKinds.Publisher, "no tbs", pub: "X")));
        Assert.Throws<ArgumentException>(() => AppControlPolicyBuilder.Validate(Rule("everything", "x")));
    }

    /// <summary>The real Microsoft template + our changes must compile with ConvertFrom-CIPolicy (skipped where the tools are missing).</summary>
    [Fact]
    public async Task Real_template_compiles()
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(AppControlService.TemplatePath)) return;
        using var dir = new TempDir();
        var xml = AppControlPolicyBuilder.Build(await File.ReadAllTextAsync(AppControlService.TemplatePath), new(Id, 3, Audit: false, AllowProgramFiles: true, UseIsg: false),
        [
            Rule(AppControlRuleKinds.Publisher, "Contoso", pub: "Contoso Ltd", tbs: new string('A', 64)),
            Rule(AppControlRuleKinds.Hash, "tool.exe", sha: new string('b', 64)),
            Rule(AppControlRuleKinds.Path, "Accounting", path: @"%OSDRIVE%\Apps\Accounting\*"),
        ]);
        var x = dir.File("p.xml");
        var b = dir.File("p.cip");
        await File.WriteAllTextAsync(x, xml);
        var psi = new ProcessStartInfo("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
            "if (-not (Get-Command ConvertFrom-CIPolicy -ErrorAction SilentlyContinue)) { 'skip'; exit 0 }; ConvertFrom-CIPolicy -XmlFilePath $env:SG_X -BinaryFilePath $env:SG_B | Out-Null; 'done'"])
        { RedirectStandardOutput = true, RedirectStandardError = true };
        psi.Environment["SG_X"] = x;
        psi.Environment["SG_B"] = b;
        using var p = Process.Start(psi)!;
        var output = await p.StandardOutput.ReadToEndAsync();
        var err = await p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        if (output.Contains("skip")) return;
        Assert.True(File.Exists(b), $"ConvertFrom-CIPolicy failed: {err}");
        Assert.True(new FileInfo(b).Length > 1000);
    }
}

[SupportedOSPlatform("windows")]
public class AppControlAgentTests
{
    private static AgentAppControlOrders Orders(string? id, string mode, string? sha = "AB") => new(id, mode, "1", sha, sha is null ? null : "AQID");

    [Fact]
    public void Plan_installs_updates_and_removes()
    {
        var empty = new AppControlManager.State();
        var installed = new AppControlManager.State { PolicyId = "P1", Sha256 = "ab", Mode = "audit" };
        Assert.Equal(AppControlManager.PlanAction.None, AppControlManager.Plan(Orders(null, "off"), empty));
        Assert.Equal(AppControlManager.PlanAction.Install, AppControlManager.Plan(Orders("P1", "audit"), empty));
        Assert.Equal(AppControlManager.PlanAction.None, AppControlManager.Plan(Orders("P1", "audit"), installed));
        Assert.Equal(AppControlManager.PlanAction.Install, AppControlManager.Plan(Orders("P1", "enforce", "CD"), installed));
        Assert.Equal(AppControlManager.PlanAction.Remove, AppControlManager.Plan(Orders(null, "off"), installed));
        Assert.Equal(AppControlManager.PlanAction.None, AppControlManager.Plan(Orders("P1", "audit", sha: null), empty)); // server could not build yet
    }

    [Fact]
    public void Events_are_parsed_and_paths_normalized()
    {
        var output = """
            WARNING: noise
            {"last":42,"events":[{"r":41,"at":"2026-12-01T10:00:00.0000000Z","enf":false,"file":"\\Device\\HarddiskVolume3\\Users\\a\\Downloads\\tool.exe","proc":"\\Device\\HarddiskVolume3\\Windows\\explorer.exe","user":"CONTOSO\\a","sha256":"AA","sha1":"BB","policy":"ServerGuard App Control","pub":"Contoso Ltd","iss":"Contoso CA","isstbs":"CC"},{"r":42,"enf":true,"file":""}]}
            """;
        var (last, events) = AppControlManager.ParseEvents(output);
        Assert.Equal(42, last);
        var e = Assert.Single(events);
        Assert.False(e.Enforced);
        Assert.Equal("Contoso Ltd", e.Publisher);
        Assert.Equal("CC", e.IssuerTbs);

        var map = new Dictionary<string, string> { [@"\Device\HarddiskVolume3"] = "C:", [@"\Device\HarddiskVolume30"] = "E:" };
        Assert.Equal(@"C:\Users\a\x.exe", AppControlManager.NormalizePath(@"\Device\HarddiskVolume3\Users\a\x.exe", map));
        Assert.Equal(@"E:\x.exe", AppControlManager.NormalizePath(@"\Device\HarddiskVolume30\x.exe", map));
        Assert.Equal(@"C:\x.exe", AppControlManager.NormalizePath(@"\??\C:\x.exe", map));
        Assert.Equal((0, 0), (AppControlManager.ParseEvents("garbage").Last, AppControlManager.ParseEvents("garbage").Events.Count));
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class AppControlServiceTests : IDisposable
{
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _dir = new();

    public AppControlServiceTests() => JsonFile.DataDirectory = _dir.Path;

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _dir.Dispose();
    }

    [Fact]
    public void Mode_targeting()
    {
        var s = new AppControlSettings(AppControlModes.Enforce, EnforceOnly: ["PC-1"], Excluded: ["PC-9"]);
        Assert.Equal(AppControlModes.Enforce, AppControlService.ModeFor(s, "pc-1", "Windows 11 Pro"));
        Assert.Equal(AppControlModes.Audit, AppControlService.ModeFor(s, "PC-2", "Windows 11 Pro"));
        Assert.Equal(AppControlModes.Off, AppControlService.ModeFor(s, "PC-9", "Windows 11 Pro"));
        Assert.Equal(AppControlModes.Off, AppControlService.ModeFor(s, "DC1", "Windows Server 2022 Standard"));
        Assert.Equal(AppControlModes.Audit, AppControlService.ModeFor(s with { IncludeServers = true }, "DC1", "Windows Server 2022 Standard"));
        Assert.Equal(AppControlModes.Enforce, AppControlService.ModeFor(s with { EnforceOnly = [] }, "PC-2", null));
        Assert.Equal(AppControlModes.Off, AppControlService.ModeFor(new AppControlSettings(), "PC-1", null));
    }

    [Fact]
    public async Task Build_orders_events_and_allow_from_event()
    {
        if (!File.Exists(AppControlService.TemplatePath)) return;
        var ps = new FakeExecutor
        {
            Responder = c =>
            {
                if (c.Name != "ConvertFrom-CIPolicy") return FakeExecutor.Ok();
                var xml = File.ReadAllText((string)c.Parameters["XmlFilePath"]!);
                File.WriteAllText((string)c.Parameters["BinaryFilePath"]!, xml); // stand-in binary: differs per mode
                return FakeExecutor.Ok();
            },
        };
        var agents = new AgentRegistry(new SecretBox(new FakeMachineProtector()), TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        var svc = new AppControlService(ps, agents, BitLockerServiceTests.Alerts(), TimeProvider.System);

        Assert.Null(svc.Orders("PC-1", "Windows 11 Pro").PolicyId);
        await Assert.ThrowsAsync<ArgumentException>(() => svc.SaveSettingsAsync(new AppControlSettings(AppControlModes.Enforce), "admin", default));

        await svc.SaveSettingsAsync(new AppControlSettings(AppControlModes.Audit), "admin", default);
        var audit = svc.Orders("PC-1", "Windows 11 Pro");
        Assert.Equal(AppControlModes.Audit, audit.Mode);
        Assert.NotNull(audit.CipBase64);
        Assert.Equal(audit.Sha256, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Convert.FromBase64String(audit.CipBase64!))));
        Assert.Null(svc.Orders("DC1", "Windows Server 2022").PolicyId);

        svc.Accept("PC-1", new AgentAppControlReport(audit.PolicyId, audit.Sha256, "audit", null, false, true, 22631,
        [
            new(DateTimeOffset.UtcNow, false, @"C:\Users\a\Downloads\tool.exe", null, @"CONTOSO\a", new string('C', 64), new string('D', 40), "Contoso Ltd", "Contoso CA", new string('E', 64), null),
            new(DateTimeOffset.UtcNow, false, @"C:\Users\b\Downloads\tool.exe", null, @"CONTOSO\b", new string('C', 64), null, "Contoso Ltd", "Contoso CA", new string('E', 64), null),
        ]));
        var group = Assert.Single(svc.Events(null, false));
        Assert.Equal(2, group.Count);
        Assert.Equal(2, group.Users.Count);
        Assert.False(group.Allowed);

        var rule = await svc.AddRuleAsync(svc.SuggestFromEvent(new AppControlFromEvent(group.Key, null, null)), "admin", default);
        Assert.Equal(AppControlRuleKinds.Publisher, rule.Kind);
        Assert.True(Assert.Single(svc.Events(null, false)).Allowed);
        await Assert.ThrowsAsync<ArgumentException>(() => svc.AddRuleAsync(svc.SuggestFromEvent(new AppControlFromEvent(group.Key, null, null)), "admin", default));

        var v2 = svc.Orders("PC-1", "Windows 11 Pro");
        Assert.Equal("2", v2.Version);
        Assert.NotEqual(audit.Sha256, v2.Sha256);
        Assert.Contains("ID_SIGNER_SG_1", System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(v2.CipBase64!)));

        await svc.SaveSettingsAsync(new AppControlSettings(AppControlModes.Enforce, EnforceOnly: ["PC-1"]), "admin", default);
        Assert.Equal(AppControlModes.Enforce, svc.Orders("PC-1", "Windows 11 Pro").Mode);
        Assert.Equal(AppControlModes.Audit, svc.Orders("PC-2", "Windows 11 Pro").Mode);
        Assert.Equal(4, ps.Commands.Count(c => c.Name == "ConvertFrom-CIPolicy")); // built twice (settings, rule); pilot change needs no rebuild

        Assert.True(await svc.DeleteRuleAsync(rule.Id, "admin", default));
        Assert.Equal(4, System.IO.Directory.EnumerateFiles(_dir.File("appcontrol"), "*.cip").Count()); // only current + previous kept
    }
}
