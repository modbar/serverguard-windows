using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Agent.Software;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Software;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Software;

namespace ServerGuard.Core.Tests;

public class PackageRulesTests
{
    [Theory]
    [InlineData("24.08", "24.08", true)]
    [InlineData("24.9", "24.08", true)]
    [InlineData("10.2.1", "10.2", true)]
    [InlineData("10.2", "10.2.1", false)]
    [InlineData("2.0.0", "10.0", false)]
    [InlineData("1.0 (x64)", "1.0", true)]
    [InlineData(null, "1.0", false)]
    [InlineData("anything", null, true)]
    public void VersionAtLeast(string? installed, string? min, bool expected) => Assert.Equal(expected, PackageRules.VersionAtLeast(installed, min));

    [Theory]
    [InlineData("/S")]
    [InlineData("/VERYSILENT /SUPPRESSMSGBOXES /NORESTART")]
    [InlineData("/s /v\"/qn /norestart\"")]
    [InlineData("INSTALLDIR=\"C:\\Program Files\\App\" ALLUSERS=1")]
    public void CleanArgs_accepts_installer_switches(string args) => Assert.Equal(args, PackageRules.CleanArgs(args));

    [Theory]
    [InlineData("/S & del C:\\x")]
    [InlineData("/S | calc")]
    [InlineData("/S > out.txt")]
    [InlineData("/S ^ x")]
    [InlineData("/S `whoami`")]
    [InlineData("/S\r\ncalc")]
    public void CleanArgs_refuses_shell_operators(string args) => Assert.Throws<ArgumentException>(() => PackageRules.CleanArgs(args));

    [Fact]
    public void CleanArgs_limits_length() => Assert.Throws<ArgumentException>(() => PackageRules.CleanArgs(new string('a', 501)));
}

[SupportedOSPlatform("windows")]
public class PackageInstallerTests
{
    private static readonly SoftwareItem[] Installed =
    [
        new("7-Zip 24.08 (x64 edition)", "24.08.00.0", "Igor Pavlov"),
        new("Google Chrome", "131.0.6778.86", "Google LLC"),
    ];

    [Theory]
    [InlineData("7-Zip", null, true)]
    [InlineData("7-zip", "24.08", true)]
    [InlineData("7-Zip", "24.09", false)]
    [InlineData("Chrome", "130", true)]
    [InlineData("AutoCAD", null, false)]
    public void IsInstalled(string name, string? min, bool expected) =>
        Assert.Equal(expected, PackageInstaller.IsInstalled(new PackageDetection(name, min), Installed));

    private static AgentPackage Pkg(string kind, string args) =>
        new(Guid.NewGuid(), "App", "1.0", kind, "app." + kind, new string('a', 64), 10, args, new PackageDetection("App", null));

    [Fact]
    public void Msi_runs_quietly_through_msiexec_with_a_log()
    {
        var psi = PackageInstaller.Command(Pkg("msi", "ALLUSERS=1"), @"C:\cache\app.msi", @"C:\cache\app.log");
        Assert.EndsWith("msiexec.exe", psi.FileName, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("/i \"C:\\cache\\app.msi\" /qn /norestart /l*v \"C:\\cache\\app.log\" ALLUSERS=1", psi.Arguments);
        Assert.False(psi.UseShellExecute);
    }

    [Fact]
    public void Exe_runs_the_installer_with_its_silent_switches()
    {
        var psi = PackageInstaller.Command(Pkg("exe", "/S"), @"C:\cache\app.exe", @"C:\cache\app.log");
        Assert.Equal(@"C:\cache\app.exe", psi.FileName);
        Assert.Equal("/S", psi.Arguments);
        Assert.Equal(@"C:\cache", psi.WorkingDirectory);
    }
}

[SupportedOSPlatform("windows")]
public class AgentRolloutTests
{
    private const string Scripts = "[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]";
    private const string Security = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]";

    [Fact]
    public void Extension_names_are_merged_sorted_and_not_duplicated()
    {
        Assert.Equal(Scripts, AgentRollout.MergeExtensionNames(null, Scripts));
        Assert.Equal(Scripts + Security, AgentRollout.MergeExtensionNames(Security, Scripts));
        Assert.Equal(Scripts + Security, AgentRollout.MergeExtensionNames(Scripts.ToLowerInvariant() + Security, Scripts));
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(5, 6)]
    [InlineData(0x00030004, 0x00030005)] // user version (high 16 bits) untouched
    [InlineData(0x0002FFFF, 0x00020000)] // computer part wraps without touching the user part
    public void Machine_version_is_bumped(int current, int expected) => Assert.Equal(expected, AgentRollout.NextMachineVersion(current));

    [Fact]
    public void Scripts_ini_runs_the_netlogon_script()
    {
        var ini = AgentRollout.ScriptsIni(@"\\corp.contoso.com\NETLOGON\ServerGuard\install-agent.ps1");
        Assert.Contains("[Startup]\r\n0CmdLine=powershell.exe\r\n", ini);
        Assert.Contains("0Parameters=-NoProfile -ExecutionPolicy Bypass -File \"\\\\corp.contoso.com\\NETLOGON\\ServerGuard\\install-agent.ps1\"", ini);
    }

    [Fact]
    public void Install_script_embeds_validated_values()
    {
        var s = AgentRollout.InstallScript("https://dc1.corp.contoso.com:8443", "ABCD-1234-EFGH", "0123456789ABCDEF0123456789ABCDEF01234567");
        Assert.Contains("'--server', 'https://dc1.corp.contoso.com:8443'", s);
        Assert.Contains("'--key', 'ABCD-1234-EFGH'", s);
        Assert.Contains("'--thumbprint', '0123456789ABCDEF0123456789ABCDEF01234567'", s);
        Assert.Contains("if ($have -ge $new) { exit 0 }", s);
    }

    [Theory]
    [InlineData("http://dc1:8443", "ABCD-1234", null)]
    [InlineData("https://dc1';calc;'", "ABCD-1234", null)]
    [InlineData("https://dc1", "AB'; calc; '", null)]
    [InlineData("https://dc1", "ABCD-1234", "not-hex'")]
    public void Install_script_refuses_injection(string server, string key, string? thumb) =>
        Assert.Throws<ArgumentException>(() => AgentRollout.InstallScript(server, key, thumb));
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class SoftwareCatalogTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-sw-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public SoftwareCatalogTests() => JsonFile.DataDirectory = _dir;

    private const string ComputersOu = "OU=Computers,OU=Cairo,DC=contoso,DC=com";
    private const string Engineers = "CN=Engineers,OU=Groups,DC=contoso,DC=com";
    private const string CadPcs = "CN=CAD PCs,OU=Groups,DC=contoso,DC=com";

    private static SoftwareCatalog Create(FakeExecutor? ps = null)
    {
        ps ??= new FakeExecutor
        {
            Responder = c => c.Name switch
            {
                "Get-ADComputer" => FakeExecutor.Ok(new Dictionary<string, object?>
                {
                    ["DistinguishedName"] = $"CN={c.Parameters["Identity"]},{ComputersOu}",
                    ["MemberOf"] = c.Parameters["Identity"] is "PC-CAD" ? new object[] { CadPcs } : Array.Empty<object>(),
                }),
                "Get-ADUser" => FakeExecutor.Ok(new Dictionary<string, object?>
                {
                    ["SamAccountName"] = c.Parameters["Identity"], ["Name"] = c.Parameters["Identity"], ["Enabled"] = true,
                    ["DistinguishedName"] = $"CN={c.Parameters["Identity"]},DC=contoso,DC=com",
                    ["MemberOf"] = c.Parameters["Identity"] is "sara" ? new[] { Engineers } : Array.Empty<string>(),
                }),
                _ => FakeExecutor.Ok(),
            },
        };
        return new SoftwareCatalog(ps, new DirectoryService(ps), TimeProvider.System, NullLogger<SoftwareCatalog>.Instance);
    }

    private static async Task<SoftwarePackage> AddAsync(SoftwareCatalog c, string name, string kind = "msi")
    {
        var p = await c.CreateAsync(new NewPackage(name, "1.0", kind, null, name, null, null), "admin", default);
        using var body = new MemoryStream([1, 2, 3, 4]);
        return await c.StoreFileAsync(p.Id, "setup." + kind, body, default);
    }

    [Fact]
    public async Task Upload_records_size_and_sha256_and_replaces_partial_file()
    {
        var c = Create();
        var p = await AddAsync(c, "7-Zip");
        Assert.True(p.Ready);
        Assert.Equal(4, p.Size);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(new byte[] { 1, 2, 3, 4 })), p.Sha256);
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, File.ReadAllBytes(c.FilePath(p)));
        Assert.Single(System.IO.Directory.GetFiles(Path.GetDirectoryName(c.FilePath(p))!));
    }

    [Fact]
    public async Task Bad_input_is_refused()
    {
        var c = Create();
        await Assert.ThrowsAsync<ArgumentException>(() => c.CreateAsync(new NewPackage("x", "1", "bat", null, "x", null, null), "a", default));
        await Assert.ThrowsAsync<ArgumentException>(() => c.CreateAsync(new NewPackage("x", "1", "exe", "/S & calc", "x", null, null), "a", default));
        var p = await c.CreateAsync(new NewPackage("App", "1", "msi", null, "App", null, null), "a", default);
        await Assert.ThrowsAsync<ArgumentException>(() => c.CreateAsync(new NewPackage("app", "1", "msi", null, "App", null, null), "a", default)); // duplicate
        await Assert.ThrowsAsync<ArgumentException>(() => c.StoreFileAsync(p.Id, "setup.exe", new MemoryStream([1]), default));   // wrong kind
        await Assert.ThrowsAsync<ArgumentException>(() => c.StoreFileAsync(p.Id, @"..\..\evil.msi\", new MemoryStream([1]), default));
        await Assert.ThrowsAsync<ArgumentException>(() => c.StoreFileAsync(p.Id, "setup.msi", new MemoryStream(), default));      // empty
        Assert.Throws<ArgumentException>(() => c.Assign(new NewAssignment(p.Id, "ou", "Cairo", null), "a"));                    // not a DN
        Assert.Throws<ArgumentException>(() => c.Assign(new NewAssignment(p.Id, "computers", " ", null), "a"));
        c.Assign(new NewAssignment(p.Id, "all", null, null), "a");
        Assert.Throws<ArgumentException>(() => c.Assign(new NewAssignment(p.Id, "all", null, null), "a"));                      // duplicate
    }

    [Fact]
    public void Matches_each_target_kind()
    {
        static Assignment A(string target, string? value) => new() { Target = target, Value = value };
        var dn = $"CN=PC-01,{ComputersOu}";
        IReadOnlyList<IReadOnlyList<string>> users = [new[] { Engineers }];
        Assert.True(SoftwareCatalog.Matches(A("all", null), "PC-01", null, [], []));
        Assert.True(SoftwareCatalog.Matches(A("computers", "pc-02, PC-01"), "PC-01", null, [], []));
        Assert.False(SoftwareCatalog.Matches(A("computers", "PC-011"), "PC-01", null, [], []));
        Assert.True(SoftwareCatalog.Matches(A("ou", "OU=Cairo,DC=contoso,DC=com"), "PC-01", dn, [], []));
        Assert.False(SoftwareCatalog.Matches(A("ou", "OU=Alex,DC=contoso,DC=com"), "PC-01", dn, [], []));
        Assert.False(SoftwareCatalog.Matches(A("ou", "airo,DC=contoso,DC=com"), "PC-01", dn, [], []));
        Assert.True(SoftwareCatalog.Matches(A("computerGroup", CadPcs), "PC-01", dn, [CadPcs], []));
        Assert.True(SoftwareCatalog.Matches(A("userGroup", Engineers), "PC-01", dn, [], users));
        Assert.False(SoftwareCatalog.Matches(A("userGroup", CadPcs), "PC-01", dn, [], users));
    }

    [Fact]
    public async Task Computer_gets_packages_for_its_ou_groups_and_signed_in_users()
    {
        var c = Create();
        var all = await AddAsync(c, "Chrome");
        var cad = await AddAsync(c, "AutoCAD", "exe");
        var office = await AddAsync(c, "Office");
        var notReady = await c.CreateAsync(new NewPackage("Pending", "1", "msi", null, "Pending", null, null), "a", default);
        c.Assign(new NewAssignment(all.Id, "ou", ComputersOu, null), "a");
        c.Assign(new NewAssignment(cad.Id, "computerGroup", CadPcs, null), "a");
        c.Assign(new NewAssignment(office.Id, "userGroup", Engineers, null), "a");
        c.Assign(new NewAssignment(notReady.Id, "all", null, null), "a");

        var plain = await c.ForComputerAsync("PC-01", ["CONTOSO\\ahmed"], default);
        Assert.Equal(["Chrome"], plain.Select(p => p.Name));

        var cadPc = await c.ForComputerAsync("PC-CAD", ["CONTOSO\\sara"], default);
        Assert.Equal(["AutoCAD", "Chrome", "Office"], cadPc.Select(p => p.Name).Order());
        var sent = cadPc.Single(p => p.Name == "AutoCAD");
        Assert.Equal(cad.Sha256, sent.Sha256);
        Assert.Equal("exe", sent.Kind);
    }

    [Fact]
    public async Task Reports_update_one_row_per_machine_and_package()
    {
        var c = Create();
        var p = await AddAsync(c, "Chrome");
        c.Report("PC-01", [new PackageStatusReport(p.Id, PackageStates.Installing, null, null, DateTimeOffset.UtcNow)]);
        c.Report("pc-01", [new PackageStatusReport(p.Id, PackageStates.Installed, 0, "ok", DateTimeOffset.UtcNow)]);
        c.Report("PC-02", [new PackageStatusReport(p.Id, PackageStates.Failed, 1603, "fatal", DateTimeOffset.UtcNow), new PackageStatusReport(p.Id, "bogus", null, null, DateTimeOffset.UtcNow)]);
        var s = Assert.Single(c.Summary());
        Assert.Equal((1, 0, 1), (s.Installed, s.Installing, s.Failed));
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}

[SupportedOSPlatform("windows")]
public class UserFoldersAclTests
{
    [Fact]
    public void Root_lets_users_create_only_their_own_folder()
    {
        var dir = Path.Combine(Path.GetTempPath(), "sg-uf-" + Guid.NewGuid().ToString("N"));
        try
        {
            UserFolders.ApplyAcl(dir);
            var sec = new DirectoryInfo(dir).GetAccessControl();
            Assert.True(sec.AreAccessRulesProtected);
            var rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
            var users = Assert.Single(rules, r => r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null)));
            Assert.True(users.FileSystemRights.HasFlag(FileSystemRights.AppendData)); // create folders
            Assert.False(users.FileSystemRights.HasFlag(FileSystemRights.WriteData)); // but not files in the root
            Assert.Equal(InheritanceFlags.None, users.InheritanceFlags);                 // root only
            var owner = Assert.Single(rules, r => r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null)));
            Assert.Equal(PropagationFlags.InheritOnly, owner.PropagationFlags);
            Assert.Contains(rules, r => r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)) && r.FileSystemRights == FileSystemRights.FullControl);
        }
        finally { try { System.IO.Directory.Delete(dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
    }
}
