using System.Security.Principal;
using ServerGuard.Core.Directory;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Infrastructure.Files;

namespace ServerGuard.Core.Tests;

public class GroupPolicyTests
{
    [Fact]
    public void GpLink_is_parsed_with_flags_and_order()
    {
        const string ou = "OU=Sales,DC=corp,DC=example,DC=com";
        var gpLink =
            "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=corp,DC=example,DC=com;0]" +
            "[LDAP://CN={AAAAAAAA-1111-2222-3333-444444444444},CN=Policies,CN=System,DC=corp,DC=example,DC=com;1]" +
            "[LDAP://cn={BBBBBBBB-1111-2222-3333-444444444444},cn=policies,cn=system,DC=corp,DC=example,DC=com;2]";

        var links = GpoService.ParseGpLink(ou, gpLink);

        Assert.Equal(3, links.Count);
        Assert.Equal(GpoService.DefaultDomainPolicy, links[0].Id);
        Assert.True(links[0].Link.Enabled);
        Assert.False(links[1].Link.Enabled);                  // flag 1 = disabled
        Assert.True(links[2].Link.Enforced && links[2].Link.Enabled); // flag 2 = enforced
        Assert.Equal(1, links[2].Link.Order);                 // last entry = highest precedence
        Assert.Empty(GpoService.ParseGpLink(ou, null));
        Assert.Empty(GpoService.ParseGpLink(ou, " "));
    }

    [Fact]
    public void Template_builds_registry_batch_with_link()
    {
        var batch = GpoService.TemplateCommands(new ApplyTemplateRequest("screen-lock", "SG - Screen lock", null,
            "OU=Sales,DC=corp,DC=example,DC=com", new Dictionary<string, string> { ["minutes"] = "15" }), null);

        Assert.Equal("New-GPO", batch[0].Name);
        Assert.All(batch, c => Assert.True(c.RequiresWindowsPowerShell));
        var timeout = batch.Single(c => c.Name == "Set-GPRegistryValue" && (string)c.Parameters["ValueName"]! == "ScreenSaveTimeOut");
        Assert.Equal("900", timeout.Parameters["Value"]);
        Assert.Equal("SG - Screen lock", timeout.Parameters["Name"]);
        Assert.Equal("New-GPLink", batch[^1].Name);
    }

    [Fact]
    public void Template_on_existing_gpo_does_not_create_one()
    {
        var batch = GpoService.TemplateCommands(new ApplyTemplateRequest("usb-storage-block", null, Guid.NewGuid(), null, null), "Existing");
        Assert.DoesNotContain(batch, c => c.Name == "New-GPO");
        Assert.Equal(1, Assert.Single(batch).Parameters["Value"]);
    }

    [Fact]
    public void Template_reach_explains_why_a_policy_does_nothing()
    {
        Assert.Equal("notLinked", Assert.Single(GpoService.TemplateReach("computer", false, false, 0, 0)).Code);
        // Computer settings linked to a users-only OU, with the PCs left in CN=Computers.
        var w = GpoService.TemplateReach("computer", true, false, 0, 12);
        Assert.Equal(["noComputers", "defaultComputersContainer"], w.Select(x => x.Code));
        Assert.Equal(12, w[1].Count);
        Assert.Equal("noUsers", Assert.Single(GpoService.TemplateReach("user", true, false, 0, 0)).Code);
        Assert.Empty(GpoService.TemplateReach("computer", true, false, 30, 0));
        Assert.Empty(GpoService.TemplateReach("computer", true, true, 0, 5)); // whole domain covers the default containers
    }

    [Fact]
    public void Every_template_builds_with_defaults()
    {
        foreach (var t in GpoTemplates.All)
        {
            var settings = t.Build(t.Parameters.ToDictionary(p => p.Key, p => p.Default.ToString()!));
            Assert.NotEmpty(settings);
            Assert.All(settings, s => Assert.Matches(@"^HK(LM|CU)\\", s.Key));
        }
        Assert.Throws<DirectoryValidationException>(() => GpoTemplates.Get("nope"));
        Assert.Throws<DirectoryValidationException>(() => GpoTemplates.Get("wallpaper").Build(new Dictionary<string, string> { ["path"] = "" }));
    }

    [Fact]
    public void Wu_block_template_blocks_but_lets_the_agent_install_approved_updates()
    {
        var t = GpoTemplates.Get("windows-update-block");
        Assert.Equal(("computer", "maintenance"), (t.Scope, t.Category));
        var s = t.Build(new Dictionary<string, string>()).ToDictionary(x => x.ValueName, x => x.Value);
        const string wu = @"HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate";
        Assert.Equal(1, s["NoAutoUpdate"]);
        Assert.Equal(1, s["UseWUServer"]);
        Assert.Equal(0, s["DisableWindowsUpdateAccess"]);
        Assert.Equal(1, s["SetDisableUXWUAccess"]);
        Assert.Equal(0, s["DoNotConnectToWindowsUpdateInternetLocations"]);
        Assert.Equal(1, s["SetUpdateNotificationLevel"]);
        Assert.Equal(2, s["UpdateNotificationLevel"]);
        Assert.Equal(1, s["NoAutoRebootWithLoggedOnUsers"]);
        Assert.Equal(1, s["ExcludeWUDriversInQualityUpdate"]);
        Assert.Equal("http://127.0.0.1:8531", s["WUServer"]);
        Assert.Equal("http://127.0.0.1:8531", s["WUStatusServer"]);
        Assert.Equal("MMPC", s["FallbackOrder"]);
        var all = t.Build(new Dictionary<string, string>());
        Assert.Contains(all, x => x.Key == wu + @"\AU" && x.ValueName == "NoAutoUpdate");
        Assert.Contains(all, x => x.Key == @"HKLM\Software\Policies\Microsoft\Windows Defender\Signature Updates" && x.Type == RegType.String);
    }

    [Fact]
    public async Task Default_policies_cannot_be_deleted()
    {
        var svc = new GpoService(new FakeExecutor());
        await Assert.ThrowsAsync<DirectoryValidationException>(() => svc.DeleteAsync(GpoService.DefaultDomainPolicy));
        await Assert.ThrowsAsync<DirectoryValidationException>(() => svc.DeleteAsync(GpoService.DefaultDcPolicy));
    }
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class FileServerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-ntfs-" + Guid.NewGuid().ToString("N"));

    [Theory]
    [InlineData("Sales", true)]
    [InlineData("Finance Dept", true)]
    [InlineData("bad/name", false)]
    [InlineData("", false)]
    public void Share_names_are_validated(string name, bool ok)
    {
        if (ok) Assert.Equal(name, FileServerService.ShareName(name));
        else Assert.Throws<DirectoryValidationException>(() => FileServerService.ShareName(name));
    }

    [Theory]
    [InlineData(@"D:\Shares\Sales", true)]
    [InlineData(@"D:\", false)]
    [InlineData(@"C:\Windows\System32", false)]
    [InlineData(@"Shares\Sales", false)]
    [InlineData(@"\server\share", false)]
    public void Share_paths_are_validated(string path, bool ok)
    {
        if (ok) Assert.Equal(path, FileServerService.LocalPath(path));
        else Assert.Throws<DirectoryValidationException>(() => FileServerService.LocalPath(path));
    }

    [Fact]
    public void Screen_batch_creates_groups_then_active_screen()
    {
        var batch = FileServerService.ScreenCommands(new NewScreenRequest(@"D:\Shares", true, true), ransomwareGroupExists: true, executablesGroupExists: false);
        Assert.Equal(["Set-FsrmFileGroup", "New-FsrmFileGroup", "New-FsrmFileScreen"], batch.Select(c => c.Name));
        var screen = batch[^1];
        Assert.Equal(true, screen.Parameters["Active"]);
        Assert.Equal(new[] { FileServerService.RansomwareGroup, FileServerService.ExecutablesGroup }, screen.Parameters["IncludeGroup"]);
        Assert.Contains("*.locky", FileServerService.RansomwarePatterns);
    }

    [Fact]
    public void Ntfs_baseline_grant_and_revoke()
    {
        System.IO.Directory.CreateDirectory(_dir);
        var me = WindowsIdentity.GetCurrent().User!.Value;

        NtfsPermissions.ApplyShareBaseline(_dir, [new SharePermission(me, AccessLevel.FullControl), new SharePermission("S-1-5-32-545", AccessLevel.Read)]);
        var acl = NtfsPermissions.Read(_dir);
        Assert.False(acl.InheritanceEnabled);
        Assert.Contains(acl.Entries, e => e.Sid == "S-1-5-18" && e.Rights == "FullControl");      // SYSTEM
        Assert.Contains(acl.Entries, e => e.Sid == "S-1-5-32-544" && e.Rights == "FullControl");  // Administrators
        Assert.Contains(acl.Entries, e => e.Sid == "S-1-5-32-545" && e.Rights == "Read");         // Users

        NtfsPermissions.Grant(_dir, new SharePermission("S-1-5-32-545", AccessLevel.Modify));
        Assert.Single(NtfsPermissions.Read(_dir).Entries, e => e.Sid == "S-1-5-32-545" && e.Rights == "Modify");

        NtfsPermissions.Revoke(_dir, "S-1-5-32-545");
        Assert.DoesNotContain(NtfsPermissions.Read(_dir).Entries, e => e.Sid == "S-1-5-32-545");
        Assert.Throws<DirectoryValidationException>(() => NtfsPermissions.Revoke(_dir, "S-1-5-18"));
        Assert.Throws<DirectoryValidationException>(() => NtfsPermissions.Resolve("NoSuchGroup-" + Guid.NewGuid().ToString("N")[..8]));
    }

    public void Dispose()
    {
        try { System.IO.Directory.Delete(_dir, true); } catch { /* best effort */ }
    }
}
