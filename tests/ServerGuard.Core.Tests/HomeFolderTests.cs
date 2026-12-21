using System.Security.Principal;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.Files;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

[Collection("JsonFile")]
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class HomeFolderTests : IDisposable
{
    private const string UsersSid = "S-1-5-32-545";        // stands in for a domain user (resolvable on any machine)
    private const string AuthUsersSid = "S-1-5-11";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-home-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public HomeFolderTests()
    {
        System.IO.Directory.CreateDirectory(_dir);
        JsonFile.DataDirectory = Path.Combine(_dir, "data");
    }

    private string Root => Path.Combine(_dir, "homes");

    private static Dictionary<string, object?> AdUser(string sam, string sid, string? home = null) =>
        new() { ["SamAccountName"] = sam, ["Name"] = sam, ["SID"] = sid, ["HomeDirectory"] = home, ["HomeDrive"] = home is null ? null : "H:" };

    private static (HomeFolderService Svc, FakeExecutor Ps) Service(Func<PsCommand, PsResult?>? respond = null)
    {
        var ps = new FakeExecutor { Responder = c => respond?.Invoke(c) ?? FakeExecutor.Ok() };
        return (new HomeFolderService(ps), ps);
    }

    [Fact]
    public void Settings_are_validated()
    {
        var (svc, _) = Service();
        foreach (var bad in new[] { "C", "HH", "", "1" })
            Assert.Throws<DirectoryValidationException>(() => svc.SaveSettings(new HomeFolderSettings(Root, "Users$", bad)));
        Assert.Throws<DirectoryValidationException>(() => svc.SaveSettings(new HomeFolderSettings(@"D:\", "Users$", "H")));
        Assert.Throws<DirectoryValidationException>(() => svc.SaveSettings(new HomeFolderSettings(Root, "bad/name", "H")));

        var saved = svc.SaveSettings(new HomeFolderSettings(Root, "Users$", "h", AutoCreate: true));
        Assert.Equal("H", saved.DriveLetter);
        Assert.Equal(saved, Service().Svc.GetSettings());
    }

    [Fact]
    public void Home_acl_is_private()
    {
        var path = Path.Combine(_dir, "ali");
        System.IO.Directory.CreateDirectory(path);
        var user = new SecurityIdentifier(UsersSid);

        NtfsPermissions.ApplyHomeAcl(path, user);
        var acl = NtfsPermissions.Read(path);
        Assert.False(acl.InheritanceEnabled);
        Assert.Single(acl.Entries, e => e.Sid == UsersSid && e.Rights == "Modify" && e.AppliesTo == "all");
        Assert.DoesNotContain(acl.Entries, e => e.Sid == UsersSid && e.Rights == "FullControl");
        Assert.Contains(acl.Entries, e => e.Sid == "S-1-3-4" && e.Rights == "Modify" && e.AppliesTo == "children");
        Assert.Contains(acl.Entries, e => e.Sid == "S-1-5-18" && e.Rights == "FullControl");
        Assert.Contains(acl.Entries, e => e.Sid == "S-1-5-32-544" && e.Rights == "FullControl");
        Assert.NotEqual(NtfsPermissions.Name(user), acl.Owner); // the user never owns their home folder
        Assert.True(NtfsPermissions.CheckHomeAcl(path, user).Ok);
    }

    [Fact]
    public void Repair_keeps_extra_accounts()
    {
        var path = Path.Combine(_dir, "ali");
        System.IO.Directory.CreateDirectory(path);
        var user = new SecurityIdentifier(UsersSid);
        NtfsPermissions.ApplyHomeAcl(path, user);
        NtfsPermissions.Grant(path, new SharePermission(AuthUsersSid, AccessLevel.Read));
        var dir = new DirectoryInfo(path);
        var sec = dir.GetAccessControl();
        sec.PurgeAccessRules(NtfsPermissions.OwnerRights);
        dir.SetAccessControl(sec);

        var check = NtfsPermissions.CheckHomeAcl(path, user);
        Assert.False(check.Ok);
        Assert.Contains(NtfsPermissions.Name(new SecurityIdentifier(AuthUsersSid)), check.AlsoHasAccess);

        NtfsPermissions.RepairHomeAcl(path, user);
        Assert.True(NtfsPermissions.CheckHomeAcl(path, user).Ok);
        Assert.Contains(NtfsPermissions.Read(path).Entries, e => e.Sid == AuthUsersSid);
    }

    [Theory]
    [InlineData(@"\\FS1\Users$\ali", true)]
    [InlineData(@"\\fs1.corp.example.com\users$\ALI\", true)]
    [InlineData(@"\\fs1\Users$\ali", true)]
    [InlineData(@"\\OLD\Users$\ali", false)]
    [InlineData(@"\\FS1\Users$\omar", false)]
    [InlineData(@"\\FS1\Other$\ali", false)]
    [InlineData(null, false)]
    public void Home_path_matching(string? home, bool ours) =>
        Assert.Equal(ours, HomeFolderService.IsOurs(home, "Users$", "ali", ["fs1.corp.example.com", "FS1"]));

    [Fact]
    public async Task Provision_sets_ad_home()
    {
        var (svc, ps) = Service(c => c.Name == "Get-ADUser" ? FakeExecutor.Ok(AdUser("ali", UsersSid)) : null);
        svc.SaveSettings(new HomeFolderSettings(Root, "Users$", "H"));
        System.IO.Directory.CreateDirectory(Root);

        var r = await svc.ProvisionAsync("ali", repair: false);
        Assert.True(r.Success, r.Message);
        Assert.StartsWith("ok:", r.Message);
        var set = Assert.Single(ps.Commands, c => c.Name == "Set-ADUser");
        Assert.Equal("ali", set.Parameters["Identity"]);
        Assert.Equal("H:", set.Parameters["HomeDrive"]);
        Assert.EndsWith(@"\Users$\ali", (string)set.Parameters["HomeDirectory"]!);
        Assert.StartsWith(@"\\", (string)set.Parameters["HomeDirectory"]!);
        Assert.True(System.IO.Directory.Exists(Path.Combine(Root, "ali")));
        Assert.True(NtfsPermissions.CheckHomeAcl(Path.Combine(Root, "ali"), new SecurityIdentifier(UsersSid)).Ok);
    }

    [Fact]
    public async Task Provision_does_not_overwrite_other_server()
    {
        var (svc, ps) = Service(c => c.Name == "Get-ADUser" ? FakeExecutor.Ok(AdUser("ali", UsersSid, @"\\OLD\Users$\ali")) : null);
        svc.SaveSettings(new HomeFolderSettings(Root, "Users$", "H"));
        System.IO.Directory.CreateDirectory(Root);

        var r = await svc.ProvisionAsync("ali", repair: false);
        Assert.False(r.Success);
        Assert.StartsWith("failed:", r.Message);
        Assert.DoesNotContain(ps.Commands, c => c.Name == "Set-ADUser");
    }

    [Fact]
    public async Task Provision_needs_setup_first()
    {
        var (svc, _) = Service();
        var r = await svc.ProvisionAsync("ali", repair: false);
        Assert.False(r.Success);
    }

    [Fact]
    public async Task Bulk_provision_continues_after_failure()
    {
        var (svc, _) = Service(c => c.Name == "Get-ADUser"
            ? Equals(c.Parameters["Identity"], "ghost") ? FakeExecutor.Fail("Cannot find an object with identity: 'ghost'") : FakeExecutor.Ok(AdUser("ali", UsersSid))
            : null);
        svc.SaveSettings(new HomeFolderSettings(Root, "Users$", "H"));
        System.IO.Directory.CreateDirectory(Root);
        var log = new List<string>();

        var results = await svc.ProvisionManyAsync(["ghost", "ali"], log.Add);
        Assert.Equal(2, results.Count);
        Assert.False(results[0].Success);
        Assert.True(results[1].Success);
        Assert.Equal(2, log.Count);
    }

    [Fact]
    public async Task Auto_create_off_returns_null()
    {
        var (svc, ps) = Service();
        svc.SaveSettings(new HomeFolderSettings(Root, "Users$", "H", AutoCreate: false));
        Assert.Null(await svc.ProvisionNewUserAsync("ali"));
        Assert.Empty(ps.Commands);
    }

    [Fact]
    public async Task List_classifies_users()
    {
        System.IO.Directory.CreateDirectory(Path.Combine(Root, "ali"));
        NtfsPermissions.ApplyHomeAcl(Path.Combine(Root, "ali"), new SecurityIdentifier(UsersSid));
        System.IO.Directory.CreateDirectory(Path.Combine(Root, "sara")); // inherits: not private
        var host = HomeFolderService.ServerHostNames()[0];
        var (svc, _) = Service(c => c.Name == "Get-ADUser"
            ? FakeExecutor.Ok(
                AdUser("ali", UsersSid, $@"\\{host}\Users$\ali"),
                AdUser("sara", UsersSid, $@"\\{host}\Users$\sara"),
                AdUser("omar", UsersSid, $@"\\{host}\Users$\omar"),
                AdUser("old", UsersSid, @"\\OLDSRV\Home\old"),
                AdUser("new", UsersSid))
            : null);
        svc.SaveSettings(new HomeFolderSettings(Root, "Users$", "H"));

        var list = (await svc.ListAsync()).ToDictionary(u => u.Sam);
        Assert.Equal(HomeStatus.Ok, list["ali"].Status);
        Assert.Equal(HomeStatus.NeedsRepair, list["sara"].Status);
        Assert.Equal(HomeStatus.MissingFolder, list["omar"].Status);
        Assert.Equal(HomeStatus.ElsewhereConfigured, list["old"].Status);
        Assert.Equal(HomeStatus.None, list["new"].Status);
    }

    [Fact]
    public async Task Setup_refuses_share_on_another_path()
    {
        var (svc, _) = Service(c => c.Name == "Get-SmbShare"
            ? FakeExecutor.Ok(new Dictionary<string, object?> { ["Name"] = "Users$", ["Path"] = @"E:\Elsewhere" })
            : null);
        svc.SaveSettings(new HomeFolderSettings(Root, "Users$", "H"));
        var ex = await Assert.ThrowsAsync<DirectoryValidationException>(() => svc.SetupAsync());
        Assert.Contains(@"E:\Elsewhere", ex.Message);
    }

    [Fact]
    public async Task Setup_creates_root_and_share()
    {
        var (svc, ps) = Service(c => c.Name == "Get-SmbShare" ? FakeExecutor.Fail("No MSFT_SMBShare objects found") : null);
        svc.SaveSettings(new HomeFolderSettings(Root, "Users$", "H"));
        var r = await svc.SetupAsync();
        Assert.True(System.IO.Directory.Exists(Root));
        var share = Assert.Single(ps.Commands, c => c.Name == "New-SmbShare");
        Assert.Equal("Users$", share.Parameters["Name"]);
        Assert.Equal("AccessBased", share.Parameters["FolderEnumerationMode"]);
        var acl = NtfsPermissions.Read(Root);
        Assert.False(acl.InheritanceEnabled);
        Assert.Contains(acl.Entries, e => e.Sid == AuthUsersSid && e.PathOnly);
        Assert.Equal("Users$", r.Share);
    }

    private static bool Junction(string link, string target)
    {
        var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { CreateNoWindow = true, UseShellExecute = false };
        using var p = System.Diagnostics.Process.Start(psi)!;
        p.WaitForExit();
        return p.ExitCode == 0 && System.IO.Directory.Exists(link);
    }

    [Fact]
    public async Task Provision_refuses_a_junction_in_place_of_the_folder()
    {
        var target = Path.Combine(_dir, "elsewhere");
        System.IO.Directory.CreateDirectory(target);
        System.IO.Directory.CreateDirectory(Root);
        Assert.True(Junction(Path.Combine(Root, "ali"), target));
        var before = NtfsPermissions.Read(target);
        var (svc, ps) = Service(c => c.Name == "Get-ADUser" ? FakeExecutor.Ok(AdUser("ali", UsersSid)) : null);
        svc.SaveSettings(new HomeFolderSettings(Root, "Users$", "H"));

        foreach (var repair in new[] { false, true })
        {
            var r = await svc.ProvisionAsync("ali", repair);
            Assert.False(r.Success);
        }
        Assert.DoesNotContain(ps.Commands, c => c.Name == "Set-ADUser");
        var after = NtfsPermissions.Read(target);
        Assert.Equal(before.InheritanceEnabled, after.InheritanceEnabled);
        Assert.Equal(before.Entries.Count, after.Entries.Count);
        System.IO.Directory.Delete(Path.Combine(Root, "ali")); // the link only
    }

    [Fact]
    public void Only_admins_system_or_ServerGuard_may_own_a_home_folder()
    {
        var self = WindowsIdentity.GetCurrent().User!;
        Assert.True(NtfsPermissions.IsTrustedOwner(NtfsPermissions.Administrators, self));
        Assert.True(NtfsPermissions.IsTrustedOwner(NtfsPermissions.System, self));
        Assert.True(NtfsPermissions.IsTrustedOwner(self, self));
        Assert.False(NtfsPermissions.IsTrustedOwner(new SecurityIdentifier(UsersSid), self));
        Assert.False(NtfsPermissions.IsTrustedOwner(null, self));
    }

    [Fact]
    public async Task Setup_on_a_missing_drive_is_a_validation_error()
    {
        var used = DriveInfo.GetDrives().Select(d => char.ToUpperInvariant(d.Name[0])).ToHashSet();
        var free = "QRSTUVWXYZ".First(c => !used.Contains(c));
        var (svc, _) = Service();
        svc.SaveSettings(new HomeFolderSettings($@"{free}:\Homes", "Users$", "H"));
        await Assert.ThrowsAsync<DirectoryValidationException>(() => svc.SetupAsync());
    }

    [Fact]
    public async Task Auto_create_never_throws_when_cancelled()
    {
        var (svc, _) = Service(c => c.Name == "Get-ADUser" ? throw new OperationCanceledException() : null);
        svc.SaveSettings(new HomeFolderSettings(Root, "Users$", "H", AutoCreate: true));
        var r = await svc.ProvisionNewUserAsync("ali");
        Assert.NotNull(r);
        Assert.StartsWith("failed:", r);
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch { /* best effort */ }
    }
}
