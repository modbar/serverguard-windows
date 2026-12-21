using System.Security.AccessControl;
using System.Security.Principal;
using ServerGuard.Core.Directory;
using ServerGuard.Infrastructure.Files;

namespace ServerGuard.Core.Tests;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class FolderAccessTests : IDisposable
{
    private const string Users = "S-1-5-32-545";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sg-folders-" + Guid.NewGuid().ToString("N"));

    public FolderAccessTests()
    {
        System.IO.Directory.CreateDirectory(Path.Combine(_root, "A", "B"));
        System.IO.Directory.CreateDirectory(Path.Combine(_root, "Sib"));
    }

    private string P(params string[] parts) => Path.Combine([_root, .. parts]);

    [Fact]
    public void Resolve_rejects_escape()
    {
        Assert.Throws<DirectoryValidationException>(() => FolderPath.Resolve(_root, ".."));
        Assert.Throws<DirectoryValidationException>(() => FolderPath.Resolve(_root, @"A\..\.."));
        Assert.Throws<DirectoryValidationException>(() => FolderPath.Resolve(_root, @"C:\Windows"));
        Assert.Throws<DirectoryValidationException>(() => FolderPath.Resolve(_root, "Nope"));
        Assert.Equal(_root, FolderPath.Resolve(_root, ""));
        Assert.Equal(_root, FolderPath.Resolve(_root, null));
        Assert.Equal(P("A", "B"), FolderPath.Resolve(_root, "A/B"));

        try { System.IO.Directory.CreateSymbolicLink(P("J"), Environment.GetFolderPath(Environment.SpecialFolder.Windows)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return; } // no symlink privilege
        Assert.Throws<DirectoryValidationException>(() => FolderPath.Resolve(_root, "J"));
        Assert.Throws<DirectoryValidationException>(() => FolderPath.Resolve(_root, @"J\System32"));
    }

    [Fact]
    public void FolderPath_resolves_unicode_and_spaces()
    {
        System.IO.Directory.CreateDirectory(P("مالية 2026"));
        Assert.Equal(P("مالية 2026"), FolderPath.Resolve(_root, "مالية 2026"));
    }

    [Fact]
    public void Ancestors_go_up_to_the_root()
    {
        Assert.Equal(new[] { P("A"), _root }, FolderPath.Ancestors(_root, P("A", "B")));
        Assert.Empty(FolderPath.Ancestors(_root, _root));
    }

    [Fact]
    public void GrantWithPath_adds_path_rules_to_ancestors()
    {
        NtfsPermissions.GrantWithPath(_root, P("A", "B"), new SharePermission(Users, AccessLevel.Read));

        var b = NtfsPermissions.Read(P("A", "B")).Entries.Where(e => e.Sid == Users && !e.Inherited).ToList();
        Assert.Contains(b, e => e.Rights == "Read" && e.AppliesTo == "all" && !e.PathOnly);

        foreach (var anc in new[] { P("A"), _root })
        {
            var rules = NtfsPermissions.Read(anc).Entries.Where(e => e.Sid == Users && !e.Inherited).ToList();
            var only = Assert.Single(rules);
            Assert.True(only.PathOnly);
            Assert.Equal("folder", only.AppliesTo);
        }
        Assert.DoesNotContain(NtfsPermissions.Read(P("Sib")).Entries, e => e.Sid == Users && e.PathOnly);
    }

    [Fact]
    public void Revoke_on_parent_keeps_path_rule()
    {
        NtfsPermissions.GrantWithPath(_root, P("A", "B"), new SharePermission(Users, AccessLevel.Read));
        NtfsPermissions.Grant(P("A"), new SharePermission(Users, AccessLevel.Modify));
        Assert.Contains(NtfsPermissions.Read(P("A")).Entries, e => e.Sid == Users && e.PathOnly && !e.Inherited);

        NtfsPermissions.Revoke(P("A"), Users);
        var a = NtfsPermissions.Read(P("A")).Entries.Where(e => e.Sid == Users && !e.Inherited).ToList();
        Assert.True(Assert.Single(a).PathOnly);

        NtfsPermissions.RevokePath(P("A"), Users);
        Assert.DoesNotContain(NtfsPermissions.Read(P("A")).Entries, e => e.Sid == Users && !e.Inherited);
    }

    [Fact]
    public void Path_rule_is_not_added_where_access_already_exists()
    {
        NtfsPermissions.Grant(_root, new SharePermission(Users, AccessLevel.Read));
        NtfsPermissions.GrantWithPath(_root, P("A", "B"), new SharePermission(Users, AccessLevel.Modify));
        Assert.DoesNotContain(NtfsPermissions.Read(_root).Entries, e => e.Sid == Users && e.PathOnly);
    }

    [Fact]
    public void SetInheritance_copies_then_restores()
    {
        var inheritedBefore = NtfsPermissions.Read(P("A")).Entries.Where(e => e.Inherited).Select(e => (e.Sid, e.Rights)).ToHashSet();
        Assert.NotEmpty(inheritedBefore);

        NtfsPermissions.SetInheritance(_root, P("A"), false);
        var off = NtfsPermissions.Read(P("A"));
        Assert.False(off.InheritanceEnabled);
        Assert.DoesNotContain(off.Entries, e => e.Inherited);
        foreach (var (sid, rights) in inheritedBefore)
            Assert.Contains(off.Entries, e => e.Sid == sid && e.Rights == rights);
        Assert.Contains(off.Entries, e => e.Sid == "S-1-5-18" && e.Rights == "FullControl");
        Assert.Contains(off.Entries, e => e.Sid == "S-1-5-32-544" && e.Rights == "FullControl");

        NtfsPermissions.SetInheritance(_root, P("A"), true);
        Assert.True(NtfsPermissions.Read(P("A")).InheritanceEnabled);
        Assert.Throws<DirectoryValidationException>(() => NtfsPermissions.SetInheritance(_root, _root, false));
    }

    [Fact]
    public void ListFolders_lists_children()
    {
        File.WriteAllText(P("file.txt"), "x");
        var list = NtfsPermissions.ListFolders(_root, _root);
        Assert.False(list.Truncated);
        Assert.Equal(new[] { "A", "Sib" }, list.Folders.Select(f => f.Name));
        Assert.True(list.Folders[0].HasChildren);
        Assert.False(list.Folders[1].HasChildren);
        Assert.Equal("A", list.Folders[0].RelativePath);
        Assert.Equal(@"A\B", Assert.Single(NtfsPermissions.ListFolders(_root, P("A")).Folders).RelativePath);
    }

    [Fact]
    public async Task System_shares_are_refused()
    {
        var ps = new FakeExecutor
        {
            Responder = c => c.Name == "Get-SmbShare"
                ? FakeExecutor.Ok(
                    new Dictionary<string, object?> { ["Name"] = "SYSVOL", ["Path"] = _root, ["Special"] = false },
                    new Dictionary<string, object?> { ["Name"] = "Data", ["Path"] = _root, ["Special"] = false })
                : FakeExecutor.Ok(),
        };
        var svc = new FileServerService(ps);
        await Assert.ThrowsAsync<DirectoryValidationException>(() => svc.FolderAsync("SYSVOL", ""));
        Assert.Equal(P("A", "B"), await svc.FolderAsync("Data", @"A\B"));
        await Assert.ThrowsAsync<DirectoryValidationException>(() => svc.FolderAsync("Missing", ""));
    }

    [Fact]
    public void File_system_errors_become_validation_errors()
    {
        Assert.Throws<DirectoryValidationException>(() => FileErrors.Translate<int>(() => throw new UnauthorizedAccessException("denied")));
        Assert.Throws<DirectoryValidationException>(() => FileErrors.Translate<int>(() => throw new IOException("busy")));
        Assert.Throws<DirectoryValidationException>(() => FileErrors.Translate(() => throw new DirectoryNotFoundException("gone")));
        Assert.Equal(5, FileErrors.Translate(() => 5));
    }

    public void Dispose()
    {
        try { if (System.IO.Directory.Exists(P("J"))) System.IO.Directory.Delete(P("J")); } catch { /* best effort */ }
        try { System.IO.Directory.Delete(_root, true); } catch { /* best effort */ }
    }
}
