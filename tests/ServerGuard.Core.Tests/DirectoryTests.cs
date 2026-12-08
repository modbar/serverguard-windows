using System.Security;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;

namespace ServerGuard.Core.Tests;

/// <summary>Records commands instead of running them; answers with canned objects.</summary>
internal sealed class FakeExecutor : IPowerShellExecutor
{
    public List<PsCommand> Commands { get; } = [];
    public Func<PsCommand, PsResult>? Responder { get; set; }

    public Task<PsResult> InvokeAsync(PsCommand command, CancellationToken cancellationToken = default)
    {
        Commands.Add(command);
        return Task.FromResult(Responder?.Invoke(command) ?? Ok());
    }

    public Task<PsResult> InvokePipelineAsync(IReadOnlyList<PsCommand> pipeline, CancellationToken cancellationToken = default) =>
        InvokeAsync(pipeline[^1], cancellationToken);

    public async Task<PsResult> InvokeSequenceAsync(IReadOnlyList<PsCommand> commands, CancellationToken cancellationToken = default)
    {
        PsResult last = Ok();
        foreach (var c in commands)
        {
            last = await InvokeAsync(c, cancellationToken);
            if (!last.Success) return last;
        }
        return last;
    }

    public static PsResult Ok(params Dictionary<string, object?>[] objects) => new(true, objects, [], [], TimeSpan.Zero);
    public static PsResult Fail(string error) => new(false, [], [error], [], TimeSpan.Zero);
}

public class DirectoryTests
{
    private static FakeExecutor DomainAware(Func<PsCommand, PsResult?>? extra = null) => new()
    {
        Responder = c => extra?.Invoke(c) ?? c.Name switch
        {
            "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DNSRoot"] = "corp.example.com", ["DistinguishedName"] = "DC=corp,DC=example,DC=com" }),
            "New-ADUser" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "CN=Ali Hassan,OU=IT,DC=corp,DC=example,DC=com" }),
            _ => FakeExecutor.Ok(),
        },
    };

    [Theory]
    [InlineData("corp.example.com", true)]
    [InlineData("ad.company.local", true)]
    [InlineData("corp", false)]
    [InlineData("-bad.com", false)]
    [InlineData("a b.com", false)]
    public void Domain_name_validation(string name, bool valid)
    {
        if (valid) Assert.Equal(name, DirectoryValidation.DomainName(name));
        else Assert.Throws<DirectoryValidationException>(() => DirectoryValidation.DomainName(name));
    }

    [Theory]
    [InlineData("short1A")]
    [InlineData("alllowercase1")]
    public void Weak_passwords_are_rejected(string pw) =>
        Assert.Throws<DirectoryValidationException>(() => DirectoryValidation.Password(pw));

    [Fact]
    public void Generated_passwords_are_strong_and_unique()
    {
        var a = DirectoryValidation.GeneratePassword();
        Assert.Equal(16, a.Length);
        Assert.Equal(a, DirectoryValidation.Password(a));
        Assert.NotEqual(a, DirectoryValidation.GeneratePassword());
    }

    [Fact]
    public void Default_server_names_are_detected()
    {
        Assert.True(DirectoryValidation.IsDefaultServerName("WIN-H2L868DV34L"));
        Assert.False(DirectoryValidation.IsDefaultServerName("DC01"));
    }

    [Fact]
    public void Forest_command_uses_secure_string_and_never_leaks_password()
    {
        var cmd = DomainService.ForestCommand(new NewForestRequest("Corp.Example.com", "corp", "Str0ng!Passw0rd"), testOnly: false);
        Assert.Equal("Install-ADDSForest", cmd.Name);
        Assert.True(cmd.RequiresWindowsPowerShell);
        Assert.Equal("corp.example.com", cmd.Parameters["DomainName"]);
        Assert.Equal("CORP", cmd.Parameters["DomainNetbiosName"]);
        Assert.IsType<SecureString>(cmd.Parameters["SafeModeAdministratorPassword"]);
        Assert.Equal(true, cmd.Parameters["NoRebootOnCompletion"]);
        Assert.DoesNotContain("Str0ng", cmd.Describe());

        Assert.Equal("Test-ADDSForestInstallation", DomainService.ForestCommand(new("corp.example.com", "CORP", "Str0ng!Passw0rd"), true).Name);
        Assert.Throws<DirectoryValidationException>(() => DomainService.ForestCommand(new("corp.example.com", "CORP", "weak"), false));
    }

    [Fact]
    public async Task Create_user_builds_upn_secure_password_and_group_membership()
    {
        var ps = DomainAware();
        var svc = new DirectoryService(ps);

        var created = await svc.CreateUserAsync(new NewUserRequest("Ali", "Hassan", "ali.hassan", null, "OU=IT,DC=corp,DC=example,DC=com",
            null, "ali@example.com", "IT", null, null, null, Groups: ["IT-Staff"]));

        var newUser = ps.Commands.Single(c => c.Name == "New-ADUser");
        Assert.Equal("ali.hassan@corp.example.com", newUser.Parameters["UserPrincipalName"]);
        Assert.Equal("Ali Hassan", newUser.Parameters["Name"]);
        Assert.IsType<SecureString>(newUser.Parameters["AccountPassword"]);
        Assert.Equal("OU=IT,DC=corp,DC=example,DC=com", newUser.Parameters["Path"]);
        Assert.Equal("ActiveDirectory", newUser.Module);
        Assert.NotNull(created.GeneratedPassword);
        Assert.DoesNotContain(created.GeneratedPassword!, newUser.Describe());

        var membership = ps.Commands.Single(c => c.Name == "Add-ADPrincipalGroupMembership");
        Assert.Equal(new[] { "IT-Staff" }, membership.Parameters["MemberOf"]);
    }

    [Fact]
    public async Task Hostile_input_stays_a_bound_value()
    {
        var ps = DomainAware();
        var svc = new DirectoryService(ps);
        const string hostile = "x'); Remove-ADUser -Identity Administrator; ('";

        await svc.CreateOuAsync(new NewOuRequest(hostile, null, null));

        var cmd = Assert.Single(ps.Commands, c => c.Name == "New-ADOrganizationalUnit");
        Assert.Equal(hostile, cmd.Parameters["Name"]);
        Assert.DoesNotContain(ps.Commands, c => c.Name == "Remove-ADUser");
        await Assert.ThrowsAsync<DirectoryValidationException>(() => svc.CreateUserAsync(
            new NewUserRequest("A", null, "bad name;", "Str0ng!Passw0rd", null, null, null, null, null, null, null)));
    }

    [Fact]
    public async Task Builtin_accounts_cannot_be_deleted_or_disabled()
    {
        var ps = DomainAware(c => c.Name == "Get-ADObject"
            ? FakeExecutor.Ok(new Dictionary<string, object?> { ["isCriticalSystemObject"] = false, ["objectSid"] = "S-1-5-21-1-2-3-500" })
            : null);
        var svc = new DirectoryService(ps);

        await Assert.ThrowsAsync<DirectoryValidationException>(() => svc.DeleteUserAsync("Administrator"));
        await Assert.ThrowsAsync<DirectoryValidationException>(() => svc.SetEnabledAsync("Administrator", false));
        Assert.DoesNotContain(ps.Commands, c => c.Name is "Remove-ADUser" or "Disable-ADAccount");
        Assert.Contains(ps.Commands, c => c.Name == "Get-ADObject" && (string)c.Parameters["LDAPFilter"]! == "(sAMAccountName=Administrator)");
    }

    [Fact]
    public void Ldap_values_are_escaped() =>
        Assert.Equal(@"a\2a\28b\29\5c", DirectoryService.LdapEscape(@"a*(b)\"));

    [Fact]
    public async Task Failed_ou_delete_restores_protection()
    {
        var ps = DomainAware(c => c.Name == "Remove-ADOrganizationalUnit" ? FakeExecutor.Fail("not empty") : null);
        var svc = new DirectoryService(ps);

        await Assert.ThrowsAsync<PowerShellExecutionException>(() => svc.DeleteOuAsync("OU=IT,DC=corp,DC=example,DC=com"));

        var sets = ps.Commands.Where(c => c.Name == "Set-ADOrganizationalUnit").ToList();
        Assert.Equal(2, sets.Count);
        Assert.Equal(true, sets[1].Parameters["ProtectedFromAccidentalDeletion"]);
    }

    [Fact]
    public async Task Import_reports_each_row()
    {
        var ps = DomainAware(c => c.Name == "New-ADUser" && (string)c.Parameters["SamAccountName"]! == "dup"
            ? FakeExecutor.Fail("The specified account already exists") : null);
        var svc = new DirectoryService(ps);

        var results = await svc.ImportUsersAsync([
            new("Sara", "Ali", "sara.ali", null, null, null, null, null, null, null, null),
            new("Dup", null, "dup", null, null, null, null, null, null, null, null),
            new("Bad", null, "bad name", null, null, null, null, null, null, null, null),
        ]);

        Assert.True(results[0].Success);
        Assert.NotNull(results[0].GeneratedPassword);
        Assert.False(results[1].Success);
        Assert.Contains("already exists", results[1].Error);
        Assert.False(results[2].Success);
    }
}
