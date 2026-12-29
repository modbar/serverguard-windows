using ServerGuard.Core.Software;
using Xunit;

namespace ServerGuard.Core.Tests;

public class InstallCodeRulesTests
{
    private static readonly string[] Dcs = ["dc01.contoso.local"];

    [Fact]
    public void Classify_by_os_and_dc_list()
    {
        Assert.Equal(InstallDeviceKind.Workstation, InstallRules.Classify("Windows 11 Pro", "PC-12", Dcs));
        Assert.Equal(InstallDeviceKind.Server, InstallRules.Classify("Windows Server 2022 Standard", "SRV-01", Dcs));
        Assert.Equal(InstallDeviceKind.DomainController, InstallRules.Classify("Windows Server 2022 Standard", "DC01", ["DC01.contoso.local"]));
        Assert.Equal(InstallDeviceKind.DomainController, InstallRules.Classify("Windows Server 2022 Standard", "dc01", Dcs));
    }

    [Fact]
    public void Unknown_os_is_a_server_and_unreadable_dc_list_makes_servers_dcs()
    {
        Assert.Equal(InstallDeviceKind.Server, InstallRules.Classify(null, "X", []));
        Assert.Equal(InstallDeviceKind.DomainController, InstallRules.Classify("Windows Server 2019", "SRV-01", null));
        Assert.Equal(InstallDeviceKind.Workstation, InstallRules.Classify("Windows 10 Pro", "PC-12", null));
    }

    [Fact]
    public void Who_may_issue()
    {
        Assert.True(InstallRules.MayIssue(["Helpdesk"], InstallDeviceKind.Workstation));
        Assert.True(InstallRules.MayIssue(["DirectoryOperator"], InstallDeviceKind.Workstation));
        Assert.True(InstallRules.MayIssue(["superadmin"], InstallDeviceKind.Workstation));
        Assert.False(InstallRules.MayIssue(["Helpdesk"], InstallDeviceKind.Server));
        Assert.True(InstallRules.MayIssue(["SuperAdmin"], InstallDeviceKind.Server));
        Assert.False(InstallRules.MayIssue(["SuperAdmin"], InstallDeviceKind.DomainController));
        Assert.False(InstallRules.MayIssue(["Auditor"], InstallDeviceKind.Workstation));
        Assert.False(InstallRules.MayIssue([], InstallDeviceKind.Workstation));
    }

    [Fact]
    public void Only_superadmin_may_override()
    {
        Assert.False(InstallRules.MayOverride(["Helpdesk"]));
        Assert.True(InstallRules.MayOverride(["superadmin"]));
    }

    [Fact]
    public void Codes_are_six_digits()
    {
        for (var i = 0; i < 1000; i++)
        {
            var c = InstallRules.NewCode();
            Assert.Equal(6, c.Length);
            Assert.All(c, ch => Assert.True(char.IsAsciiDigit(ch)));
        }
    }

    [Fact]
    public void Hash_ignores_spaces_and_is_per_agent()
    {
        var a = Guid.NewGuid();
        Assert.Equal(InstallRules.Hash(a, "482 913"), InstallRules.Hash(a, "482913"));
        Assert.NotEqual(InstallRules.Hash(a, "482913"), InstallRules.Hash(Guid.NewGuid(), "482913"));
        Assert.Equal("482 913", InstallRules.Display("482913"));
    }
}
