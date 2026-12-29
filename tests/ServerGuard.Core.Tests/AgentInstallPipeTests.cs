using System.Runtime.Versioning;
using ServerGuard.Agent.Install;
using ServerGuard.Core.Software;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class AgentInstallPipeTests
{
    [Fact]
    public void Request_and_reply_round_trip_as_one_json_line()
    {
        var req = new InstallPipeRequest(InstallPipeActions.Install, null, Guid.NewGuid(), "482913", "731205");
        var line = InstallPipeProtocol.Write(req);
        Assert.DoesNotContain('\n', line);
        Assert.Equal(req, InstallPipeProtocol.ReadRequest(line));

        var f = new StagedFile(Guid.NewGuid(), @"C:\x\setup.exe", "setup.exe", "AA", "Contoso Ltd", 10, ScanOutcomes.Clean, null);
        var reply = new InstallPipeReply(InstallPipeStates.Started, f, null, @"CONTOSO\tech1", null);
        Assert.Equal(reply, InstallPipeProtocol.ReadReply(InstallPipeProtocol.Write(reply)));
    }

    [Fact]
    public void Unknown_action_or_bad_json_is_refused()
    {
        Assert.Null(InstallPipeProtocol.ReadRequest("""{"Action":"format-c"}"""));
        Assert.Null(InstallPipeProtocol.ReadRequest("not json"));
        Assert.Null(InstallPipeProtocol.ReadRequest(""));
        var refused = InstallPipeProtocol.Refused(InstallReasons.Wrong);
        Assert.Equal(InstallPipeStates.Refused, refused.State);
        Assert.Equal(InstallReasons.Wrong, refused.Reason);
    }

    [Fact]
    public void Verb_command_quotes_the_agent_and_the_file()
    {
        Assert.Equal("\"C:\\Program Files\\ServerGuard Agent\\ServerGuard.Agent.exe\" install-ui \"%1\"",
            InstallVerb.Command(@"C:\Program Files\ServerGuard Agent\ServerGuard.Agent.exe"));
        Assert.Equal("تثبيت عن طريق ServerGuard", InstallVerb.Text(0x0C01)); // ar-EG
        Assert.Equal("Install with ServerGuard", InstallVerb.Text(0x0409));
    }
}
