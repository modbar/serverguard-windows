using System.Net;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Join;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Core.Tests;

public class JoinNamingTests
{
    [Fact]
    public void Names_continue_after_existing_computers_and_skip_taken_ones()
    {
        Assert.Equal(("CAI-PC-001", 1), JoinNaming.Next("CAI", 1, []));
        Assert.Equal(("CAI-PC-008", 8), JoinNaming.Next("CAI", 1, ["cai-pc-007", "ALX-PC-020", "CAI-LAPTOP"]));
        Assert.Equal(("CAI-PC-012", 12), JoinNaming.Next("CAI", 12, ["CAI-PC-003"]));
        Assert.Equal(("CAI-PC-1000", 1000), JoinNaming.Next("CAI", 999, ["CAI-PC-999"]));
        Assert.Throws<InvalidOperationException>(() => JoinNaming.Next("ABCDEFG", 10000, []));
    }

    [Theory]
    [InlineData("cai", "CAI")]
    [InlineData(" Alx2 ", "ALX2")]
    public void Valid_prefixes(string input, string expected) => Assert.Equal(expected, JoinNaming.ValidatePrefix(input));

    [Theory]
    [InlineData("C")]
    [InlineData("2CAI")]
    [InlineData("CAIRO-1")]
    [InlineData("TOOLONGX")]
    public void Invalid_prefixes(string input) => Assert.Throws<ArgumentException>(() => JoinNaming.ValidatePrefix(input));

    [Fact]
    public void ZeroTier_ids()
    {
        Assert.True(ZeroTierIds.IsNetworkId("8056c2e21c000001"));
        Assert.False(ZeroTierIds.IsNetworkId("8056C2E21C000001")); // normalized to lower case before use
        Assert.False(ZeroTierIds.IsNetworkId("8056c2e21c0000"));
        Assert.True(ZeroTierIds.IsNodeId("a1b2c3d4e5"));
        Assert.False(ZeroTierIds.IsNodeId("a1b2c3d4e5f"));
    }
}

public class ZeroTierControllerTests
{
    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<(HttpMethod Method, string Url, string? Body, string? Auth)> Calls { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var auth = request.Headers.Authorization?.ToString() ?? (request.Headers.TryGetValues("X-ZT1-Auth", out var v) ? "X-ZT1-Auth " + v.First() : null);
            Calls.Add((request.Method, request.RequestUri!.ToString(), request.Content is null ? null : await request.Content.ReadAsStringAsync(ct), auth));
            return respond(request);
        }
    }

    private static HttpResponseMessage Json(string json, HttpStatusCode code = HttpStatusCode.OK) =>
        new(code) { Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json") };

    [Fact]
    public async Task Central_lists_members_and_authorizes_with_the_account_token()
    {
        var h = new Handler(r => r.Method == HttpMethod.Get
            ? Json("""
                [{"nodeId":"a1b2c3d4e5","name":"","config":{"authorized":false,"ipAssignments":[]},"lastSeen":1795400000000,"physicalAddress":"41.33.1.2","clientVersion":"1.14.2"},
                 {"nodeId":"0f0f0f0f0f","name":"CAI-PC-001","config":{"authorized":true,"ipAssignments":["10.147.20.31"]},"lastOnline":1795400000000}]
                """)
            : Json("{}"));
        var c = new ZeroTierCentral("tok123", new HttpClient(h));
        var members = await c.ListMembersAsync("8056c2e21c000001", default);

        Assert.Equal(2, members.Count);
        var pending = members.Single(m => !m.Authorized);
        Assert.Equal("a1b2c3d4e5", pending.NodeId);
        Assert.Null(pending.Name);
        Assert.Equal("41.33.1.2", pending.PhysicalAddress);
        Assert.NotNull(pending.LastSeen);
        Assert.Equal(["10.147.20.31"], members.Single(m => m.Authorized).IpAssignments);
        Assert.Equal("token tok123", h.Calls[0].Auth);
        Assert.Equal("https://api.zerotier.com/api/v1/network/8056c2e21c000001/member", h.Calls[0].Url);

        await c.AuthorizeAsync("8056c2e21c000001", "a1b2c3d4e5", true, "joining", default);
        var post = h.Calls[^1];
        Assert.Equal(HttpMethod.Post, post.Method);
        Assert.EndsWith("/network/8056c2e21c000001/member/a1b2c3d4e5", post.Url);
        var body = JsonNode.Parse(post.Body!)!;
        Assert.True(body["config"]!["authorized"]!.GetValue<bool>());
        Assert.Equal("joining", body["name"]!.GetValue<string>());
    }

    [Fact]
    public async Task Central_lists_the_networks_of_an_account()
    {
        var h = new Handler(_ => Json("""
            [{"id":"8056c2e21c000001","config":{"name":"Branches A"},"totalMemberCount":12},
             {"id":"8056c2e21c000002","config":{"name":""},"totalMemberCount":0}]
            """));
        var nets = await new ZeroTierCentral("tok123", new HttpClient(h)).ListNetworksAsync(default);
        Assert.Equal("https://api.zerotier.com/api/v1/network", h.Calls[0].Url);
        Assert.Equal("token tok123", h.Calls[0].Auth);
        Assert.Equal([new ZtNetwork("8056c2e21c000001", "Branches A", 12), new ZtNetwork("8056c2e21c000002", null, 0)], nets);
    }

    [Fact]
    public async Task Self_hosted_controller_uses_the_native_api()
    {
        var h = new Handler(r => r.RequestUri!.AbsolutePath switch
        {
            "/controller/network/8056c2e21c000001/member" => Json("""{"a1b2c3d4e5":3,"0f0f0f0f0f":7}"""),
            "/controller/network/8056c2e21c000001/member/a1b2c3d4e5" when r.Method == HttpMethod.Get => Json("""{"address":"a1b2c3d4e5","authorized":false,"ipAssignments":[]}"""),
            "/controller/network/8056c2e21c000001/member/0f0f0f0f0f" => Json("""{"address":"0f0f0f0f0f","authorized":true,"ipAssignments":["10.0.0.5"]}"""),
            _ => Json("{}"),
        });
        var c = new ZeroTierSelfHosted("http://ctl:9993/", "secret-auth", new HttpClient(h));
        var members = await c.ListMembersAsync("8056c2e21c000001", default);
        Assert.Equal(2, members.Count);
        Assert.False(members.Single(m => m.NodeId == "a1b2c3d4e5").Authorized);
        Assert.Equal("X-ZT1-Auth secret-auth", h.Calls[0].Auth);

        await c.AuthorizeAsync("8056c2e21c000001", "a1b2c3d4e5", true, null, default);
        Assert.Equal("http://ctl:9993/controller/network/8056c2e21c000001/member/a1b2c3d4e5", h.Calls[^1].Url);
        Assert.True(JsonNode.Parse(h.Calls[^1].Body!)!["authorized"]!.GetValue<bool>());
    }

    [Fact]
    public async Task Controller_errors_are_explained()
    {
        var c = new ZeroTierCentral("bad", new HttpClient(new Handler(_ => Json("{}", HttpStatusCode.Unauthorized))));
        var ex = await Assert.ThrowsAsync<ZeroTierException>(() => c.GetNetworkAsync("8056c2e21c000001", default));
        Assert.Contains("API token", ex.Message);
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class JoinServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sg-join-" + Guid.NewGuid().ToString("N"));
    private readonly string _previous = JsonFile.DataDirectory;

    public JoinServiceTests() => JsonFile.DataDirectory = _dir;

    private sealed class FakeProvisioner : IOfflineJoinProvisioner
    {
        public List<(string Domain, string Name, string? Ou, bool Reuse)> Calls { get; } = [];
        public Task<byte[]> ProvisionAsync(string domain, string computerName, string? ouDn, bool reuse, CancellationToken ct)
        {
            Calls.Add((domain, computerName, ouDn, reuse));
            return Task.FromResult("ODJ-BLOB"u8.ToArray());
        }
    }

    private static FakeExecutor Ad(params string[] computers) => new()
    {
        Responder = c => c.Name switch
        {
            "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DNSRoot"] = "corp.example.com", ["NetBIOSName"] = "CORP", ["DistinguishedName"] = "DC=corp,DC=example,DC=com" }),
            "Get-ADDomainController" => FakeExecutor.Ok(new Dictionary<string, object?> { ["HostName"] = "DC01.corp.example.com", ["IPv4Address"] = "192.168.1.10" }),
            "Get-ADComputer" => FakeExecutor.Ok([.. computers.Select(n => new Dictionary<string, object?> { ["Name"] = n, ["DistinguishedName"] = $"CN={n},DC=corp" })]),
            "New-ADOrganizationalUnit" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DistinguishedName"] = "OU=Cairo,OU=Branches,DC=corp,DC=example,DC=com" }),
            _ => FakeExecutor.Ok(),
        },
    };

    private sealed class FakeController(int authorized) : IZeroTierController
    {
        public Task<ZtNetwork> GetNetworkAsync(string networkId, CancellationToken ct) => Task.FromResult(new ZtNetwork(networkId, "net", authorized));
        public Task<IReadOnlyList<ZtMember>> ListMembersAsync(string networkId, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<ZtMember>>([.. Enumerable.Range(0, authorized).Select(i => new ZtMember($"{i:x10}", null, true, [], null, null, null))]);
        public Task AuthorizeAsync(string networkId, string nodeId, bool a, string? name, CancellationToken ct) => Task.CompletedTask;
        public Task SetNameAsync(string networkId, string nodeId, string name, CancellationToken ct) => Task.CompletedTask;
        public Task DeleteAsync(string networkId, string nodeId, CancellationToken ct) => Task.CompletedTask;
    }

    private static JoinService Service(FakeExecutor ps, IOfflineJoinProvisioner prov, Func<ZeroTierNetwork, IZeroTierController?>? factory)
    {
        var secrets = new SecretBox(new FakeMachineProtector());
        var agents = new AgentRegistry(secrets, TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        return new JoinService(secrets, new DirectoryService(ps), new DomainService(ps), agents, prov, TimeProvider.System, NullLogger<JoinService>.Instance, factory);
    }

    private static JoinService Service(FakeExecutor ps, IOfflineJoinProvisioner prov)
    {
        var secrets = new SecretBox(new FakeMachineProtector());
        var agents = new AgentRegistry(secrets, TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        return new JoinService(secrets, new DirectoryService(ps), new DomainService(ps), agents, prov, TimeProvider.System, NullLogger<JoinService>.Instance);
    }

    private static JoinRequest Req(string key, string name = "DESKTOP-AB12", string serial = "5CG1234XYZ", string mac = "00155D010203") =>
        new(key, name, "Windows 11 Pro", "Professional", serial, [mac], null, "1.2.0");

    [Fact]
    public async Task Branch_join_flow_names_provisions_and_completes()
    {
        var ps = Ad("CAI-PC-001", "CAI-PC-002");
        var prov = new FakeProvisioner();
        var svc = Service(ps, prov);
        var branch = await svc.CreateBranchAsync(new BranchRequest("Cairo", "cai", "OU=Branches,DC=corp,DC=example,DC=com", CreateOu: true, UseZeroTier: true), default);
        Assert.Equal("CAI", branch.Prefix);
        Assert.Equal("OU=Cairo,OU=Branches,DC=corp,DC=example,DC=com", branch.OuDn);
        Assert.StartsWith("CAI-", branch.Key);
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateBranchAsync(new BranchRequest("Cairo 2", "CAI", null, false, false), default));

        await Assert.ThrowsAsync<JoinDeniedException>(() => svc.RequestAsync(Req("WRONG"), "10.0.0.9", "https://dc01:8443", "192.168.1.10", null, default));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.RequestAsync(Req(branch.Key) with { Edition = "Core" }, "10.0.0.9", "https://dc01:8443", null, null, default));

        var res = await svc.RequestAsync(Req(branch.Key.ToLowerInvariant()), "10.147.20.31", "https://10.147.20.5:8443", "10.147.20.5", "AB12", default);
        Assert.Equal("CAI-PC-003", res.ComputerName);
        Assert.Equal("corp.example.com", res.Domain);
        Assert.Equal("ODJ-BLOB", System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(res.Blob)));
        Assert.Equal(("corp.example.com", "CAI-PC-003", "OU=Cairo,OU=Branches,DC=corp,DC=example,DC=com", false), prov.Calls[0]);
        Assert.Contains("192.168.1.10", res.DnsServers);
        Assert.Equal("https://10.147.20.5:8443", res.AgentServer);
        Assert.False(string.IsNullOrEmpty(res.AgentKey));

        // Same PC retries: same name, account reused; another PC gets the next number.
        var again = await svc.RequestAsync(Req(branch.Key), "10.147.20.31", "https://x", null, null, default);
        Assert.Equal("CAI-PC-003", again.ComputerName);
        Assert.True(prov.Calls[1].Reuse);
        var other = await svc.RequestAsync(Req(branch.Key, "DESKTOP-ZZ", "SN-OTHER-1", "AABBCCDDEEFF"), "10.147.20.32", "https://x", null, null, default);
        Assert.Equal("CAI-PC-004", other.ComputerName);

        var done = await svc.CompleteAsync(new JoinCompletion(branch.Key, res.RequestId, true, "Joined"), default);
        Assert.Equal(JoinStatus.Completed, done.Status);
        Assert.Equal("DESKTOP-AB12", done.PreviousName);
        Assert.Equal(1, svc.Branches().Single().Joined);
        Assert.Equal("CAI-PC-005", svc.Branches().Single().NextName);

        var rotated = svc.RotateKey(branch.Id);
        Assert.NotEqual(branch.Key, rotated.Key);
        await Assert.ThrowsAsync<JoinDeniedException>(() => svc.RequestAsync(Req(branch.Key), null, "https://x", null, null, default));
    }

    private static ZeroTierNetworkUpdate Net(string nwid, string mode = "manual", string? token = null, string? address = null, int? max = null, string? name = null) =>
        new(name, mode, nwid, null, token, address, max);

    [Fact]
    public async Task ZeroTier_networks_are_validated_and_the_token_is_never_returned()
    {
        var svc = Service(Ad(), new FakeProvisioner());
        await Assert.ThrowsAsync<ArgumentException>(() => svc.SaveZeroTierNetworkAsync(null, Net("123", "central", "t"), default));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.SaveZeroTierNetworkAsync(null, new ZeroTierNetworkUpdate(null, "selfHosted", "8056c2e21c000001", "ftp://x", "t", null), default));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c000001", "none"), default));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c000001", max: 0), default));
        var v = await svc.SaveZeroTierNetworkAsync(null, Net("8056C2E21C000001", "central", "secret-token", "10.147.20.5"), default);
        Assert.Equal("8056c2e21c000001", v.NetworkId);
        Assert.Equal("ZeroTier 1", v.Name);
        Assert.True(v.HasToken);
        Assert.DoesNotContain("secret-token", JsonSerializer.Serialize(svc.ZeroTierViews()));
        Assert.DoesNotContain("secret-token", File.ReadAllText(JsonFile.PathOf("join", "zerotier-networks.json"))); // DPAPI-protected at rest
        Assert.DoesNotContain("secret-token", File.ReadAllText(JsonFile.PathOf("join", "zerotier-accounts.json")));
        Assert.DoesNotContain("secret-token", JsonSerializer.Serialize(svc.ZeroTierAccountViews()));
        var kept = await svc.SaveZeroTierNetworkAsync(v.Id, Net("8056c2e21c000001", "central", name: "Main"), default); // empty token keeps the old one
        Assert.True(kept.HasToken);
        Assert.Equal("Main", kept.Name);
        // The same network cannot be added twice; a second network (another free account) can.
        await Assert.ThrowsAsync<ArgumentException>(() => svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c000001"), default));
        var second = await svc.SaveZeroTierNetworkAsync(null, Net("a09acf0233000002", "central", "other-account-token"), default);
        Assert.Equal(2, svc.ZeroTierViews().Count);
        Assert.True(await svc.DeleteZeroTierNetworkAsync(second.Id, default));
        Assert.Single(svc.ZeroTierViews());
    }

    [Fact]
    public async Task Manual_ZeroTier_mode_needs_only_the_network_id()
    {
        var svc = Service(Ad(), new FakeProvisioner());
        var v = await svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c000001", "central", "secret-token"), default);
        v = await svc.SaveZeroTierNetworkAsync(v.Id, Net("8056c2e21c000001", "manual", "ignored", "10.147.17.111"), default);
        Assert.Equal("manual", v.Mode);
        Assert.False(v.HasToken);                          // switching to manual drops the stored API token
        Assert.Equal("10.147.17.111", svc.ServerZeroTierAddress(svc.Network(v.Id)));
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => svc.MembersAsync(v.Id, default));
        Assert.Contains("my.zerotier.com", ex.Message);    // no API calls in manual mode
    }

    [Fact]
    public async Task The_single_network_of_older_versions_is_migrated()
    {
        var secrets = new SecretBox(new FakeMachineProtector());
        JsonFile.Save(JsonFile.PathOf("join", "zerotier.json"), new ZeroTierSettings
        {
            Mode = "central", NetworkId = "8056c2e21c000001", ProtectedToken = secrets.Protect("old-token"), ServerAddress = "10.147.17.111", RejectedNodes = ["a1b2c3d4e5"],
        });
        JsonFile.Save(JsonFile.PathOf("join", "history.json"), new List<JoinRecord>
        {
            new() { Id = Guid.NewGuid(), ComputerName = "BR1-PC-001", ZeroTierNodeId = "0f0f0f0f0f", Status = JoinStatus.Completed },
        });
        var svc = Service(new CentralStub(), secrets);
        var n = Assert.Single(svc.ZeroTierNetworks());
        Assert.Equal(("central", "8056c2e21c000001", "10.147.17.111"), (n.Mode, n.NetworkId, n.ServerAddress));
        Assert.Null(n.ProtectedToken); // the token moved into an account
        Assert.Equal("old-token", secrets.Unprotect(svc.ZeroTierAccounts().Single(a => a.Id == n.AccountId).ProtectedToken));
        Assert.Equal(["a1b2c3d4e5"], n.RejectedNodes);
        Assert.Equal("8056c2e21c000001", Assert.Single(svc.History()).ZeroTierNetworkId);
        Assert.Equal(2, svc.ZeroTierViews().Single().Used); // the joined PC + this server
    }

    /// <summary>Fake ZeroTier Central: lists <paramref name="networks"/> and records the token of every call.</summary>
    private sealed class CentralStub(string networksJson = "[]") : HttpMessageHandler
    {
        public List<string> Tokens { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Tokens.Add(request.Headers.Authorization?.Parameter ?? "");
            var json = request.RequestUri!.AbsolutePath.EndsWith("/network") ? networksJson : """{"config":{"name":"net"},"totalMemberCount":1}""";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) });
        }
    }

    private static JoinService Service(CentralStub central, SecretBox? secrets = null)
    {
        var ps = Ad();
        secrets ??= new SecretBox(new FakeMachineProtector());
        var agents = new AgentRegistry(secrets, TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        return new JoinService(secrets, new DirectoryService(ps), new DomainService(ps), agents, new FakeProvisioner(), TimeProvider.System,
            NullLogger<JoinService>.Instance, centralFactory: t => new ZeroTierCentral(t, new HttpClient(central)));
    }

    [Fact]
    public void Per_network_tokens_of_1_17_become_accounts_shared_by_token()
    {
        var secrets = new SecretBox(new FakeMachineProtector());
        JsonFile.Save(JsonFile.PathOf("join", "zerotier-networks.json"), new List<ZeroTierNetwork>
        {
            new() { Name = "Cairo A", Mode = "central", NetworkId = "8056c2e21c000001", ProtectedToken = secrets.Protect("token-one") },
            new() { Name = "Cairo B", Mode = "central", NetworkId = "8056c2e21c000002", ProtectedToken = secrets.Protect("token-one") },
            new() { Name = "Alex", Mode = "central", NetworkId = "8056c2e21c000003", ProtectedToken = secrets.Protect("token-two") },
            new() { Name = "No token", Mode = "central", NetworkId = "8056c2e21c000004" },
            new() { Name = "Own controller", Mode = "selfHosted", NetworkId = "8056c2e21c000005", ControllerUrl = "http://ctl:9993", ProtectedToken = secrets.Protect("auth-secret") },
            new() { Name = "Manual", Mode = "manual", NetworkId = "8056c2e21c000006" },
        });
        var svc = Service(new CentralStub(), secrets);
        var nets = svc.ZeroTierNetworks();
        var accounts = svc.ZeroTierAccounts();
        Assert.Equal(["Cairo A", "Alex"], accounts.Select(a => a.Name));
        Assert.Equal("token-one", secrets.Unprotect(accounts[0].ProtectedToken));
        Assert.Equal([accounts[0].Id, accounts[0].Id, accounts[1].Id, (Guid?)null, null, null], nets.Select(n => n.AccountId));
        Assert.All(nets.Where(n => n.Mode == "central"), n => Assert.Null(n.ProtectedToken));
        Assert.Equal("auth-secret", secrets.Unprotect(nets[4].ProtectedToken)); // self-hosted keeps its own token
        Assert.Equal([true, true, true, false, true, false], svc.ZeroTierViews().Select(v => v.HasToken));
        Assert.Equal([2, 1], svc.ZeroTierAccountViews().Select(a => a.Networks));
        Assert.Equal(2, Service(new CentralStub(), secrets).ZeroTierAccounts().Count); // migrated once
    }

    [Fact]
    public async Task ZeroTier_accounts_keep_their_token_secret_and_cannot_be_deleted_in_use()
    {
        var svc = Service(new CentralStub());
        await Assert.ThrowsAsync<ArgumentException>(() => svc.SaveZeroTierAccountAsync(null, new ZeroTierAccountUpdate("No token", null), default));
        var a = await svc.SaveZeroTierAccountAsync(null, new ZeroTierAccountUpdate(" Account 1 ", "tok-account-1"), default);
        Assert.Equal(("Account 1", true, 0), (a.Name, a.HasToken, a.Networks));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.SaveZeroTierAccountAsync(null, new ZeroTierAccountUpdate("Again", " tok-account-1 "), default));
        var renamed = await svc.SaveZeroTierAccountAsync(a.Id, new ZeroTierAccountUpdate("Branches", ""), default); // empty token keeps it
        Assert.True(renamed.HasToken);
        Assert.DoesNotContain("tok-account-1", JsonSerializer.Serialize(svc.ZeroTierAccountViews()));
        Assert.DoesNotContain("tok-account-1", File.ReadAllText(JsonFile.PathOf("join", "zerotier-accounts.json")));

        await Assert.ThrowsAsync<ArgumentException>(() => svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c000001", "central") with { AccountId = Guid.NewGuid() }, default));
        var n = await svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c000001", "central") with { AccountId = a.Id }, default);
        Assert.Equal((a.Id, true), (n.AccountId, n.HasToken));
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => svc.DeleteZeroTierAccountAsync(a.Id, default));
        Assert.Contains("ZeroTier 1", ex.Message);
        await svc.SaveZeroTierNetworkAsync(n.Id, Net("8056c2e21c000001", "manual"), default);
        Assert.Null(svc.Network(n.Id).AccountId);
        Assert.True(await svc.DeleteZeroTierAccountAsync(a.Id, default));
        Assert.False(await svc.DeleteZeroTierAccountAsync(a.Id, default));
    }

    [Fact]
    public async Task A_central_network_saved_with_a_token_reuses_or_creates_its_account()
    {
        var svc = Service(new CentralStub());
        var a = await svc.SaveZeroTierAccountAsync(null, new ZeroTierAccountUpdate("Account 1", "tok-1"), default);
        var reuse = await svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c000001", "central", "tok-1"), default);
        Assert.Equal(a.Id, reuse.AccountId);
        var created = await svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c000002", "central", "tok-2", name: "Alex"), default);
        Assert.NotEqual(a.Id, created.AccountId);
        Assert.Equal(["Account 1", "Alex"], svc.ZeroTierAccountViews().Select(x => x.Name));
        var kept = await svc.SaveZeroTierNetworkAsync(created.Id, Net("8056c2e21c000002", "central", name: "Alex 2"), default);
        Assert.Equal(created.AccountId, kept.AccountId); // no token, no account: keeps its account
    }

    [Fact]
    public async Task Discovery_lists_an_accounts_networks_and_marks_those_already_added()
    {
        var central = new CentralStub("""
            [{"id":"8056c2e21c000002","config":{"name":"Zeta"},"totalMemberCount":3},{"id":"8056c2e21c000001","config":{"name":"Alpha"},"totalMemberCount":7}]
            """);
        var svc = Service(central);
        var a = await svc.SaveZeroTierAccountAsync(null, new ZeroTierAccountUpdate("Account 1", "tok-1"), default);
        var added = await svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c000001", "manual"), default);
        var found = await svc.DiscoverZeroTierAsync(a.Id, default);
        Assert.Equal(["tok-1"], central.Tokens);
        Assert.Equal([new ZtDiscoveredNetwork("8056c2e21c000001", "Alpha", 7, added.Id), new ZtDiscoveredNetwork("8056c2e21c000002", "Zeta", 3, null)], found);
        await Assert.ThrowsAsync<KeyNotFoundException>(() => svc.DiscoverZeroTierAsync(Guid.NewGuid(), default));
    }

    [Fact]
    public async Task Central_networks_reach_the_controller_with_their_accounts_token()
    {
        var central = new CentralStub();
        var svc = Service(central);
        var a = await svc.SaveZeroTierAccountAsync(null, new ZeroTierAccountUpdate("Account 1", "tok-1"), default);
        var n = await svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c000001", "central") with { AccountId = a.Id }, default);
        await svc.TestZeroTierAsync(n.Id, default);
        await svc.SaveZeroTierAccountAsync(a.Id, new ZeroTierAccountUpdate("Account 1", "tok-1-new"), default);
        await svc.TestZeroTierAsync(n.Id, default); // one token change covers every network of the account
        Assert.Equal(["tok-1", "tok-1-new"], central.Tokens);
    }

    [Fact]
    public async Task Join_commands_move_to_the_next_ZeroTier_network_when_one_is_full()
    {
        // Network A (free account, limit 10) already has 10 devices on its controller; network B has room.
        var svc = Service(Ad(), new FakeProvisioner(), n => n.NetworkId == "8056c2e21c00000a" ? new FakeController(10) : new FakeController(3));
        var a = await svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c00000a", "central", "tok-a", "10.1.0.1", 10, "Account A"), default);
        var b = await svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c00000b", "central", "tok-b", "10.2.0.1", 10, "Account B"), default);
        var c = await svc.SaveZeroTierNetworkAsync(null, Net("8056c2e21c00000c", "manual"), default); // this server is not on it
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateBranchAsync(new BranchRequest("X", "XX", null, false, false, "zerotier", ZeroTierNetworks: [Guid.NewGuid()]), default));
        var branch = await svc.CreateBranchAsync(new BranchRequest("Branch One", "BR1", null, false, false, "zerotier", ZeroTierNetworks: [a.Id, b.Id, c.Id]), default);
        Assert.Equal([a.Id, b.Id, c.Id], branch.ZeroTierNetworks);

        var options = await svc.ZeroTierOptionsAsync(branch.Id, host => $"join --server https://{host}:8443", default);
        Assert.Equal(3, options.Count);
        Assert.True(options[0].Full);
        Assert.Equal("full", options[0].Problem);
        Assert.Equal(10, options[0].Used);
        Assert.Equal("join --server https://10.2.0.1:8443 --zerotier 8056c2e21c00000b", options.First(o => o.Command is not null && !o.Full).Command);
        Assert.Equal("serverNotOnZeroTier", options[2].Problem);

        // A device that joins over network B is recorded on it; deleting a network removes it from branches.
        var res = await svc.RequestAsync(Req(branch.Key) with { ZeroTierNodeId = "0f0f0f0f0f", ZeroTierNetworkId = "8056C2E21C00000B" }, "10.2.0.40", "https://10.2.0.1:8443", "10.2.0.1", null, default);
        Assert.Equal("8056c2e21c00000b", svc.History().Single(r => r.Id == res.RequestId).ZeroTierNetworkId);
        await svc.DeleteZeroTierNetworkAsync(a.Id, default);
        Assert.Equal([b.Id, c.Id], svc.Branches().Single().ZeroTierNetworks);
    }

    [Fact]
    public async Task Internal_and_vpn_branches_name_their_device()
    {
        var svc = Service(Ad(), new FakeProvisioner());
        var lan = await svc.CreateBranchAsync(new BranchRequest("Warehouse", "WH", null, false, false, "lan", ["10.10.0.0/16"], VpnDevice: "mikrotik", RoamingZeroTier: true), default);
        Assert.Equal("lan", lan.Connection);
        Assert.Null(lan.VpnDevice);           // only VPN branches have a device
        Assert.True(lan.RoamingZeroTier);     // laptops that leave the warehouse can use ZeroTier
        var mk = await svc.CreateBranchAsync(new BranchRequest("Alex", "ALX", null, false, false, "vpn", VpnDevice: "MikroTik"), default);
        Assert.Equal("mikrotik", mk.VpnDevice);
        var legacy = await svc.CreateBranchAsync(new BranchRequest("Giza", "GZ", null, false, false, "vpn"), default);
        Assert.Equal("sophos", legacy.VpnDevice);
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateBranchAsync(new BranchRequest("Tanta", "TN", null, false, false, "vpn", VpnDevice: "cisco-xyz"), default));
        var zt = await svc.CreateBranchAsync(new BranchRequest("Hurghada", "HRG", null, false, false, "zerotier", RoamingZeroTier: true), default);
        Assert.False(zt.RoamingZeroTier);     // already on ZeroTier
        Assert.Contains("IPsec", VpnDevices.Hint("mikrotik"));
        Assert.Contains("OPNsense", VpnDevices.Hint("opnsense"));
        Assert.Contains("Sophos", VpnDevices.Hint(null));
    }

    [Theory]
    [InlineData("ZeroTier One [8056c2e21c5e7a01]", "8056c2e21c5e7a01")]
    [InlineData("ZeroTier One [8056C2E21C5E7A01] 2", "8056c2e21c5e7a01")]
    [InlineData("ZeroTier One", null)]
    [InlineData("Ethernet [abc]", null)]
    public void Adapter_names_carry_the_network_id(string alias, string? expected) => Assert.Equal(expected, JoinService.NetworkIdOf(alias));

    [Fact]
    public async Task Branch_PC_on_ZeroTier_gets_only_DNS_servers_it_can_reach()
    {
        // This server is the DC (its name matches), LAN address 192.168.1.25, ZeroTier address 10.147.17.111.
        var ps = new FakeExecutor
        {
            Responder = c => c.Name switch
            {
                "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DNSRoot"] = "corp.contoso.com", ["NetBIOSName"] = "CONTOSO", ["DistinguishedName"] = "DC=contoso,DC=contoso,DC=com" }),
                "Get-ADDomainController" => FakeExecutor.Ok(new Dictionary<string, object?> { ["HostName"] = $"{Environment.MachineName}.corp.contoso.com", ["IPv4Address"] = "192.168.1.25" }),
                _ => FakeExecutor.Ok(),
            },
        };
        var svc = Service(ps, new FakeProvisioner());
        var b = await svc.CreateBranchAsync(new BranchRequest("Branch One", "BR1", null, false, true), default);

        var branchPc = await svc.RequestAsync(Req(b.Key), "10.147.17.76", "https://10.147.17.111:8443", "10.147.17.111", null, default);
        Assert.Equal(["10.147.17.111"], branchPc.DnsServers); // the LAN address is unreachable over ZeroTier: not sent

        var officePc = await svc.RequestAsync(Req(b.Key, "PC-OFFICE", "SN-2", "AABBCCDDEE01"), "192.168.1.40", "https://192.168.1.25:8443", "192.168.1.25", null, default);
        Assert.Equal(["192.168.1.25"], officePc.DnsServers);

        Assert.True(JoinService.SameSubnet("192.168.1.25", "192.168.1.40"));
        Assert.False(JoinService.SameSubnet("192.168.1.25", "10.147.17.76"));
        Assert.False(JoinService.SameSubnet("192.168.1.25", null));
    }

    [Fact]
    public async Task Vpn_branch_networks_devices_and_dns()
    {
        Assert.Equal(["192.168.2.0/24", "10.20.0.0/16"], JoinService.CleanSubnets(["192.168.2.77/24", " 10.20.5.1/16 ", "192.168.2.0"]));
        Assert.Throws<ArgumentException>(() => JoinService.CleanSubnets(["192.168.2.0/40"]));
        Assert.Throws<ArgumentException>(() => JoinService.CleanSubnets(["branch-lan"]));
        Assert.True(JoinService.InSubnets("192.168.2.40", ["192.168.2.0/24"]));
        Assert.False(JoinService.InSubnets("192.168.3.40", ["192.168.2.0/24"]));

        var ps = new FakeExecutor
        {
            Responder = c => c.Name switch
            {
                "Get-ADDomain" => FakeExecutor.Ok(new Dictionary<string, object?> { ["DNSRoot"] = "corp.contoso.com", ["NetBIOSName"] = "CONTOSO", ["DistinguishedName"] = "DC=contoso,DC=contoso,DC=com" }),
                "Get-ADDomainController" => FakeExecutor.Ok(new Dictionary<string, object?> { ["HostName"] = $"{Environment.MachineName}.corp.contoso.com", ["IPv4Address"] = "192.168.1.25" }),
                _ => FakeExecutor.Ok(),
            },
        };
        var secrets = new SecretBox(new FakeMachineProtector());
        var agents = new AgentRegistry(secrets, TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        var svc = new JoinService(secrets, new DirectoryService(ps), new DomainService(ps), agents, new FakeProvisioner(), TimeProvider.System, NullLogger<JoinService>.Instance);

        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateBranchAsync(new BranchRequest("Alex", "ALX", null, false, false, "satellite"), default));
        var b = await svc.CreateBranchAsync(new BranchRequest("Alex", "ALX", null, false, false, "vpn", ["192.168.2.0/24"]), default);
        Assert.Equal("vpn", b.Connection);
        Assert.False(b.UseZeroTier);
        Assert.Equal("192.168.1.25", await svc.ServerLanAddressAsync(default));

        // A PC in the VPN branch reaches the DC through the tunnel: its DNS server is the DC's office address.
        var res = await svc.RequestAsync(Req(b.Key), "192.168.2.40", "https://192.168.1.25:8443", "192.168.1.25", null, default);
        Assert.Equal(["192.168.1.25"], res.DnsServers);

        // Devices are matched to the branch by network.
        var key = agents.EnrollmentKey();
        var e1 = agents.Enroll(new Core.Agents.EnrollRequest(key, "ALX-PC-001", "CONTOSO", "Windows 11", "1.6.0"), "192.168.2.40")!;
        agents.Accept(agents.Authenticate(e1.AgentId, e1.Secret)!, new Core.Agents.AgentReport { MachineName = "ALX-PC-001", IpAddresses = ["192.168.2.40"] }, "192.168.2.40");
        var e2 = agents.Enroll(new Core.Agents.EnrollRequest(key, "HQ-PC-001", "CONTOSO", "Windows 11", "1.6.0"), "192.168.1.50")!;
        agents.Accept(agents.Authenticate(e2.AgentId, e2.Secret)!, new Core.Agents.AgentReport { MachineName = "HQ-PC-001", IpAddresses = ["192.168.1.50"] }, "192.168.1.50");
        var h = Assert.Single(svc.Health());
        Assert.Equal(1, h.Devices);
        Assert.Equal(1, h.Online);
        Assert.Equal(["ALX-PC-001"], h.Machines);
        Assert.Equal(1, svc.Branches().Single().Online);

        // Branches saved before 1.6.0 (UseZeroTier only) keep working.
        Assert.Equal("zerotier", new Branch { UseZeroTier = true }.EffectiveConnection);
        Assert.Equal("hq", new Branch().EffectiveConnection);
    }

    [Fact]
    public async Task Branches_cannot_use_the_Domain_Controllers_OU()
    {
        var ps = Ad();
        var svc = Service(ps, new FakeProvisioner());
        const string dcOu = "OU=Domain Controllers,DC=corp,DC=example,DC=com";
        // Neither as the OU itself, nor as the parent of a new branch OU (the mistake seen on a real server).
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateBranchAsync(new BranchRequest("Branch One", "BR1", dcOu, CreateOu: false, UseZeroTier: true), default));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateBranchAsync(new BranchRequest("Branch One", "BR1", dcOu, CreateOu: true, UseZeroTier: true), default));
        await Assert.ThrowsAsync<ArgumentException>(() => svc.CreateBranchAsync(new BranchRequest("Branch One", "BR1", "OU=Branch One," + dcOu, CreateOu: false, UseZeroTier: true), default));
        Assert.DoesNotContain(ps.Commands, c => c.Name == "New-ADOrganizationalUnit"); // nothing was created in AD
        var ok = await svc.CreateBranchAsync(new BranchRequest("Branch One", "BR1", null, CreateOu: true, UseZeroTier: true), default);
        Assert.Equal("BR1", ok.Prefix);
    }

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        try { System.IO.Directory.Delete(_dir, true); } catch (IOException) { }
    }
}

[SupportedOSPlatform("windows")]
public class PastedCommandTests
{
    [Fact]
    public void Full_command_from_the_page()
    {
        var a = ServerGuard.Join.PastedCommand.Parse(
            "ServerGuard.Join.exe --server https://10.147.17.111:8443 --key BR1-0A547-3694B --thumbprint AB12 --zerotier 8056c2e21c5e7a01");
        Assert.Equal(["--server", "https://10.147.17.111:8443", "--key", "BR1-0A547-3694B", "--thumbprint", "AB12", "--zerotier", "8056c2e21c5e7a01"], a);
    }

    [Fact]
    public void What_was_actually_pasted_on_the_branch_PC()
    {
        // Missing "--" before server and no program name (screenshot from the branch PC).
        var a = ServerGuard.Join.PastedCommand.Parse("server https://10.147.17.111:5000 --zerotier 8056c2e21c5e7a01");
        Assert.Equal(["--server", "https://10.147.17.111:5000", "--zerotier", "8056c2e21c5e7a01"], a);
    }

    [Theory]
    [InlineData(@".\ServerGuard.Join.exe --server https://dc01:8443 --key K1")]
    [InlineData(@"& 'C:\Users\a b\Desktop\ServerGuard.Join.exe' --server https://dc01:8443 --key K1")]
    [InlineData(@"""C:\Tools\ServerGuard.Join.exe"" /server https://dc01:8443 /key K1")]
    public void Program_name_quotes_and_slashes_are_ignored(string line)
    {
        var a = ServerGuard.Join.PastedCommand.Parse(line);
        Assert.Equal(["--server", "https://dc01:8443", "--key", "K1"], a);
    }

    [Fact]
    public void Just_an_address()
    {
        Assert.Equal(["--server", "https://dc01:8443"], ServerGuard.Join.PastedCommand.Parse("  https://dc01:8443  "));
        Assert.Empty(ServerGuard.Join.PastedCommand.Parse("dc01"));
        Assert.Equal(["--server", "https://dc01:8443", "--no-reboot"], ServerGuard.Join.PastedCommand.Parse("--server https://dc01:8443 --no-reboot"));
    }
}

[SupportedOSPlatform("windows")]
public class ZeroTierLocalHealthTests
{
    private const string Nwid = "8056c2e21c5e7a01";
    private static readonly DateTimeOffset Now = new(2026, 11, 24, 15, 0, 0, TimeSpan.Zero);

    private static JsonNode Networks(string status) => JsonNode.Parse(
        $$"""[{"nwid":"{{Nwid}}","name":"admin's 1st network","status":"{{status}}","assignedAddresses":["10.147.17.111/24"]}]""")!;

    [Fact]
    public void Controller_without_a_path_is_the_outage_seen_on_the_real_server()
    {
        // listpeers on the server during the outage: controller 8056c2e21c had no path and latency -1.
        var peers = JsonNode.Parse("""
            [{"address":"8056c2e21c","latency":-1,"paths":[],"role":"LEAF"},
             {"address":"ab653b0b49","latency":0,"paths":[{"address":"192.168.1.5/58888","lastReceive":1795600000000,"active":true}],"role":"LEAF"}]
            """)!;
        var h = ServerGuard.Infrastructure.Join.ZeroTierLocal.Evaluate(JsonNode.Parse("""{"online":true}""")!, peers, Networks("OK"), Nwid, Now);
        Assert.False(h.Healthy);
        Assert.False(h.ControllerReachable);
        Assert.Equal("OK", h.NetworkStatus); // the network still says OK: that is why nobody noticed
        Assert.Contains("controller", h.Problem);
    }

    [Fact]
    public void Healthy_when_the_controller_answers()
    {
        var recent = Now.AddSeconds(-20).ToUnixTimeMilliseconds();
        var peers = JsonNode.Parse($$"""[{"address":"8056c2e21c","latency":42,"paths":[{"address":"1.2.3.4/9993","lastReceive":{{recent}}}],"role":"LEAF"}]""")!;
        var h = ServerGuard.Infrastructure.Join.ZeroTierLocal.Evaluate(JsonNode.Parse("""{"online":true}""")!, peers, Networks("OK"), Nwid, Now);
        Assert.True(h.Healthy);
        Assert.Equal(42, h.ControllerLatencyMs);
        Assert.Null(h.Problem);
    }

    [Fact]
    public void Offline_node_and_denied_network_are_reported()
    {
        var none = JsonNode.Parse("[]")!;
        var offline = ServerGuard.Infrastructure.Join.ZeroTierLocal.Evaluate(JsonNode.Parse("""{"online":false}""")!, none, Networks("OK"), Nwid, Now);
        Assert.Contains("UDP 9993", offline.Problem);
        var denied = ServerGuard.Infrastructure.Join.ZeroTierLocal.Evaluate(JsonNode.Parse("""{"online":true}""")!, none, Networks("ACCESS_DENIED"), Nwid, Now);
        Assert.Contains("ACCESS_DENIED", denied.Problem);
        var notMember = ServerGuard.Infrastructure.Join.ZeroTierLocal.Evaluate(JsonNode.Parse("""{"online":true}""")!, none, JsonNode.Parse("[]")!, Nwid, Now);
        Assert.Contains("not a member", notMember.Problem);
    }
}
