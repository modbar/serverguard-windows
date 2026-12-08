using System.IO.Compression;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using ServerGuard.Agent;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Crypto;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Crypto;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Platform.Standby;

namespace ServerGuard.Core.Tests;

[SupportedOSPlatform("windows")]
public class SecretTransferTests
{
    private const string Key = "a-shared-key-of-at-least-24-chars";

    private static byte[] Zip(params (string Name, string Text)[] files)
    {
        var ms = new MemoryStream();
        using (var z = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, text) in files)
                using (var w = new StreamWriter(z.CreateEntry(name).Open())) w.Write(text);
        return ms.ToArray();
    }

    private static string Read(byte[] zip, string name)
    {
        using var z = new ZipArchive(new MemoryStream(zip));
        using var r = new StreamReader(z.GetEntry(name)!.Open());
        return r.ReadToEnd();
    }

    [Fact]
    public void Secrets_move_from_one_machine_key_to_another()
    {
        var primary = new FakeMachineProtector();
        var standby = new FakeMachineProtector();
        var token = Convert.ToBase64String(primary.Protect("smtp-password-123"u8.ToArray()));
        var notOurs = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)); // base64 data that is not a secret
        var json = JsonSerializer.Serialize(new
        {
            name = "إشعارات", smtp = new { password = token, host = "mail" }, list = new object[] { 1, token, new { deep = token } }, other = notOurs,
        });
        var zip = Zip(("monitoring/notifications.json", json), ("activity/x.ndjson", "{\"password\":\"" + token + "\"}"));

        var (wrapped, sent) = SecretTransfer.Wrap(zip, primary, Key);
        Assert.Equal(3, sent);
        var w = Read(wrapped, "monitoring/notifications.json");
        Assert.DoesNotContain(token, w);
        Assert.Contains(SecretTransfer.Prefix, w);
        Assert.Contains("إشعارات", w); // Arabic kept readable
        Assert.Contains(notOurs, w);
        Assert.Contains(token, Read(wrapped, "activity/x.ndjson")); // only .json files are rewritten

        Assert.Throws<UnauthorizedAccessException>(() => SecretTransfer.Unwrap(wrapped, standby, Key + "x"));
        var (arrived, received) = SecretTransfer.Unwrap(wrapped, standby, Key);
        Assert.Equal(3, received);
        using var doc = JsonDocument.Parse(Read(arrived, "monitoring/notifications.json"));
        var pw = doc.RootElement.GetProperty("smtp").GetProperty("password").GetString()!;
        Assert.Equal("smtp-password-123", Encoding.UTF8.GetString(standby.Unprotect(Convert.FromBase64String(pw))));
        Assert.Equal("smtp-password-123", Encoding.UTF8.GetString(standby.Unprotect(Convert.FromBase64String(
            doc.RootElement.GetProperty("list")[2].GetProperty("deep").GetString()!))));
        Assert.Equal("mail", doc.RootElement.GetProperty("smtp").GetProperty("host").GetString());
        Assert.Equal(notOurs, doc.RootElement.GetProperty("other").GetString());
        Assert.Equal(0, SecretTransfer.Wrap(Zip(("a.json", "{\"x\":1}"), ("b.json", "not json")), primary, Key).Count);
    }

    [Fact]
    public void Backup_vault_key_survives_the_move()
    {
        var primary = new FakeMachineProtector();
        var standby = new FakeMachineProtector();
        var vault = KeyVault.Create(primary);
        var master = KeyVault.UnlockWithMachine(vault.Envelope, primary);
        var zip = Zip(("vault/vault.json", JsonSerializer.Serialize(vault.Envelope, JsonFile.Options)));
        var (arrived, n) = SecretTransfer.Unwrap(SecretTransfer.Wrap(zip, primary, Key).Zip, standby, Key);
        Assert.Equal(1, n); // MachineWrapped only: RecoveryWrapped is not machine-protected
        var env = JsonSerializer.Deserialize<KeyEnvelope>(Read(arrived, "vault/vault.json"), JsonFile.Options)!;
        Assert.Equal(master, KeyVault.UnlockWithMachine(env, standby));
        Assert.Equal(vault.Envelope.RecoveryWrapped, env.RecoveryWrapped);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Dpapi_blobs_are_recognised()
    {
        var dpapi = new DpapiMachineKeyProtector();
        var blob = dpapi.Protect("x"u8.ToArray());
        Assert.True(dpapi.MayBeProtected(blob));
        Assert.False(dpapi.MayBeProtected(RandomNumberGenerator.GetBytes(64)));
        var zip = Zip(("s.json", JsonSerializer.Serialize(new { k = Convert.ToBase64String(blob) })));
        var (arrived, n) = SecretTransfer.Unwrap(SecretTransfer.Wrap(zip, dpapi, Key).Zip, dpapi, Key);
        Assert.Equal(1, n);
        using var doc = JsonDocument.Parse(Read(arrived, "s.json"));
        Assert.Equal("x", Encoding.UTF8.GetString(dpapi.Unprotect(Convert.FromBase64String(doc.RootElement.GetProperty("k").GetString()!))));
    }
}

[SupportedOSPlatform("windows")]
public class FailoverDecisionTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 8, 8, 0, 0, TimeSpan.Zero);
    private static readonly StandbySettings S = new(StandbyRoles.Standby, null, "k", 15, "https://dc1:8443", true, 30, ["sophos"]);

    private static (bool Go, DateTimeOffset? At, string? Waiting) D(
        DateTimeOffset now, DateTimeOffset? received, DateTimeOffset? pingOk = null, bool unverified = false, bool witness = true,
        bool snap = true, DateTimeOffset? paused = null, bool pending = false, StandbySettings? s = null) =>
        StandbyService.Decide(s ?? S, now, T0, received, pingOk, unverified, witness, snap, paused, pending);

    [Fact]
    public void Takes_over_only_when_primary_is_gone_and_a_witness_answers()
    {
        var last = T0.AddMinutes(10);
        Assert.Equal((false, last.AddMinutes(30), "waiting"), D(last.AddMinutes(29), last));
        Assert.True(D(last.AddMinutes(30), last).Go);
        Assert.Equal("witness", D(last.AddMinutes(45), last, witness: false).Waiting); // cut off ourselves: never take over
        Assert.Equal("unverified", D(last.AddMinutes(45), last, unverified: true).Waiting);
        Assert.False(D(last.AddMinutes(45), last, pingOk: last.AddMinutes(40)).Go);  // the primary still answers pings
        Assert.Equal("paused", D(last.AddMinutes(45), last, paused: last.AddMinutes(60)).Waiting);
        Assert.True(D(last.AddMinutes(61), last, paused: last.AddMinutes(60)).Go);
        Assert.Equal("no-copy", D(last.AddMinutes(45), null).Waiting);
        Assert.Equal("no-copy", D(last.AddMinutes(45), last, snap: false).Waiting);
        Assert.Equal("pending", D(last.AddMinutes(45), last, pending: true).Waiting);
        Assert.Equal("off", D(last.AddMinutes(45), last, s: S with { AutoFailover = false }).Waiting);
        Assert.Equal("off", D(last.AddMinutes(45), last, s: S with { Role = StandbyRoles.Primary }).Waiting);
        // Right after the standby service starts, the clock starts again.
        Assert.False(StandbyService.Decide(S, T0.AddMinutes(20), T0.AddMinutes(5), T0.AddMinutes(-60), null, false, true, true, null, false).Go);
    }

    [Fact]
    public void Proofs_witnesses_and_agent_rules()
    {
        var p = StandbyService.Proof("key-1", "cert|1|AB");
        Assert.True(StandbyService.ProofOk("key-1", "cert|1|AB", p));
        Assert.True(StandbyService.ProofOk("key-1", "cert|1|AB", p.ToLowerInvariant()));
        Assert.False(StandbyService.ProofOk("key-2", "cert|1|AB", p));
        Assert.False(StandbyService.ProofOk("key-1", "cert|1|AC", p));
        Assert.False(StandbyService.ProofOk("key-1", "cert|1|AB", null));

        Assert.Equal(("sophos", 443), StandbyService.ParseWitness("sophos"));
        Assert.Equal(("dc3.corp.local", 389), StandbyService.ParseWitness("dc3.corp.local:389"));
        Assert.Equal(("fe80::1", 443), StandbyService.ParseWitness("[fe80::1]"));
        Assert.Null(StandbyService.ParseWitness("a b"));
        Assert.Null(StandbyService.ParseWitness("host:99999"));
        Assert.Null(StandbyService.ParseWitness("http://x"));

        var now = T0.AddHours(1);
        Assert.False(AgentFailover.ShouldTry(2, now.AddMinutes(-30), DateTimeOffset.MinValue, now));
        Assert.False(AgentFailover.ShouldTry(5, now.AddMinutes(-4), DateTimeOffset.MinValue, now));
        Assert.True(AgentFailover.ShouldTry(3, now.AddMinutes(-5), DateTimeOffset.MinValue, now));
        Assert.False(AgentFailover.ShouldTry(9, now.AddMinutes(-30), now.AddMinutes(-1), now));
        Assert.True(AgentFailover.Same("https://DC2:8443/", "https://dc2:8443"));
        Assert.True(AgentFailover.Same([new FailoverServer("https://dc2:8443", "AB")], [new FailoverServer("https://dc2:8443/", "ab")]));
        Assert.False(AgentFailover.Same([new FailoverServer("https://dc2:8443", "AB")], null));
        Assert.False(AgentFailover.Same([], [new FailoverServer("https://dc2:8443", null)]));
    }
}

[Collection("JsonFile")]
[SupportedOSPlatform("windows")]
public class StandbyFailoverTests : IDisposable
{
    private const string Key = "a-shared-key-of-at-least-24-chars";
    private readonly string _previous = JsonFile.DataDirectory;
    private readonly TempDir _primaryDir = new(), _standbyDir = new();

    public void Dispose()
    {
        JsonFile.DataDirectory = _previous;
        _primaryDir.Dispose();
        _standbyDir.Dispose();
    }

    private static (StandbyService Svc, AgentRegistry Agents) Service(IMachineKeyProtector m, string? thumb = null)
    {
        var agents = new AgentRegistry(new SecretBox(m), TimeProvider.System, NullLogger<AgentRegistry>.Instance);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["ServerGuard:Https:Thumbprint"] = thumb }).Build();
        return (new StandbyService(new SecretBox(m), m, agents, BitLockerServiceTests.Alerts(), config, TimeProvider.System, NullLogger<StandbyService>.Instance), agents);
    }

    [Fact]
    public void Standby_receives_secrets_takes_over_and_tells_the_old_primary()
    {
        var pm = new FakeMachineProtector();
        var sm = new FakeMachineProtector();

        // Primary data: a notification password protected with the primary's machine key.
        JsonFile.DataDirectory = _primaryDir.Path;
        JsonFile.Save(JsonFile.PathOf("monitoring", "notify.json"), new { Password = new SecretBox(pm).Protect("p@ss") });
        var (wrapped, sent) = SecretTransfer.Wrap(StandbyService.Package(_primaryDir.Path), pm, Key);
        Assert.Equal(1, sent);
        var stamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var package = StandbyService.Seal(wrapped, Key, stamp);

        // Standby.
        JsonFile.DataDirectory = _standbyDir.Path;
        var (standby, _) = Service(sm, "ABCDEF0123");
        Assert.Throws<ArgumentException>(() => standby.Save(new StandbySettings(StandbyRoles.Standby, SharedKey: Key, AutoFailover: true)));
        Assert.Throws<ArgumentException>(() => standby.Save(new StandbySettings(StandbyRoles.Standby, SharedKey: Key, PrimaryUrl: "https://dc1:8443", AutoFailover: true)));
        standby.Save(new StandbySettings(StandbyRoles.Standby, SharedKey: Key, PrimaryUrl: "https://dc1:8443/", AutoFailover: true, Witnesses: ["sophos:443"]));
        Assert.Equal("https://dc1:8443", standby.Settings().PrimaryUrl);

        var r = standby.Receive(package, stamp, "DC1", 15);
        Assert.Equal(1, r.Secrets);
        Assert.Equal("ABCDEF0123", r.Thumbprint);
        Assert.True(StandbyService.ProofOk(Key, $"cert|{stamp}|ABCDEF0123", r.Proof));
        Assert.Throws<UnauthorizedAccessException>(() => standby.Receive(package, stamp, "DC1", 15)); // replay
        var status = standby.Status();
        Assert.Equal(1, status.SecretsReceived);
        Assert.NotNull(status.Failover);
        Assert.Equal("waiting", status.Failover!.Waiting);

        // Take over: the copy is restored at the next start, with the secret readable on this machine.
        standby.Activate(null, "automatic");
        Assert.Equal("pending", standby.Status().Failover!.Waiting);
        Assert.Contains("automatic", StandbyService.ApplyPendingRestore());
        var restored = JsonFile.Load<Dictionary<string, string>>(JsonFile.PathOf("monitoring", "notify.json"))!;
        Assert.Equal("p@ss", new SecretBox(sm).Unprotect(restored["password"]));
        var (after, agents) = Service(sm, "ABCDEF0123");
        Assert.Equal(StandbyRoles.Off, after.Settings().Role);
        Assert.NotNull(after.Status().TookOverUtc);
        after.RefreshRouting();
        Assert.Empty(agents.Routing.Failover!); // no standby of its own yet

        // The old primary comes back and sends a copy: it is told, with proof, to step down.
        var stamp2 = stamp + 60;
        var ex = Assert.Throws<SupersededException>(() => after.Receive(StandbyService.Seal(wrapped, Key, stamp2), stamp2, "DC1", 15));
        Assert.True(StandbyService.ProofOk(Key, $"superseded|{stamp2}|{ex.At.ToUnixTimeSeconds()}|{ex.Machine}", ex.Proof));
        Assert.Throws<UnauthorizedAccessException>(() => after.Receive(StandbyService.Seal(wrapped, Key + "x", stamp2), stamp2, "X", 15)); // no key, no answer
    }

    [Fact]
    public void Primary_offers_its_standby_to_agents_once_a_copy_went_through()
    {
        JsonFile.DataDirectory = _primaryDir.Path;
        var (svc, agents) = Service(new FakeMachineProtector());
        svc.Save(new StandbySettings(StandbyRoles.Primary, "https://dc2:8443", Key, 15));
        Assert.Empty(agents.Routing.Failover!); // not proven yet
        Assert.Null(agents.Routing.MoveTo);
        Assert.Throws<ArgumentException>(() => svc.Save(new StandbySettings(StandbyRoles.Primary, "https://dc2:8443", Key, 15, FailoverMinutes: 5)));
        Assert.Throws<ArgumentException>(() => svc.Save(new StandbySettings(StandbyRoles.Primary, "https://dc2:8443", Key, 15, Witnesses: ["bad host"])));
        Assert.Null(svc.Ping("short"));
        var ping = svc.Ping("0123456789abcdef0123")!;
        Assert.True(StandbyService.ProofOk(Key, $"ping|0123456789abcdef0123|{ping.Role}|{ping.Machine}", ping.Proof));
    }
}
