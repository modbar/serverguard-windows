using System.Text.Json;
using ServerGuard.Agent;
using ServerGuard.Core.Agents;

namespace ServerGuard.Core.Tests;

/// <summary>What devices report about threats, heavy programs and repairs.</summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class AgentHealthTests
{
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    [Fact]
    public void Active_threat_kind_comes_from_its_name_on_the_server()
    {
        var t = new ActiveThreat("Trojan:Win32/Emotet", "Severe", null, @"file:_C:\Users\a\x.exe");
        Assert.Equal("trojan", t.Category);
        var json = JsonSerializer.Serialize(t, Web);
        Assert.Contains("\"category\":\"trojan\"", json);
        // The category the agent might send is ignored: the server recomputes it from the name.
        var back = JsonSerializer.Deserialize<ActiveThreat>("""{"name":"Ransom:Win32/X","category":"pua"}""", Web)!;
        Assert.Equal("ransomware", back.Category);
    }

    [Fact]
    public void An_older_agent_without_threat_names_still_reports()
    {
        var old = JsonSerializer.Deserialize<DefenderStatus>(
            """{"antivirusEnabled":true,"realTimeProtection":true,"signatureAgeDays":0,"activeThreats":2,"tamperProtected":true}""", Web)!;
        Assert.Equal(2, old.ActiveThreats);
        Assert.Null(old.Threats);
    }

    [Fact]
    public void The_status_probe_reads_threat_names_and_caps_them()
    {
        var many = string.Join(",", Enumerable.Range(1, 15).Select(i => $$"""{"name":"Trojan:Win32/T{{i}}","sev":5,"at":"2026-12-20T10:00:00Z","res":"file:_C:\\x{{i}}.exe"}"""));
        using var doc = JsonDocument.Parse($$"""{"list":[{{many}}]}""");
        var list = Probes.ParseThreats(doc.RootElement)!;
        Assert.Equal(10, list.Count);
        Assert.Equal("Trojan:Win32/T1", list[0].Name);
        Assert.Equal("Severe", list[0].Severity);
        Assert.Equal(new DateTimeOffset(2026, 12, 20, 10, 0, 0, TimeSpan.Zero), list[0].Detected);
        Assert.Equal(@"file:_C:\x1.exe", list[0].Resource);

        // One threat may come as an object; missing parts and odd severities do not fail the report.
        using var one = JsonDocument.Parse("""{"list":{"name":"PUA:Win32/X","sev":3,"at":null,"res":""}}""");
        var single = Assert.Single(Probes.ParseThreats(one.RootElement)!);
        Assert.Null(single.Severity);
        Assert.Null(single.Detected);
        Assert.Null(single.Resource);

        // An older script without the list.
        using var none = JsonDocument.Parse("""{"threats":2}""");
        Assert.Null(Probes.ParseThreats(none.RootElement));
    }

    [Fact]
    public void The_threat_alert_names_each_threat_and_its_kind()
    {
        var two = new DefenderStatus(true, true, 0, null, null, 2, true,
            [new ActiveThreat("Trojan:Win32/A", "Severe", null, null), new ActiveThreat("PUA:Win32/B", "Low", null, null)]);
        Assert.Equal("Trojan:Win32/A (trojan), PUA:Win32/B (pua)", two.DescribeThreats());
        var seven = two with { ActiveThreats = 7, Threats = [.. Enumerable.Range(1, 7).Select(i => new ActiveThreat($"Worm:Win32/W{i}", null, null, null))] };
        Assert.EndsWith("Worm:Win32/W5 (worm), and 2 more", seven.DescribeThreats());
        Assert.Contains("Update the agent", (two with { Threats = null }).DescribeThreats());
        Assert.Null((two with { ActiveThreats = 0 }).DescribeThreats());
    }

    [Fact]
    public void Firewall_profiles_that_are_off_are_read_from_the_status_probe()
    {
        IReadOnlyList<string>? Parse(string json)
        {
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            return Probes.ParseFirewallOff(doc.RootElement);
        }
        Assert.Equal(["Domain", "Public"], Parse("""{"fwOk":true,"fw":["Domain","Public","Domain","Bogus"]}"""));
        Assert.Equal(["Private"], Parse("""{"fwOk":true,"fw":"Private"}"""));
        Assert.Empty(Parse("""{"fwOk":true,"fw":[]}""")!);
        Assert.Empty(Parse("""{"fwOk":true}""")!);
        Assert.Null(Parse("""{"fwOk":false,"fw":[]}"""));
        Assert.Null(Parse("""{"av":true}"""));
    }
}
