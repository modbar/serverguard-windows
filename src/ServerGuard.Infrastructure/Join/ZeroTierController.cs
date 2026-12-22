using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ServerGuard.Infrastructure.Join;

public sealed record ZtMember(
    string NodeId, string? Name, bool Authorized, IReadOnlyList<string> IpAssignments, DateTimeOffset? LastSeen, string? PhysicalAddress, string? ClientVersion);

public sealed record ZtNetwork(string Id, string? Name, int Members);

/// <summary>A ZeroTier network controller: ZeroTier Central (my.zerotier.com) or a self-hosted controller.</summary>
public interface IZeroTierController
{
    Task<ZtNetwork> GetNetworkAsync(string networkId, CancellationToken ct);
    Task<IReadOnlyList<ZtMember>> ListMembersAsync(string networkId, CancellationToken ct);
    Task AuthorizeAsync(string networkId, string nodeId, bool authorized, string? name, CancellationToken ct);
    Task SetNameAsync(string networkId, string nodeId, string name, CancellationToken ct);
    Task DeleteAsync(string networkId, string nodeId, CancellationToken ct);
}

/// <summary>ZeroTier Central REST API v1 (https://api.zerotier.com/api/v1), authenticated with an account API token.</summary>
public sealed class ZeroTierCentral(string token, HttpClient? http = null, string baseUrl = "https://api.zerotier.com/api/v1") : IZeroTierController
{
    private readonly HttpClient _http = http ?? ZeroTierHttp.Shared;

    private HttpRequestMessage Req(HttpMethod method, string path, object? body = null)
    {
        var m = new HttpRequestMessage(method, $"{baseUrl.TrimEnd('/')}/{path}");
        m.Headers.Authorization = new AuthenticationHeaderValue("token", token);
        if (body is not null) m.Content = JsonContent.Create(body);
        return m;
    }

    public async Task<ZtNetwork> GetNetworkAsync(string networkId, CancellationToken ct)
    {
        var j = await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Get, $"network/{networkId}"), ct);
        return new ZtNetwork(networkId, j?["config"]?["name"]?.GetValue<string>(), j?["totalMemberCount"]?.GetValue<int>() ?? 0);
    }

    /// <summary>Every network this account's token can see (its own and those shared with it).</summary>
    public async Task<IReadOnlyList<ZtNetwork>> ListNetworksAsync(CancellationToken ct)
    {
        var j = await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Get, "network"), ct);
        return (j as JsonArray ?? []).OfType<JsonObject>()
            .Select(n => new ZtNetwork(
                n["id"]?.GetValue<string>() ?? "",
                n["config"]?["name"]?.GetValue<string>() is { Length: > 0 } name ? name : null,
                n["totalMemberCount"]?.GetValue<int>() ?? 0))
            .Where(n => n.Id.Length > 0).ToList();
    }

    public async Task<IReadOnlyList<ZtMember>> ListMembersAsync(string networkId, CancellationToken ct)
    {
        var j = await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Get, $"network/{networkId}/member"), ct);
        return (j as JsonArray ?? []).OfType<JsonObject>().Select(Parse).ToList();
    }

    public static ZtMember Parse(JsonObject m)
    {
        var config = m["config"] as JsonObject;
        var lastSeen = m["lastSeen"]?.GetValue<long>() ?? m["lastOnline"]?.GetValue<long>() ?? 0;
        return new ZtMember(
            m["nodeId"]?.GetValue<string>() ?? config?["address"]?.GetValue<string>() ?? "",
            m["name"]?.GetValue<string>() is { Length: > 0 } n ? n : null,
            config?["authorized"]?.GetValue<bool>() ?? false,
            (config?["ipAssignments"] as JsonArray ?? []).Select(x => x?.GetValue<string>()).OfType<string>().ToList(),
            lastSeen > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(lastSeen) : null,
            m["physicalAddress"]?.GetValue<string>(),
            m["clientVersion"]?.GetValue<string>());
    }

    public async Task AuthorizeAsync(string networkId, string nodeId, bool authorized, string? name, CancellationToken ct)
    {
        var body = new Dictionary<string, object> { ["config"] = new { authorized } };
        if (name is not null) body["name"] = name;
        await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Post, $"network/{networkId}/member/{nodeId}", body), ct);
    }

    public async Task SetNameAsync(string networkId, string nodeId, string name, CancellationToken ct) =>
        await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Post, $"network/{networkId}/member/{nodeId}", new { name }), ct);

    public async Task DeleteAsync(string networkId, string nodeId, CancellationToken ct) =>
        await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Delete, $"network/{networkId}/member/{nodeId}"), ct);
}

/// <summary>
/// Self-hosted controller: the ZeroTier One controller JSON API (http://controller:9993/controller/...), used by ztncui and
/// ZeroUI too, authenticated with the controller's authtoken.secret. The native API has no member names.
/// </summary>
public sealed class ZeroTierSelfHosted(string baseUrl, string authToken, HttpClient? http = null) : IZeroTierController
{
    private readonly HttpClient _http = http ?? ZeroTierHttp.Shared;

    private HttpRequestMessage Req(HttpMethod method, string path, object? body = null)
    {
        var m = new HttpRequestMessage(method, $"{baseUrl.TrimEnd('/')}/controller/{path}");
        m.Headers.Add("X-ZT1-Auth", authToken);
        if (body is not null) m.Content = JsonContent.Create(body);
        return m;
    }

    public async Task<ZtNetwork> GetNetworkAsync(string networkId, CancellationToken ct)
    {
        var j = await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Get, $"network/{networkId}"), ct);
        var members = await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Get, $"network/{networkId}/member"), ct);
        return new ZtNetwork(networkId, j?["name"]?.GetValue<string>(), (members as JsonObject)?.Count ?? 0);
    }

    public async Task<IReadOnlyList<ZtMember>> ListMembersAsync(string networkId, CancellationToken ct)
    {
        // GET .../member returns { "<nodeId>": <revision>, ... }; details need one call per member.
        var index = await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Get, $"network/{networkId}/member"), ct) as JsonObject ?? [];
        var list = new List<ZtMember>();
        foreach (var id in index.Select(kv => kv.Key).Take(2000))
        {
            var m = await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Get, $"network/{networkId}/member/{id}"), ct) as JsonObject;
            if (m is not null) list.Add(Parse(m));
        }
        return list;
    }

    public static ZtMember Parse(JsonObject m) => new(
        m["address"]?.GetValue<string>() ?? m["id"]?.GetValue<string>() ?? "",
        m["name"]?.GetValue<string>() is { Length: > 0 } n ? n : null,
        m["authorized"]?.GetValue<bool>() ?? false,
        (m["ipAssignments"] as JsonArray ?? []).Select(x => x?.GetValue<string>()).OfType<string>().ToList(),
        null, null, null);

    public async Task AuthorizeAsync(string networkId, string nodeId, bool authorized, string? name, CancellationToken ct) =>
        await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Post, $"network/{networkId}/member/{nodeId}", new { authorized }), ct);

    public Task SetNameAsync(string networkId, string nodeId, string name, CancellationToken ct) => Task.CompletedTask;

    public async Task DeleteAsync(string networkId, string nodeId, CancellationToken ct) =>
        await ZeroTierHttp.SendAsync(_http, Req(HttpMethod.Delete, $"network/{networkId}/member/{nodeId}"), ct);
}

public sealed class ZeroTierException(string message) : Exception(message);

internal static class ZeroTierHttp
{
    public static readonly HttpClient Shared = new() { Timeout = TimeSpan.FromSeconds(30) };

    public static async Task<JsonNode?> SendAsync(HttpClient http, HttpRequestMessage req, CancellationToken ct)
    {
        using (req)
        {
            HttpResponseMessage res;
            try { res = await http.SendAsync(req, ct); }
            catch (HttpRequestException ex) { throw new ZeroTierException($"ZeroTier controller unreachable: {ex.Message}"); }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new ZeroTierException("ZeroTier controller timed out."); }
            using (res)
            {
                var text = await res.Content.ReadAsStringAsync(ct);
                if (!res.IsSuccessStatusCode)
                {
                    var hint = res.StatusCode switch
                    {
                        System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden => " (check the API token)",
                        System.Net.HttpStatusCode.NotFound => " (check the network ID)",
                        _ => "",
                    };
                    throw new ZeroTierException($"ZeroTier controller returned {(int)res.StatusCode}{hint}.");
                }
                if (string.IsNullOrWhiteSpace(text)) return null;
                try { return JsonNode.Parse(text); }
                catch (JsonException) { throw new ZeroTierException("ZeroTier controller returned an invalid response."); }
            }
        }
    }
}
