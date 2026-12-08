using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32;
using ServerGuard.Core.WebFilter;

namespace ServerGuard.Agent.WebPolicy;

/// <summary>
/// Applies the website policy to each signed-in user's browsers through the browsers' own policies in that user's
/// registry hive (HKEY_USERS\SID\Software\Policies\...): block everything ("*"), allow the listed sites.
/// Edge, Chrome and Brave use URLBlocklist/URLAllowlist; Firefox uses WebsiteFilter. The values stay in the user's
/// hive, so the next sign-in is restricted immediately (no gap until the agent's next cycle).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class BrowserPolicyWriter(string? stateFile = null)
{
    private static readonly (string Key, string[] Internal)[] Chromium =
    [
        (@"Software\Policies\Microsoft\Edge", ["edge://*", "about:*", "file://*"]),
        (@"Software\Policies\Google\Chrome", ["chrome://*", "about:*", "file://*"]),
        (@"Software\Policies\BraveSoftware\Brave", ["brave://*", "chrome://*", "about:*", "file://*"]),
    ];
    private const string FirefoxKey = @"Software\Policies\Mozilla\Firefox\WebsiteFilter";

    private sealed class State
    {
        /// <summary>SID → policy version written (to skip rewriting, and to clean up after "off").</summary>
        public Dictionary<string, string> Written { get; set; } = [];
    }

    private readonly string _stateFile = stateFile ?? Path.Combine(AgentConfig.DataDirectory, "webpolicy-state.json");

    /// <summary>Applies the policy; returns a short summary for the log (null when nothing changed).</summary>
    public string? Apply(AgentWebPolicy policy, Func<string, string?>? sidOf = null, Func<string, RegistryKey?>? hiveOf = null)
    {
        sidOf ??= SidOf;
        hiveOf ??= sid => Registry.Users.OpenSubKey(sid, writable: true);
        var state = Load();
        var changes = new List<string>();

        if (policy.Mode != WebFilterModes.Enforce)
        {
            foreach (var sid in state.Written.Keys.ToList())
            {
                using var hive = hiveOf(sid);
                if (hive is null) continue; // user not signed in: removed at their next sign-in
                Remove(hive);
                state.Written.Remove(sid);
                changes.Add($"removed for {sid}");
            }
        }
        else
        {
            foreach (var p in policy.Users)
            {
                var sid = sidOf(p.User);
                if (sid is null) continue;
                using var hive = hiveOf(sid);
                if (hive is null) continue;
                var version = p.Unrestricted ? "unrestricted" : $"{policy.Version}";
                if (state.Written.TryGetValue(sid, out var v) && v == version) continue;
                if (p.Unrestricted)
                {
                    Remove(hive);
                    state.Written[sid] = version; // remembered, so the removal is not repeated (and logged) every cycle
                    changes.Add($"{p.User}: unrestricted");
                }
                else
                {
                    Write(hive, [.. policy.AlwaysAllow, .. p.Allow]);
                    state.Written[sid] = version;
                    changes.Add($"{p.User}: {p.Allow.Count} allowed sites");
                }
            }
        }
        if (changes.Count == 0) return null;
        Save(state);
        return string.Join("; ", changes);
    }

    public static void Write(RegistryKey hive, IReadOnlyCollection<string> allowedDomains)
    {
        foreach (var (key, internalPages) in Chromium)
        {
            using var k = hive.CreateSubKey(key, writable: true);
            k.DeleteSubKeyTree("URLBlocklist", throwOnMissingSubKey: false);
            k.DeleteSubKeyTree("URLAllowlist", throwOnMissingSubKey: false);
            using (var block = k.CreateSubKey("URLBlocklist")) block.SetValue("1", "*");
            using var allow = k.CreateSubKey("URLAllowlist");
            var i = 1;
            // "example.com" in Chromium patterns covers the domain and all its subdomains, any scheme/port/path.
            foreach (var entry in internalPages.Concat(allowedDomains).Distinct(StringComparer.OrdinalIgnoreCase))
                allow.SetValue((i++).ToString(), entry);
        }
        using var ff = hive.CreateSubKey(FirefoxKey, writable: true);
        ff.DeleteSubKeyTree("Block", throwOnMissingSubKey: false);
        ff.DeleteSubKeyTree("Exceptions", throwOnMissingSubKey: false);
        using (var block = ff.CreateSubKey("Block")) block.SetValue("1", "<all_urls>");
        using var exc = ff.CreateSubKey("Exceptions");
        var n = 1;
        foreach (var d in allowedDomains.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            exc.SetValue((n++).ToString(), $"*://{d}/*");
            if (!System.Net.IPAddress.TryParse(d, out _)) exc.SetValue((n++).ToString(), $"*://*.{d}/*");
        }
    }

    public static void Remove(RegistryKey hive)
    {
        foreach (var (key, _) in Chromium)
        {
            using var k = hive.OpenSubKey(key, writable: true);
            k?.DeleteSubKeyTree("URLBlocklist", throwOnMissingSubKey: false);
            k?.DeleteSubKeyTree("URLAllowlist", throwOnMissingSubKey: false);
        }
        hive.DeleteSubKeyTree(FirefoxKey, throwOnMissingSubKey: false);
    }

    /// <summary>"CONTOSO\sara" → SID (domain accounts resolve through the domain controller, cached by Windows).</summary>
    private static string? SidOf(string user)
    {
        try { return ((SecurityIdentifier)new NTAccount(user).Translate(typeof(SecurityIdentifier))).Value; }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException) { return null; }
    }

    private State Load()
    {
        try { return File.Exists(_stateFile) ? JsonSerializer.Deserialize<State>(File.ReadAllText(_stateFile)) ?? new State() : new State(); }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { return new State(); }
    }

    private void Save(State s)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_stateFile)!);
            File.WriteAllText(_stateFile, JsonSerializer.Serialize(s));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { AgentLog.Write($"Cannot save web policy state: {ex.Message}"); }
    }
}
