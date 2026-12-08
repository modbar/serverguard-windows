using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32;

namespace ServerGuard.Agent.Activity;

public sealed record UserProfile(string Sid, string Root, string User);

/// <summary>Real user profiles on this computer (domain and local accounts; not system/service profiles).</summary>
[SupportedOSPlatform("windows")]
public static class UserProfiles
{
    private static readonly ConcurrentDictionary<string, string> Names = new();

    public static IReadOnlyList<UserProfile> List()
    {
        var list = new List<UserProfile>();
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
        if (key is null) return list;
        foreach (var sid in key.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-", StringComparison.Ordinal)))
        {
            using var p = key.OpenSubKey(sid);
            if (p?.GetValue("ProfileImagePath") is not string raw) continue;
            var root = Environment.ExpandEnvironmentVariables(raw);
            if (!Directory.Exists(root)) continue;
            list.Add(new UserProfile(sid, root, Names.GetOrAdd(sid, s => Resolve(s, root))));
        }
        return list;
    }

    private static string Resolve(string sid, string root)
    {
        try { return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException)
        {
            return Path.GetFileName(root); // offline from the DC: the profile folder name is the user name
        }
    }
}
