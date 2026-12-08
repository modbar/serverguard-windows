using System.Text.RegularExpressions;

namespace ServerGuard.Core.WebFilter;

/// <summary>Website policy ("default deny"): off, audit (nothing blocked, would-be-blocked shown) or enforce.</summary>
public static class WebFilterModes
{
    public const string Off = "off";
    public const string Audit = "audit";
    public const string Enforce = "enforce";

    public static bool IsValid(string? m) => m is Off or Audit or Enforce;
}

/// <summary>Allowed sites for one signed-in user. Unrestricted = temporary exception (no browser policy for this user).</summary>
public sealed record UserWebPolicy(string User, bool Unrestricted, IReadOnlyList<string> Allow);

/// <summary>What the agent applies to the browsers of the users signed in on its computer.</summary>
public sealed record AgentWebPolicy(string Mode, IReadOnlyList<string> AlwaysAllow, IReadOnlyList<UserWebPolicy> Users, string Version)
{
    public static readonly AgentWebPolicy Off = new(WebFilterModes.Off, [], [], "off");
}

/// <summary>Allowed-site entries are domain names; "example.com" also allows its subdomains (www., mail., ...).</summary>
public static partial class WebDomains
{
    [GeneratedRegex(@"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")]
    private static partial Regex Host();

    /// <summary>"https://www.Example.com/path", "*.example.com", "example.com." → "example.com"; null when not a domain.</summary>
    public static string? Normalize(string? input)
    {
        var s = (input ?? "").Trim().ToLowerInvariant();
        if (s.Length == 0) return null;
        if (s.Contains("://") && Uri.TryCreate(s, UriKind.Absolute, out var u)) s = u.Host;
        s = s.Split('/', '?', '#')[0].Split(':')[0].TrimEnd('.');
        if (s.StartsWith("*.", StringComparison.Ordinal)) s = s[2..];
        if (s.StartsWith("www.", StringComparison.Ordinal) && s.Count(c => c == '.') >= 2) s = s[4..];
        return Host().IsMatch(s) ? s : null;
    }

    /// <summary>True when the host is the domain or one of its subdomains.</summary>
    public static bool Covers(string domain, string host)
    {
        host = host.ToLowerInvariant().TrimEnd('.');
        return host == domain || host.EndsWith("." + domain, StringComparison.Ordinal);
    }

    public static bool IsAllowed(string? urlOrHost, IEnumerable<string> allowed)
    {
        var host = urlOrHost is not null && Uri.TryCreate(urlOrHost, UriKind.Absolute, out var u) ? u.Host : urlOrHost;
        return !string.IsNullOrEmpty(host) && allowed.Any(d => Covers(d, host));
    }
}
