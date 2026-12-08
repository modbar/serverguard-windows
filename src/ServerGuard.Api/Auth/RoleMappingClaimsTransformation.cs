using System.Security.Claims;
using System.Security.Principal;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Security;

namespace ServerGuard.Api.Auth;

/// <summary>
/// Maps AD security groups (or individual accounts) → application roles, e.g. "CONTOSO\SG-Helpdesk" → Helpdesk.
/// Prefer groups in production; individual accounts are mainly for break-glass and development.
/// </summary>
public sealed class RoleMappingOptions
{
    public Dictionary<string, string[]> RoleMappings { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class RoleMappingClaimsTransformation(IOptionsMonitor<RoleMappingOptions> options) : IClaimsTransformation
{
    public const string AppRoleClaim = "sg:role";

    public Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
    {
        if (principal.Identity is not { IsAuthenticated: true } identity || principal.HasClaim(c => c.Type == AppRoleClaim))
            return Task.FromResult(principal);

        var roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (role, groups) in options.CurrentValue.RoleMappings)
        {
            if (!Roles.All.Contains(role, StringComparer.OrdinalIgnoreCase)) continue;
            if (groups.Any(g => IsMember(principal, g))) roles.Add(role);
        }

        var extra = new ClaimsIdentity(roles.Select(r => new Claim(AppRoleClaim, r)), "ServerGuard");
        var result = new ClaimsPrincipal(principal.Identities.Append(extra));
        return Task.FromResult(result);
    }

    /// <summary>An entry matches if it is the user's own account name or a group the user belongs to.</summary>
    private static bool IsMember(ClaimsPrincipal principal, string group)
    {
        if (string.Equals(principal.Identity?.Name, group, StringComparison.OrdinalIgnoreCase))
            return true;

        if (OperatingSystem.IsWindows() && principal is WindowsPrincipal wp)
        {
            try { return wp.IsInRole(group); }
            catch (SystemException) { return false; } // group cannot be resolved
        }
        return principal.IsInRole(group);
    }
}
