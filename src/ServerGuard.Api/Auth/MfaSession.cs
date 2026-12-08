using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

namespace ServerGuard.Api.Auth;

public sealed class MfaOptions
{
    /// <summary>Must stay true in production. Can be disabled only for local development.</summary>
    public bool Required { get; set; } = true;
    public TimeSpan SessionLifetime { get; set; } = TimeSpan.FromHours(8);
}

/// <summary>
/// After Windows (Kerberos/NTLM) authentication, admins must prove a TOTP code.
/// Proof is kept in an encrypted, HttpOnly cookie bound to the Windows identity.
/// </summary>
public sealed class MfaSession(IDataProtectionProvider dp, IOptions<MfaOptions> options, TimeProvider clock)
{
    public const string CookieName = "sg_mfa";
    private readonly ITimeLimitedDataProtector _protector = dp.CreateProtector("ServerGuard.MfaSession.v1").ToTimeLimitedDataProtector();

    public bool Required => options.Value.Required;

    public void Issue(HttpContext ctx, string user)
    {
        var expires = clock.GetUtcNow().Add(options.Value.SessionLifetime);
        ctx.Response.Cookies.Append(CookieName, _protector.Protect(user.ToUpperInvariant(), expires), new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Expires = expires,
            Path = "/",
        });
    }

    public void Clear(HttpContext ctx) => ctx.Response.Cookies.Delete(CookieName);

    public bool IsVerified(HttpContext ctx, string? user)
    {
        if (!Required) return true;
        if (user is null || !ctx.Request.Cookies.TryGetValue(CookieName, out var token)) return false;
        try
        {
            return string.Equals(_protector.Unprotect(token), user.ToUpperInvariant(), StringComparison.Ordinal);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return false; // expired or forged
        }
    }
}

public sealed class MfaVerifiedRequirement : IAuthorizationRequirement;

public sealed class MfaVerifiedHandler(MfaSession session, IHttpContextAccessor http) : AuthorizationHandler<MfaVerifiedRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, MfaVerifiedRequirement requirement)
    {
        var ctx = http.HttpContext;
        if (ctx is not null && session.IsVerified(ctx, context.User.Identity?.Name))
            context.Succeed(requirement);
        return Task.CompletedTask;
    }
}

public static class PrincipalExtensions
{
    public static string UserName(this ClaimsPrincipal p) => p.Identity?.Name ?? "anonymous";

    public static string[] AppRoles(this ClaimsPrincipal p) =>
        [.. p.FindAll(RoleMappingClaimsTransformation.AppRoleClaim).Select(c => c.Value).Distinct()];
}
