using ServerGuard.Api.Auth;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;

namespace ServerGuard.Api.Endpoints;

public static class AuthEndpoints
{
    public sealed record CodeRequest(string Code);

    public static RouteGroupBuilder MapAuthEndpoints(this RouteGroupBuilder api)
    {
        var auth = api.MapGroup("/auth").RequireAuthorization(); // Windows auth only — no MFA needed to reach MFA

        auth.MapGet("/me", async (HttpContext ctx, MfaSession mfa, IMfaStore store) =>
        {
            var user = ctx.User.UserName();
            var record = await store.GetAsync(user);
            return Results.Ok(new
            {
                user,
                roles = ctx.User.AppRoles(),
                mfaRequired = mfa.Required,
                mfaEnrolled = record?.Confirmed == true,
                mfaVerified = mfa.IsVerified(ctx, user),
            });
        });

        auth.MapPost("/mfa/enroll", async (HttpContext ctx, IMfaStore store, IAuditLog audit, TimeProvider clock) =>
        {
            var user = ctx.User.UserName();
            if ((await store.GetAsync(user))?.Confirmed == true)
                return Results.Conflict(new { error = "MFA already enrolled. Ask a SuperAdmin to reset it." });

            var secret = Totp.GenerateSecret();
            await store.SaveAsync(new MfaRecord(user, secret, Confirmed: false, clock.GetUtcNow()));
            await audit.AppendAsync(new AuditEvent(user, "mfa.enroll.start", user, null, true, Ip(ctx)));
            return Results.Ok(new { otpauthUri = Totp.BuildProvisioningUri(secret, user), secret = Base32.Encode(secret) });
        });

        auth.MapPost("/mfa/confirm", async (CodeRequest req, HttpContext ctx, IMfaStore store, MfaSession mfa, IAuditLog audit, TimeProvider clock) =>
        {
            var user = ctx.User.UserName();
            var record = await store.GetAsync(user);
            if (record is null || record.Confirmed) return Results.BadRequest(new { error = "No pending enrollment." });

            var ok = Totp.Verify(record.Secret, req.Code, clock.GetUtcNow());
            await audit.AppendAsync(new AuditEvent(user, "mfa.enroll.confirm", user, null, ok, Ip(ctx)));
            if (!ok) return Results.BadRequest(new { error = "Invalid code." });

            await store.SaveAsync(record with { Confirmed = true });
            mfa.Issue(ctx, user);
            return Results.Ok();
        });

        auth.MapPost("/mfa/verify", async (CodeRequest req, HttpContext ctx, IMfaStore store, MfaSession mfa, IAuditLog audit, TimeProvider clock) =>
        {
            var user = ctx.User.UserName();
            var record = await store.GetAsync(user);
            if (record is not { Confirmed: true }) return Results.BadRequest(new { error = "MFA not enrolled." });

            var ok = Totp.Verify(record.Secret, req.Code, clock.GetUtcNow());
            await audit.AppendAsync(new AuditEvent(user, "auth.mfa.verify", user, null, ok, Ip(ctx)));
            if (!ok) return Results.Unauthorized();

            mfa.Issue(ctx, user);
            return Results.Ok();
        }).RequireRateLimiting("mfa");

        auth.MapPost("/logout", (HttpContext ctx, MfaSession mfa) =>
        {
            mfa.Clear(ctx);
            return Results.Ok();
        });

        return api;
    }

    internal static string? Ip(HttpContext ctx) => ctx.Connection.RemoteIpAddress?.ToString();
}
