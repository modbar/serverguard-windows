using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;

namespace ServerGuard.CodeSigning;

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class CodeSigningModule
{
    public static IServiceCollection AddServerGuardCodeSigning(this IServiceCollection services)
    {
        services.AddSingleton<SigningAuthority>();
        services.AddSingleton<CodeSigningService>();
        return services;
    }

    public static IEndpointRouteBuilder MapServerGuardCodeSigning(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/code-signing", (CodeSigningService s) => Results.Ok(s.Overview())).RequireAuthorization(Policies.ManageSecurity);

        // The in-house signing authority. Viewing and downloading the CA certificates (public) is for security staff; creating it
        // and getting a signing certificate is for administrators only: such a certificate signs programs every domain PC trusts.
        var g = app.MapGroup("/api/code-signing/authority");
        g.MapGet("/", (SigningAuthority a) => Results.Ok(a.View())).RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/root.cer", (SigningAuthority a) => Cer(a, root: true)).RequireAuthorization(Policies.ManageSecurity);
        g.MapGet("/issuing.cer", (SigningAuthority a) => Cer(a, root: false)).RequireAuthorization(Policies.ManageSecurity);
        g.MapPost("/", async (CreateAuthorityRequest req, HttpContext ctx, SigningAuthority a, IAuditLog audit) =>
        {
            try
            {
                var v = a.Create(req, Actor(ctx));
                await audit.AppendAsync(new AuditEvent(Actor(ctx), "codesign.authority", v.Root!.Subject,
                    $"{(req.Replace ? "replaced" : "created")}; root {v.Root.Thumbprint}; issuing {v.Issuing!.Thumbprint}", true, Ip(ctx)));
                return Results.Ok(v);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { return Results.BadRequest(new { error = ex.Message }); }
        }).RequireAuthorization(Policies.ManageDomain);
        g.MapPost("/issue", async (IssueRequest req, HttpContext ctx, SigningAuthority a, IAuditLog audit) =>
        {
            try
            {
                var r = a.Issue(req, Actor(ctx));
                await audit.AppendAsync(new AuditEvent(Actor(ctx), "codesign.issue", r.Certificate.Thumbprint,
                    $"until {r.Certificate.NotAfter:u}{(r.Certificate.Purpose is { } p ? "; " + p : "")}", true, Ip(ctx)));
                ctx.Response.Headers.CacheControl = "no-store";
                return Results.Ok(r);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or CryptographicException) { return Results.BadRequest(new { error = ex.Message }); }
        }).RequireAuthorization(Policies.ManageDomain);
        return app;
    }

    private static IResult Cer(SigningAuthority a, bool root)
    {
        try { return Results.File(a.Certificate(root), "application/pkix-cert", root ? "ServerGuard-Root-CA.cer" : "ServerGuard-Code-Signing-CA.cer"); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";
}
