using ServerGuard.Api.Auth;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;

namespace ServerGuard.Api.Endpoints;

internal static class EndpointHelpers
{
    /// <summary>Runs a change, records it in the audit chain (success or failure) and maps errors to 400.</summary>
    public static async Task<IResult> Audited(HttpContext ctx, IAuditLog audit, string action, string? target,
        Func<Task<object?>> work, string? details = null)
    {
        var user = ctx.User.UserName();
        var ip = AuthEndpoints.Ip(ctx);
        try
        {
            var result = await work();
            await audit.AppendAsync(new AuditEvent(user, action, target, details, true, ip));
            return result is null ? Results.Ok() : Results.Ok(result);
        }
        catch (Exception ex) when (ex is DirectoryValidationException or PowerShellExecutionException or ArgumentException)
        {
            await audit.AppendAsync(new AuditEvent(user, action, target, Truncate(ex.Message), false, ip));
            return Results.BadRequest(new { error = ex.Message });
        }
        catch (KeyNotFoundException ex)
        {
            return Results.NotFound(new { error = ex.Message });
        }
    }

    public static Task<IResult> Audited(HttpContext ctx, IAuditLog audit, string action, string? target, Func<Task> work, string? details = null) =>
        Audited(ctx, audit, action, target, async () => { await work(); return null; }, details);

    /// <summary>Read-only query: AD/PowerShell failures become 503 with the message (e.g. "no domain yet").</summary>
    public static async Task<IResult> Query<T>(Func<Task<T>> query)
    {
        try { return Results.Ok(await query()); }
        catch (DirectoryValidationException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (PowerShellExecutionException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status503ServiceUnavailable); }
    }

    private static string Truncate(string s) => s.Length <= 500 ? s : s[..500];
}
