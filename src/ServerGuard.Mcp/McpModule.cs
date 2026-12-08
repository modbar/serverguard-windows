using System.ComponentModel;
using System.Reflection;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Server;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;

namespace ServerGuard.Mcp;

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
public static class McpModule
{
    public const string Path = "/mcp";
    public const string PolicyName = "McpApiToken";

    public static IServiceCollection AddServerGuardMcp(this IServiceCollection services, string version)
    {
        services.AddSingleton<ApiTokenStore>();
        services.AddHttpContextAccessor();
        // An extra scheme used ONLY by the /mcp endpoint; the dashboard's default (Windows sign-in + MFA) is unchanged.
        services.AddAuthentication().AddScheme<AuthenticationSchemeOptions, ApiTokenAuthenticationHandler>(ApiTokenAuthenticationHandler.SchemeName, null);
        services.AddAuthorization(o => o.AddPolicy(PolicyName, p => p.AddAuthenticationSchemes(ApiTokenAuthenticationHandler.SchemeName).RequireAuthenticatedUser()));
        services.AddMcpServer(o =>
            {
                o.ServerInfo = new() { Name = "ServerGuard", Version = version };
                o.ServerInstructions = "ServerGuard manages a Windows Server domain (Active Directory, devices with agents, security, backups). " +
                                       "Use get_overview first. Actions change production systems: confirm with the user before calling them.";
            })
            .WithHttpTransport(o => o.Stateless = true)
            .WithTools<ServerGuardTools>()
            // Expected failures (bad input, missing scope, AD/PowerShell errors) reach the agent with their message, so it can
            // correct itself; anything else stays a generic error.
            .WithRequestFilters(f => f.AddCallToolFilter(next => async (context, ct) =>
            {
                try { return await next(context, ct); }
                catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or KeyNotFoundException or McpAccessDeniedException
                                             or Core.Directory.DirectoryValidationException or Core.Execution.PowerShellExecutionException)
                {
                    throw new ModelContextProtocol.McpException(ex.Message);
                }
            }));
        return services;
    }

    public static IEndpointRouteBuilder MapServerGuardMcp(this IEndpointRouteBuilder app)
    {
        app.MapMcp(Path).RequireAuthorization(PolicyName);

        // Token management: SuperAdmin only (dashboard sign-in), audited. The secret is returned once.
        var g = app.MapGroup("/api/mcp").RequireAuthorization(Policies.ManageDomain);
        g.MapGet("/tokens", (ApiTokenStore store) => Results.Ok(store.List()));
        g.MapPost("/tokens", async (NewApiToken req, HttpContext ctx, ApiTokenStore store, IAuditLog audit) =>
        {
            var actor = ctx.User.Identity?.Name ?? "?";
            try
            {
                var created = store.Create(req, actor);
                await audit.AppendAsync(new AuditEvent(actor, "mcp.token.create", created.Token.Name, string.Join(",", created.Token.Scopes), true,
                    ctx.Connection.RemoteIpAddress?.ToString()));
                return Results.Ok(created);
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });
        g.MapDelete("/tokens/{id:guid}", async (Guid id, HttpContext ctx, ApiTokenStore store, IAuditLog audit) =>
        {
            var name = store.List().FirstOrDefault(t => t.Id == id)?.Name;
            if (!store.Revoke(id)) return Results.NotFound();
            await audit.AppendAsync(new AuditEvent(ctx.User.Identity?.Name ?? "?", "mcp.token.revoke", name, null, true, ctx.Connection.RemoteIpAddress?.ToString()));
            return Results.Ok();
        });
        g.MapGet("/tools", () => Results.Ok(Tools()));
        return app;
    }

    /// <summary>Tool catalogue for the dashboard (name, description, what it changes).</summary>
    public static IReadOnlyList<object> Tools() => typeof(ServerGuardTools).GetMethods(BindingFlags.Public | BindingFlags.Instance)
        .Select(m => (Method: m, Tool: m.GetCustomAttribute<McpServerToolAttribute>()))
        .Where(x => x.Tool is not null)
        .Select(x => (object)new
        {
            name = x.Tool!.Name ?? x.Method.Name,
            description = x.Method.GetCustomAttribute<DescriptionAttribute>()?.Description,
            readOnly = x.Tool.ReadOnly,
            destructive = x.Tool.Destructive,
        })
        .ToList();
}
