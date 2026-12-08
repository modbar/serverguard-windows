using System.Collections.Concurrent;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;

namespace ServerGuard.Insights;

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
public static class InsightsModule
{
    public static IServiceCollection AddServerGuardInsights(this IServiceCollection services)
    {
        services.AddSingleton<WebInsights>();
        services.AddSingleton<InsightsCache>();
        return services;
    }

    public static IEndpointRouteBuilder MapServerGuardInsights(this IEndpointRouteBuilder app)
    {
        // Same protection as the activity page: SuperAdmin only, every view audited.
        var g = app.MapGroup("/api/insights").RequireAuthorization(Policies.ViewActivity);
        g.MapGet("/web", async (HttpContext ctx, WebInsights insights, InsightsCache cache, IAuditLog audit,
            DateTimeOffset? from, DateTimeOffset? to, string? user, int? top, int? perUser) =>
        {
            var end = to ?? DateTimeOffset.UtcNow;
            var start = from ?? end.AddDays(-7);
            if (start >= end || end - start > TimeSpan.FromDays(366)) return Results.BadRequest(new { error = "Invalid period (max 366 days)." });
            var options = new WebInsightsOptions(Math.Clamp(top ?? 25, 5, 200), Math.Clamp(perUser ?? 10, 3, 50),
                User: string.IsNullOrWhiteSpace(user) ? null : user.Trim());
            var report = cache.GetOrAdd($"{start:O}|{end:O}|{options}", () => insights.Analyze(start, end, options));
            var actor = ctx.User.Identity?.Name ?? "?";
            await audit.AppendAsync(new AuditEvent(actor, "insights.web.view", options.User, $"from {start:u} to {end:u}", true,
                ctx.Connection.RemoteIpAddress?.ToString()));
            return Results.Ok(report);
        });
        return app;
    }
}

/// <summary>Reports over many days of files are cached for two minutes (the page refreshes and switches tabs).</summary>
public sealed class InsightsCache
{
    private readonly ConcurrentDictionary<string, (DateTimeOffset At, WebInsightsReport Report)> _items = new();

    public WebInsightsReport GetOrAdd(string key, Func<WebInsightsReport> build)
    {
        var now = DateTimeOffset.UtcNow;
        if (_items.TryGetValue(key, out var hit) && now - hit.At < TimeSpan.FromMinutes(2)) return hit.Report;
        var report = build();
        _items[key] = (now, report);
        foreach (var old in _items.Where(kv => now - kv.Value.At > TimeSpan.FromMinutes(10)).Select(kv => kv.Key).ToList()) _items.TryRemove(old, out _);
        return report;
    }
}
