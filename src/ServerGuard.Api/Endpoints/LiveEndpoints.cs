using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.Features;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Api.Endpoints;

/// <summary>The dashboard's live stream (Server-Sent Events) and the branch strip.</summary>
public static class LiveEndpoints
{
    private static readonly string[] Filtered = [Policies.ViewDashboard, Policies.ViewAudit];

    public static RouteGroupBuilder MapLiveEndpoints(this RouteGroupBuilder api)
    {
        // Sends the last hour (or what came after the Last-Event-ID the browser resumes from), then each new event as it happens.
        api.MapGet("/live/events", async (HttpContext ctx, LiveFeed feed, IAuthorizationService authz, IHostApplicationLifetime life, string? after) =>
        {
            // Stops with the service too, so open dashboards do not hold up a stop or an update.
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted, life.ApplicationStopping);
            var ct = linked.Token;
            var allowed = new List<string>();
            foreach (var p in Filtered) if ((await authz.AuthorizeAsync(ctx.User, p)).Succeeded) allowed.Add(p);

            long last = feed.ResumeFrom(after ?? ctx.Request.Headers["Last-Event-ID"].FirstOrDefault());
            IReadOnlyList<LiveEvent> backlog;
            if (last < 0)
            {
                last = feed.LastSeq;
                var upTo = last;
                backlog = [.. feed.Recent(TimeSpan.FromHours(1)).Where(e => e.Seq <= upTo)];
            }
            else backlog = feed.After(last);

            ctx.Response.Headers.ContentType = "text/event-stream";
            ctx.Response.Headers.CacheControl = "no-cache";
            ctx.Response.Headers["X-Accel-Buffering"] = "no";
            ctx.Features.Get<IHttpResponseBodyFeature>()?.DisableBuffering();

            async Task Send(IEnumerable<LiveEvent> events)
            {
                foreach (var e in events)
                {
                    last = Math.Max(last, e.Seq);
                    if (!LiveEvents.Visible(e, allowed)) continue;
                    await ctx.Response.WriteAsync($"id: {e.Id}\ndata: {JsonSerializer.Serialize(e, JsonSerializerOptions.Web)}\n\n", ct);
                }
                await ctx.Response.Body.FlushAsync(ct);
            }

            try
            {
                await ctx.Response.WriteAsync("retry: 3000\n\n", ct);
                await Send(backlog);
                while (!ct.IsCancellationRequested)
                {
                    using (var beat = CancellationTokenSource.CreateLinkedTokenSource(ct))
                    {
                        beat.CancelAfter(TimeSpan.FromSeconds(20));
                        try { await feed.WaitAsync(last, beat.Token); }
                        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                        {
                            await ctx.Response.WriteAsync(": ping\n\n", ct); // keeps proxies from closing a quiet connection
                            await ctx.Response.Body.FlushAsync(ct);
                            continue;
                        }
                    }
                    await Send(feed.After(last));
                }
            }
            catch (OperationCanceledException) { }
        }).RequireAuthorization(Policies.ViewDashboard);

        api.MapGet("/live/branches", (IServiceProvider sp) =>
            Results.Ok(sp.GetService<JoinService>()?.Health().Select(b => new { b.BranchId, b.Name, b.Devices, b.Online, b.Connection, b.LastSeen }).ToList()
                ?? []))
            .RequireAuthorization(Policies.ViewDashboard);
        return api;
    }
}
