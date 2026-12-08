using System.Runtime.Versioning;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Operations.Lifecycle;

namespace ServerGuard.Assets;

public sealed record AssetLookup(Asset? Asset, string? Warranty, int? WarrantyDaysLeft);

/// <summary>Plug-in entry points: the API host calls these two methods and nothing else.</summary>
[SupportedOSPlatform("windows")]
public static class AssetsModule
{
    public static IServiceCollection AddServerGuardAssets(this IServiceCollection services)
    {
        services.AddSingleton(sp => new AssetService(
            sp.GetRequiredService<AgentRegistry>(), sp.GetRequiredService<AlertService>(), sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<ILogger<AssetService>>(),
            () => sp.GetService<LifecycleService>()?.History().Where(r => r.Kind == "offboard").Select(r => new Departure(r.User, r.At)).ToList() ?? []));
        services.AddHostedService<AssetWorker>();
        return services;
    }

    private static string Actor(HttpContext c) => c.User.Identity?.Name ?? "?";
    private static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "?";

    private static Task Audit(IAuditLog audit, HttpContext ctx, string action, string target, string? detail = null) =>
        audit.AppendAsync(new AuditEvent(Actor(ctx), action, target, detail, true, Ip(ctx)));

    private static async Task<IResult> Guarded(Func<Task<IResult>> work)
    {
        try { return await work(); }
        catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { return Results.BadRequest(new { error = ex.Message }); }
    }

    /// <summary>The employee's display name and department from AD, when the caller did not give them (best effort, AD may be absent).</summary>
    private static async Task<(string? Name, string? Department)> FromDirectory(IServiceProvider sp, string? user, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(user) || sp.GetService<DirectoryService>() is not { } dir) return (null, null);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            var u = await dir.GetUserAsync(user.Trim(), cts.Token);
            return (u.DisplayName ?? u.Name, u.Department);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return (null, null); }
    }

    private static string Describe(Asset a) => $"{a.Tag} {a.Name}";

    public static IEndpointRouteBuilder MapServerGuardAssets(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/assets").RequireAuthorization(Policies.ResetPasswords);

        g.MapGet("/", (AssetService s) => Results.Ok(s.Overview()));
        g.MapGet("/{id:guid}", (Guid id, AssetService s) => Guarded(() => Task.FromResult(Results.Ok(s.Get(id)))));
        g.MapGet("/lookup", (string? computer, string? holder, AssetService s) => Guarded(() =>
        {
            var settings = s.Settings();
            var today = DateOnly.FromDateTime(DateTime.Now);
            AssetLookup Wrap(Asset? a)
            {
                var (w, d) = AssetRules.Warranty(a?.WarrantyEnds, today, settings.WarnDays);
                return new AssetLookup(a, a is null ? null : w, d);
            }
            if (!string.IsNullOrWhiteSpace(computer)) return Task.FromResult(Results.Ok(new[] { Wrap(s.ForComputer(computer)) }.Where(x => x.Asset is not null)));
            if (!string.IsNullOrWhiteSpace(holder)) return Task.FromResult(Results.Ok(s.HeldBy(holder).Select(Wrap)));
            throw new ArgumentException("Give computer or holder.");
        }));

        g.MapPost("/", (AssetRequest req, HttpContext ctx, AssetService s, IAuditLog audit, IServiceProvider sp) => Guarded(async () =>
        {
            if (req.Holder is not null && req.HolderName is null)
            {
                var (name, dept) = await FromDirectory(sp, req.Holder, ctx.RequestAborted);
                req = req with { HolderName = name, Department = req.Department ?? dept };
            }
            var a = s.Save(null, req, Actor(ctx));
            s.Check();
            await Audit(audit, ctx, "asset.create", Describe(a), $"{a.Kind}; {a.Status}; serial={a.SerialNumber}; holder={a.Holder}");
            return Results.Ok(a);
        }));
        g.MapPut("/{id:guid}", (Guid id, AssetRequest req, HttpContext ctx, AssetService s, IAuditLog audit, IServiceProvider sp) => Guarded(async () =>
        {
            var before = s.Get(id);
            if (req.Holder is not null && req.HolderName is null && !string.Equals(req.Holder, before.Holder, StringComparison.OrdinalIgnoreCase))
                req = req with { HolderName = (await FromDirectory(sp, req.Holder, ctx.RequestAborted)).Name };
            var a = s.Save(id, req, Actor(ctx));
            s.Check();
            if (a.UpdatedUtc != before.UpdatedUtc) await Audit(audit, ctx, "asset.update", Describe(a), a.History[^1].Detail);
            return Results.Ok(a);
        }));
        g.MapPost("/{id:guid}/assign", (Guid id, AssignRequest req, HttpContext ctx, AssetService s, IAuditLog audit, IServiceProvider sp) => Guarded(async () =>
        {
            if (req.HolderName is null || req.Department is null)
            {
                var (name, dept) = await FromDirectory(sp, req.Holder, ctx.RequestAborted);
                req = req with { HolderName = req.HolderName ?? name, Department = req.Department ?? dept };
            }
            var a = s.Assign(id, req, Actor(ctx));
            s.Check();
            await Audit(audit, ctx, "asset.assign", Describe(a), a.History[^1].Detail);
            return Results.Ok(a);
        }));
        g.MapPost("/{id:guid}/return", (Guid id, ReturnRequest req, HttpContext ctx, AssetService s, IAuditLog audit) => Guarded(async () =>
        {
            var a = s.Return(id, req, Actor(ctx));
            s.Check();
            await Audit(audit, ctx, "asset.return", Describe(a), a.History[^1].Detail);
            return Results.Ok(a);
        }));
        g.MapPost("/discovered/{agentId:guid}", (Guid agentId, string? holder, HttpContext ctx, AssetService s, IAuditLog audit, IServiceProvider sp) => Guarded(async () =>
        {
            var a = s.AddDiscovered(agentId, holder, Actor(ctx));
            if (a.Holder is not null)
            {
                var (name, dept) = await FromDirectory(sp, a.Holder, ctx.RequestAborted);
                if (name is not null || dept is not null)
                    a = s.Save(a.Id, new AssetRequest(a.Tag, a.Name, a.Kind, a.Status, a.Manufacturer, a.Model, a.SerialNumber, a.ComputerName, a.Holder,
                        name, a.Department ?? dept, a.Location, a.Supplier, a.InvoiceNumber, a.PurchaseDate, a.Cost, a.WarrantyEnds, a.Notes), Actor(ctx));
            }
            s.Check();
            await Audit(audit, ctx, "asset.create", Describe(a), $"from agent {a.ComputerName}; serial={a.SerialNumber}; holder={a.Holder}");
            return Results.Ok(a);
        }));
        g.MapGet("/export.csv", (AssetService s) =>
            Results.File(Encoding.UTF8.GetBytes(AssetRules.ToCsv(s.All().OrderBy(a => a.Tag, StringComparer.OrdinalIgnoreCase))),
                "text/csv; charset=utf-8", $"assets-{DateTime.Now:yyyyMMdd}.csv"));

        // Deleting, bulk import and settings need a directory operator.
        g.MapDelete("/{id:guid}", (Guid id, HttpContext ctx, AssetService s, IAuditLog audit) => Guarded(async () =>
        {
            var a = s.Get(id);
            if (!s.Delete(id)) return Results.NotFound();
            await Audit(audit, ctx, "asset.delete", Describe(a), $"serial={a.SerialNumber}; holder={a.Holder}");
            return Results.NoContent();
        })).RequireAuthorization(Policies.ManageDirectory);
        g.MapPost("/import", async (HttpContext ctx, AssetService s, IAuditLog audit) =>
        {
            if (ctx.Request.ContentLength is > 10 * 1024 * 1024) return Results.BadRequest(new { error = "The file is too big (max 10 MB)." });
            using var reader = new StreamReader(ctx.Request.Body, Encoding.UTF8);
            var text = await reader.ReadToEndAsync(ctx.RequestAborted);
            return await Guarded(async () =>
            {
                var r = s.Import(text, Actor(ctx));
                s.Check();
                await Audit(audit, ctx, "asset.import", $"{r.Added} added, {r.Updated} updated", r.Errors.Count == 0 ? null : $"{r.Errors.Count} errors");
                return Results.Ok(r);
            });
        }).RequireAuthorization(Policies.ManageDirectory);
        g.MapPut("/settings", (AssetSettings req, HttpContext ctx, AssetService s, IAuditLog audit) => Guarded(async () =>
        {
            var v = s.SaveSettings(req);
            s.Check();
            await Audit(audit, ctx, "asset.settings", $"warn {v.WarnDays} days", $"alerts={v.Alerts}; prefix={v.TagPrefix}; currency={v.Currency}");
            return Results.Ok(v);
        })).RequireAuthorization(Policies.ManageDirectory);
        return app;
    }
}
