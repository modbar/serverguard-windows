using ServerGuard.Api.Auth;
using ServerGuard.Api.Operations;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Backup;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Cloud;

namespace ServerGuard.Api.Endpoints;

public static class CloudEndpoints
{
    public sealed record CodeRequest(string? Code);
    public sealed record DownloadRequest(string FileId, string Name, string Destination);

    public static RouteGroupBuilder MapCloudEndpoints(this RouteGroupBuilder api)
    {
        var c = api.MapGroup("/cloud").RequireAuthorization(Policies.ManageBackups);

        c.MapGet("/targets", (CloudService s) => Results.Ok(s.ListMasked()));
        c.MapPost("/targets", (CloudTarget t, HttpContext ctx, CloudService s, IAuditLog a) => Save(t with { Id = Guid.NewGuid() }, ctx, s, a, "cloud.target.create"));
        c.MapPut("/targets/{id:guid}", (Guid id, CloudTarget t, HttpContext ctx, CloudService s, IAuditLog a) =>
            s.Get(id) is null ? Task.FromResult(Results.NotFound()) : Save(t with { Id = id }, ctx, s, a, "cloud.target.update"));
        c.MapDelete("/targets/{id:guid}", async (Guid id, HttpContext ctx, CloudService s, IAuditLog a) =>
        {
            var name = s.Get(id)?.Name;
            if (!s.Delete(id)) return Results.NotFound();
            await a.AppendAsync(new AuditEvent(ctx.User.UserName(), "cloud.target.delete", name, "remote files kept", true, AuthEndpoints.Ip(ctx)));
            return Results.Ok();
        });

        c.MapPost("/targets/{id:guid}/test", async (Guid id, CloudService s, CancellationToken ct) => await Try(async () =>
        {
            var t = s.Get(id) ?? throw new CloudException("Target not found.");
            await s.Provider(t).TestAsync(ct);
            return new { ok = true };
        }));
        c.MapPost("/targets/{id:guid}/connect", async (Guid id, CloudService s, CancellationToken ct) => await Try(() => s.StartConnectAsync(id, ct)));
        c.MapPost("/targets/{id:guid}/connect/complete", async (Guid id, CodeRequest req, HttpContext ctx, CloudService s, IAuditLog a, CancellationToken ct) =>
            await Try(async () =>
            {
                var r = await s.CompleteConnectAsync(id, req.Code, ct);
                if (r.Connected) await a.AppendAsync(new AuditEvent(ctx.User.UserName(), "cloud.target.connect", s.Get(id)?.Name, null, true, AuthEndpoints.Ip(ctx)), ct);
                return r;
            }));
        c.MapGet("/targets/{id:guid}/files", async (Guid id, CloudService s, CancellationToken ct) => await Try(async () =>
        {
            var t = s.Get(id) ?? throw new CloudException("Target not found.");
            return (await s.Provider(t).ListAsync(ct)).OrderByDescending(f => f.Name, StringComparer.Ordinal).ToList();
        }));

        // Brings an archive back from the cloud into a backup destination, where it can be browsed, verified and restored.
        c.MapPost("/targets/{id:guid}/download", (Guid id, DownloadRequest req, HttpContext ctx, CloudService s, BackupEngine engine, OperationTracker ops) =>
        {
            var t = s.Get(id);
            if (t is null) return Results.NotFound();
            var dest = engine.KnownLocations().FirstOrDefault(l => l.Equals(req.Destination.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) || l.Equals(req.Destination, StringComparison.OrdinalIgnoreCase));
            if (dest is null) return Results.BadRequest(new { error = "Choose one of the backup destinations as the download folder." });
            var name = Path.GetFileName(req.Name);
            if (!name.EndsWith(SgArchive.Extension, StringComparison.OrdinalIgnoreCase) && !name.StartsWith("serverguard-vault-", StringComparison.Ordinal))
                return Results.BadRequest(new { error = "Only ServerGuard archives can be downloaded here." });
            try
            {
                var op = ops.Start("cloud.download", ctx.User.UserName(), AuthEndpoints.Ip(ctx), name, async (o, ct) =>
                {
                    var target = Path.Combine(dest, name);
                    if (File.Exists(target)) { o.Log("The file already exists in the destination."); return true; }
                    o.Log($"Downloading {name} from '{t.Name}' to {dest}...");
                    var tmp = target + ".partial";
                    await s.Provider(t).DownloadAsync(new RemoteFile(req.FileId, name, 0, null), tmp, ct);
                    File.Move(tmp, target);
                    File.SetAttributes(target, FileAttributes.ReadOnly);
                    o.Log("Done. Open Backups > Archives to verify or restore it.");
                    return true;
                });
                return Results.Accepted($"/api/operations/{op.Id}", op.Snapshot());
            }
            catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
        });
        return api;
    }

    private static async Task<IResult> Save(CloudTarget t, HttpContext ctx, CloudService s, IAuditLog a, string action)
    {
        try
        {
            var saved = s.Save(t);
            await a.AppendAsync(new AuditEvent(ctx.User.UserName(), action, saved.Name, saved.Kind.ToString(), true, AuthEndpoints.Ip(ctx)));
            return Results.Ok(new { saved.Id });
        }
        catch (CloudException ex) { return Results.BadRequest(new { error = ex.Message }); }
    }

    private static async Task<IResult> Try<T>(Func<Task<T>> f)
    {
        try { return Results.Ok(await f()); }
        catch (Exception ex) when (ex is CloudException or HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }
}
