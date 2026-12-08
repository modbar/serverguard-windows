using ServerGuard.Core.Auditing;
using ServerGuard.Core.Security;

namespace ServerGuard.Api.Endpoints;

public static class SystemEndpoints
{
    public static RouteGroupBuilder MapSystemEndpoints(this RouteGroupBuilder api)
    {
        api.MapGet("/system/info", () =>
        {
            var gc = GC.GetGCMemoryInfo();
            return Results.Ok(new
            {
                machine = Environment.MachineName,
                domain = Environment.UserDomainName,
                os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
                processors = Environment.ProcessorCount,
                uptimeSeconds = Environment.TickCount64 / 1000,
                totalMemoryBytes = gc.TotalAvailableMemoryBytes,
                drives = DriveInfo.GetDrives()
                    .Where(d => d.IsReady && d.DriveType == DriveType.Fixed)
                    .Select(d => new { name = d.Name, label = d.VolumeLabel, totalBytes = d.TotalSize, freeBytes = d.AvailableFreeSpace }),
                version = typeof(SystemEndpoints).Assembly.GetName().Version?.ToString(),
            });
        }).RequireAuthorization(Policies.ViewDashboard);

        var audit = api.MapGroup("/audit").RequireAuthorization(Policies.ViewAudit);
        audit.MapGet("/", async (IAuditLog log, long from = 1, int take = 200) =>
            Results.Ok(await log.ReadAsync(Math.Max(1, from), Math.Clamp(take, 1, 1000))));
        audit.MapGet("/verify", async (IAuditLog log) => Results.Ok(await log.VerifyAsync()));

        return api;
    }
}
