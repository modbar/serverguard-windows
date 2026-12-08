using ServerGuard.Api.Auth;
using ServerGuard.Api.Operations;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Security;

namespace ServerGuard.Api.Endpoints;

public static class DomainEndpoints
{
    public sealed record RenameRequest(string NewName);

    public static RouteGroupBuilder MapDomainEndpoints(this RouteGroupBuilder api)
    {
        var domain = api.MapGroup("/domain");

        domain.MapGet("/status", (DomainService svc, CancellationToken ct) => EndpointHelpers.Query(() => svc.GetStatusAsync(ct)))
            .RequireAuthorization(Policies.ViewDashboard);

        var manage = domain.MapGroup("").RequireAuthorization(Policies.ManageDomain);

        manage.MapPost("/role", (HttpContext ctx, DomainService svc, OperationTracker ops) =>
            StartJob(ctx, ops, "domain.role.install", "AD-Domain-Services", async op =>
            {
                op.Log("Installing AD DS + DNS roles (this can take several minutes)...");
                return Report(op, await svc.InstallAdRoleAsync());
            }));

        manage.MapPost("/forest", (NewForestRequest req, bool? test, HttpContext ctx, DomainService svc, OperationTracker ops) =>
        {
            PsCommand cmd;
            try { cmd = DomainService.ForestCommand(req, test == true); }
            catch (DirectoryValidationException ex) { return Results.BadRequest(new { error = ex.Message }); }
            var testOnly = test == true;
            return StartJob(ctx, ops, testOnly ? "domain.forest.test" : "domain.forest.install", req.DomainName, async op =>
            {
                op.Log(testOnly
                    ? $"Checking prerequisites for new forest '{req.DomainName}'..."
                    : $"Creating new forest '{req.DomainName}' (NetBIOS {req.NetBiosName}). This takes 5-15 minutes...");
                var ok = Report(op, await svc.RunAsync(cmd));
                if (ok && !testOnly) op.RebootRequired = true;
                return ok;
            });
        });

        manage.MapPost("/replica", (AdditionalDcRequest req, bool? test, HttpContext ctx, DomainService svc, OperationTracker ops) =>
        {
            PsCommand cmd;
            try { cmd = DomainService.AdditionalDcCommand(req, test == true); }
            catch (DirectoryValidationException ex) { return Results.BadRequest(new { error = ex.Message }); }
            var testOnly = test == true;
            return StartJob(ctx, ops, testOnly ? "domain.replica.test" : "domain.replica.install", req.DomainName, async op =>
            {
                op.Log(testOnly
                    ? $"Checking prerequisites for an additional domain controller in '{req.DomainName}'..."
                    : $"Promoting this server to an additional domain controller for '{req.DomainName}'...");
                var ok = Report(op, await svc.RunAsync(cmd));
                if (ok && !testOnly) op.RebootRequired = true;
                return ok;
            });
        });

        manage.MapPost("/rename", (RenameRequest req, HttpContext ctx, DomainService svc, IAuditLog audit) =>
            EndpointHelpers.Audited(ctx, audit, "domain.computer.rename", req.NewName, () => svc.RenameComputerAsync(req.NewName)));

        manage.MapPost("/restart", async (HttpContext ctx, DomainService svc, IAuditLog audit, ILogger<DomainService> log) =>
        {
            await audit.AppendAsync(new AuditEvent(ctx.User.UserName(), "domain.server.restart", Environment.MachineName, null, true, AuthEndpoints.Ip(ctx)));
            // Answer the browser first, then restart.
            _ = Task.Run(async () =>
            {
                await Task.Delay(TimeSpan.FromSeconds(5));
                try { await svc.RestartAsync(); }
                catch (Exception ex) { log.LogError(ex, "Restart failed"); }
            });
            return Results.Accepted();
        });

        var operations = api.MapGroup("/operations").RequireAuthorization(Policies.ViewDashboard);
        operations.MapGet("/", (OperationTracker ops) => Results.Ok(ops.Recent().Select(o => o.Snapshot())));
        operations.MapGet("/{id:guid}", (Guid id, OperationTracker ops) =>
            ops.Get(id) is { } op ? Results.Ok(op.Snapshot()) : Results.NotFound());

        return api;
    }

    private static IResult StartJob(HttpContext ctx, OperationTracker ops, string kind, string? target, Func<Operation, Task<bool>> work)
    {
        try
        {
            var op = ops.Start(kind, ctx.User.UserName(), AuthEndpoints.Ip(ctx), target, (o, _) => work(o));
            return Results.Accepted($"/api/operations/{op.Id}", op.Snapshot());
        }
        catch (InvalidOperationException ex)
        {
            return Results.Conflict(new { error = ex.Message });
        }
    }

    /// <summary>Copies PowerShell output, warnings and errors into the operation log.</summary>
    private static bool Report(Operation op, PsResult r)
    {
        foreach (var o in r.Objects)
        {
            var msg = o.Str("Message");
            var status = o.Str("Status");
            if (msg is not null || status is not null) op.Log(string.Join(": ", new[] { status, msg }.Where(s => s is not null)));
            else op.Log(string.Join(", ", o.Where(kv => kv.Value is string or bool or int).Select(kv => $"{kv.Key}={kv.Value}")));
            if (o.Bool("RebootRequired") || string.Equals(o.Str("RestartNeeded"), "Yes", StringComparison.OrdinalIgnoreCase))
                op.RebootRequired = true;
            if (string.Equals(status, "Error", StringComparison.OrdinalIgnoreCase)) return Fail(op, r);
        }
        foreach (var w in r.Warnings) op.Log("WARNING: " + w);
        return r.Success || Fail(op, r);
    }

    private static bool Fail(Operation op, PsResult r)
    {
        foreach (var e in r.Errors) op.Log("ERROR: " + e);
        return false;
    }
}
