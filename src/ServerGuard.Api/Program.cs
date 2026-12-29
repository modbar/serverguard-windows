using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using ServerGuard.Api;
using ServerGuard.Api.Auth;
using ServerGuard.Api.Endpoints;
using ServerGuard.Core.Security;
using ServerGuard.Api.Cli;
using ServerGuard.Api.Hosting;
using ServerGuard.Infrastructure;

// `ServerGuard.exe service install|start|stop|status|uninstall`, `doctor`, `version`, `help`
if (Cli.IsCommand(args))
    return await Cli.RunAsync(args);

// Started by hand while the service is installed: open its dashboard instead of starting a second server.
if (OperatingSystem.IsWindows() && SecondInstanceGuard.RedirectToService())
    return 0;

CrashLog.Install(AppPaths.LogDirectory);

var contentRoot = AppPaths.ContentRoot;
var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = contentRoot,
    WebRootPath = AppPaths.WebRoot(contentRoot),
});

// Runs as a Windows Service in production, as a console app in development.
// AddWindowsService (not Host.UseWindowsService) — the latter tries to change the content root,
// which WebApplicationBuilder rejects when the SCM starts us with cwd = C:\Windows\System32.
builder.Services.AddWindowsService(o => o.ServiceName = AppPaths.ServiceName);
builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(30));

// Daily log files in C:\ProgramData\ServerGuard\logs (30 days kept) + Windows Event Log (warnings) as a service.
builder.Logging.AddServerGuardFile(AppPaths.LogDirectory);

// Production HTTPS: certificate is taken from LocalMachine\My by thumbprint (set by the installer).
builder.WebHost.ConfigureKestrel((ctx, kestrel) =>
{
    var thumbprint = ctx.Configuration["ServerGuard:Https:Thumbprint"];
    if (string.IsNullOrWhiteSpace(thumbprint)) return; // development: ASP.NET Core dev certificate
    var cert = CertificateStore.LoadFromLocalMachine(thumbprint);
    kestrel.ConfigureHttpsDefaults(https => https.ServerCertificate = cert);
});

builder.Services.AddServerGuardInfrastructure(builder.Configuration);
// Optional modules (separate projects): website insights, MCP server for AI agents.
ServerGuard.Insights.InsightsModule.AddServerGuardInsights(builder.Services);
ServerGuard.WebFilter.WebFilterModule.AddServerGuardWebFilter(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.Software.SoftwareModule.AddServerGuardSoftware(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.Operations.OperationsModule.AddServerGuardOperations(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.Governance.GovernanceModule.AddServerGuardGovernance(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.ChatApprovals.ChatApprovalsModule.AddServerGuardChatApprovals(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.Assets.AssetsModule.AddServerGuardAssets(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.ServiceDesk.ServiceDeskModule.AddServerGuardServiceDesk(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.CodeSigning.CodeSigningModule.AddServerGuardCodeSigning(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.Telemetry.TelemetryModule.AddServerGuardTelemetry(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.AttackPaths.AttackPathsModule.AddServerGuardAttackPaths(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.Deception.DeceptionModule.AddServerGuardDeception(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.CredentialProtection.CredentialProtectionModule.AddServerGuardCredentialProtection(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.AppControl.AppControlModule.AddServerGuardAppControl(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.Platform.PlatformModule.AddServerGuardPlatform(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.Network.NetworkModule.AddServerGuardNetwork(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.Shortcuts.ShortcutsModule.AddServerGuardShortcuts(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.TimeSync.TimeSyncModule.AddServerGuardTimeSync(builder.Services);
if (OperatingSystem.IsWindows()) ServerGuard.RemoteSupport.RemoteSupportModule.AddServerGuardRemoteSupport(builder.Services);
ServerGuard.Mcp.McpModule.AddServerGuardMcp(builder.Services, typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "0.0.0");
builder.Services.AddSingleton<ServerGuard.Api.Operations.OperationTracker>();
builder.Services.AddHostedService<ServerGuard.Api.Backup.BackupScheduler>();
builder.Services.AddSingleton<ServerGuard.Api.Monitoring.ServerMetrics>();
builder.Services.AddHostedService<ServerGuard.Api.Monitoring.MonitoringService>();
builder.Services.AddHostedService<ServerGuard.Api.Monitoring.LiveDeviceWatcher>();
builder.Services.AddHostedService<ServerGuard.Api.Endpoints.RestoreTestScheduler>();
builder.Services.AddAgentRateLimits();
builder.Services.AddSingleton(sp => new ServerGuard.Core.Security.ThreatDetector(
    () => sp.GetRequiredService<ServerGuard.Infrastructure.Security.SecuritySettingsStore>().Get()));
builder.Services.AddSingleton<ServerGuard.Api.Security.SecurityMonitor>();
builder.Services.AddSingleton<ServerGuard.Api.Security.KnownDevices>();
builder.Services.AddSingleton<ServerGuard.Api.Security.DecoyResponder>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ServerGuard.Api.Security.SecurityMonitor>());
if (OperatingSystem.IsWindows())
{
    builder.Services.AddSingleton<ServerGuard.Api.Activity.ActivityMonitor>();
    builder.Services.AddHostedService(sp => sp.GetRequiredService<ServerGuard.Api.Activity.ActivityMonitor>());
    builder.Services.AddHostedService<ServerGuard.Api.Endpoints.JoinMonitor>();
}
builder.Services.AddHttpContextAccessor();
builder.Services.AddProblemDetails();
builder.Services.ConfigureHttpJsonOptions(o =>
    o.SerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter(System.Text.Json.JsonNamingPolicy.CamelCase)));

// ---- Data protection keys (used for MFA session cookies), encrypted with machine DPAPI ----
var dpKeys = new DirectoryInfo(Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ServerGuard", "dp-keys"));
var dp = builder.Services.AddDataProtection().SetApplicationName("ServerGuard").PersistKeysToFileSystem(dpKeys);
if (OperatingSystem.IsWindows()) dp.ProtectKeysWithDpapi(protectToLocalMachine: true);

// ---- Authentication: Windows (Kerberos / NTLM) against Active Directory ----
builder.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme).AddNegotiate();
builder.Services.Configure<RoleMappingOptions>(builder.Configuration.GetSection("ServerGuard"));
builder.Services.Configure<MfaOptions>(builder.Configuration.GetSection("ServerGuard:Mfa"));
builder.Services.AddSingleton<MfaSession>();
builder.Services.AddTransient<IClaimsTransformation, RoleMappingClaimsTransformation>();
builder.Services.AddSingleton<IAuthorizationHandler, MfaVerifiedHandler>();

// ---- Authorization: every policy = AD-mapped role + verified MFA ----
builder.Services.AddAuthorization(options =>
{
    foreach (var (policy, roles) in Policies.Matrix)
    {
        options.AddPolicy(policy, p => p
            .RequireAuthenticatedUser()
            .RequireClaim(RoleMappingClaimsTransformation.AppRoleClaim, roles)
            .AddRequirements(new MfaVerifiedRequirement()));
    }
    // Branch admins have no global role; the Platform module checks their branch on every call. MFA still applies.
    options.AddPolicy(ServerGuard.Platform.PlatformModule.BranchPolicy, p => p.RequireAuthenticatedUser().AddRequirements(new MfaVerifiedRequirement()));
});

// ---- Brute-force protection on MFA verification ----
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("mfa", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.User.Identity?.Name ?? ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(5) }));
});

var app = builder.Build();

if (!app.Services.GetRequiredService<MfaSession>().Required && !app.Environment.IsDevelopment())
    throw new InvalidOperationException("ServerGuard:Mfa:Required=false is only allowed in Development.");

app.UseExceptionHandler();
if (!app.Environment.IsDevelopment()) app.UseHsts();
app.UseHttpsRedirection();

// Security headers for the dashboard
app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h["X-Content-Type-Options"] = "nosniff";
    h["X-Frame-Options"] = "DENY";
    h["Referrer-Policy"] = "no-referrer";
    h["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'";
    await next();
});

app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();
// Four-eyes: sensitive actions wait for a second admin (after authorization, before the endpoint).
if (OperatingSystem.IsWindows()) ServerGuard.Governance.GovernanceModule.UseServerGuardApprovals(app);

app.MapGet("/api/health", () => Results.Ok(new { status = "ok" })).AllowAnonymous();

var api = app.MapGroup("/api");
api.MapAuthEndpoints();
api.MapSystemEndpoints();
api.MapDomainEndpoints();
api.MapDirectoryEndpoints();
api.MapBackupEndpoints();
api.MapGroupPolicyEndpoints();
api.MapFileEndpoints();
api.MapMonitoringEndpoints();
api.MapLiveEndpoints();
api.MapSecurityEndpoints();
api.MapCloudEndpoints();
api.MapRecoveryEndpoints();
api.MapActivityEndpoints();
if (OperatingSystem.IsWindows())
{
    api.MapJoinAdminEndpoints();
    api.MapRansomRecoveryEndpoints();
    app.MapJoinToolEndpoints();
    api.MapResetJoinEndpoints();
    app.MapResetJoinAgentEndpoints();
    app.Services.GetRequiredService<ServerGuard.Infrastructure.Join.ResetJoinService>(); // wires its tokens into JoinService
}
ServerGuard.Insights.InsightsModule.MapServerGuardInsights(app);
ServerGuard.Mcp.McpModule.MapServerGuardMcp(app);
ServerGuard.WebFilter.WebFilterModule.MapServerGuardWebFilter(app);
if (OperatingSystem.IsWindows()) ServerGuard.Software.SoftwareModule.MapServerGuardSoftware(app);
if (OperatingSystem.IsWindows()) ServerGuard.Operations.OperationsModule.MapServerGuardOperations(app);
if (OperatingSystem.IsWindows()) ServerGuard.Governance.GovernanceModule.MapServerGuardGovernance(app);
if (OperatingSystem.IsWindows()) ServerGuard.ChatApprovals.ChatApprovalsModule.MapServerGuardChatApprovals(app);
if (OperatingSystem.IsWindows()) ServerGuard.Assets.AssetsModule.MapServerGuardAssets(app);
if (OperatingSystem.IsWindows()) ServerGuard.ServiceDesk.ServiceDeskModule.MapServerGuardServiceDesk(app);
if (OperatingSystem.IsWindows()) ServerGuard.CodeSigning.CodeSigningModule.MapServerGuardCodeSigning(app);
if (OperatingSystem.IsWindows()) ServerGuard.Telemetry.TelemetryModule.MapServerGuardTelemetry(app);
if (OperatingSystem.IsWindows()) ServerGuard.AttackPaths.AttackPathsModule.MapServerGuardAttackPaths(app);
if (OperatingSystem.IsWindows()) ServerGuard.Deception.DeceptionModule.MapServerGuardDeception(app);
if (OperatingSystem.IsWindows()) ServerGuard.CredentialProtection.CredentialProtectionModule.MapServerGuardCredentialProtection(app);
if (OperatingSystem.IsWindows()) ServerGuard.AppControl.AppControlModule.MapServerGuardAppControl(app);
if (OperatingSystem.IsWindows()) ServerGuard.Platform.PlatformModule.MapServerGuardPlatform(app);
if (OperatingSystem.IsWindows()) ServerGuard.Network.NetworkModule.MapServerGuardNetwork(app);
if (OperatingSystem.IsWindows()) ServerGuard.Shortcuts.ShortcutsModule.MapServerGuardShortcuts(app);
if (OperatingSystem.IsWindows()) ServerGuard.TimeSync.TimeSyncModule.MapServerGuardTimeSync(app);
if (OperatingSystem.IsWindows()) ServerGuard.RemoteSupport.RemoteSupportModule.MapServerGuardRemoteSupport(app);
app.MapAgentEndpoints();

app.MapFallbackToFile("index.html");

app.Logger.LogInformation("ServerGuard {Version} starting (service: {IsService}, content root: {Root})",
    typeof(Program).Assembly.GetName().Version, AppPaths.IsService, app.Environment.ContentRootPath);
await app.RunAsync();
return 0;

public partial class Program;
