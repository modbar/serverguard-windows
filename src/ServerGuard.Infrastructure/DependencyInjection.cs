using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Crypto;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.Auditing;
using ServerGuard.Infrastructure.Crypto;
using ServerGuard.Core.Security;
using ServerGuard.Infrastructure.PowerShell;
using ServerGuard.Infrastructure.Security;

namespace ServerGuard.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddServerGuardInfrastructure(this IServiceCollection services, IConfiguration config)
    {
        services.AddSingleton(TimeProvider.System);
        services.Configure<PowerShellOptions>(config.GetSection("ServerGuard:PowerShell"));
        services.Configure<AuditOptions>(config.GetSection("ServerGuard:Audit"));

        services.AddSingleton<IPowerShellExecutor, PowerShellExecutor>();
        // Audit log + activity live in the embedded database (created lazily, after DataDirectory is configured below).
        services.AddSingleton(_ => new Storage.SgDatabase());
        services.AddSingleton<SqliteAuditLog>();
        services.AddSingleton(sp => new Monitoring.LiveFeed(sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<Agents.AgentLiveness>();
        services.AddSingleton<Agents.AgentWatch>();
        services.AddSingleton<IAuditLog>(sp => new LiveAuditLog(
            new ForwardingAuditLog(sp.GetRequiredService<SqliteAuditLog>(), sp.GetRequiredService<Monitoring.Notifier>()), sp.GetRequiredService<Monitoring.LiveFeed>()));
        services.Configure<MfaStoreOptions>(config.GetSection("ServerGuard:Mfa"));
        if (OperatingSystem.IsWindows())
            services.AddSingleton<IMachineKeyProtector, DpapiMachineKeyProtector>();
        services.AddSingleton<IMfaStore, FileMfaStore>();

        // All JSON state lives under one data directory (overridable for development).
        if (config["ServerGuard:Backup:DataDirectory"] is { Length: > 0 } dataDir)
            Storage.JsonFile.DataDirectory = Path.GetFullPath(dataDir);
        // The legacy audit.jsonl (imported into the database once) sits in the same data folder unless configured otherwise.
        if (string.IsNullOrWhiteSpace(config["ServerGuard:Audit:FilePath"]))
            services.PostConfigure<AuditOptions>(o => o.FilePath = Storage.JsonFile.PathOf("audit", "audit.jsonl"));
        services.AddSingleton<Storage.SecretBox>();
        services.AddSingleton<Agents.AgentRegistry>();
        services.AddSingleton<Monitoring.Notifier>();
        services.AddSingleton<Monitoring.AlertService>();

        services.Configure<Backup.BackupOptions>(config.GetSection("ServerGuard:Backup"));
        services.AddSingleton<Backup.VaultStore>();
        services.AddSingleton<Backup.BackupStore>();
        services.AddSingleton<Cloud.CloudService>();
        services.AddSingleton<Backup.BackupEngine>();
        services.AddSingleton<Recovery.RecoveryService>();
        services.AddSingleton<Core.Directory.DomainService>();
        services.AddSingleton<Core.Directory.DirectoryService>();
        services.AddSingleton<Core.GroupPolicy.GpoService>();
        services.AddSingleton<Security.SecuritySettingsStore>();
        services.AddSingleton<Security.DetectionStore>();
        services.AddSingleton<Security.FirewallService>();
        services.AddSingleton<Security.DefenderService>();
        services.AddSingleton<Security.IntegrityService>();
        services.AddSingleton<Activity.ActivityStore>();
        if (OperatingSystem.IsWindows())
        {
            services.AddSingleton<Activity.ServerActivityCollectors>();
            services.AddSingleton<Join.IOfflineJoinProvisioner, Join.DjoinProvisioner>();
            services.AddSingleton<Join.JoinService>();
            services.AddSingleton<Join.IImageTools, Join.DismImageTools>();
            services.AddSingleton<Join.WindowsImageService>();
            // Reset and join: wired into JoinService (its one-time tokens are accepted as join keys); resolve it at startup.
            services.AddSingleton(sp =>
            {
                var join = sp.GetRequiredService<Join.JoinService>();
                var domain = sp.GetRequiredService<ServerGuard.Core.Directory.DomainService>();
                var resets = new Join.ResetJoinService(join, sp.GetRequiredService<Agents.AgentRegistry>(), sp.GetRequiredService<Storage.SecretBox>(),
                    sp.GetRequiredService<Join.IResetKitPackages>(), ct => domain.GetDomainInfoAsync(ct), sp.GetRequiredService<TimeProvider>(),
                    sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<Join.ResetJoinService>>());
                join.Resets = resets;
                resets.Images = sp.GetRequiredService<Join.WindowsImageService>();
                return resets;
            });
            services.AddSingleton<Files.FileServerService>();
            services.AddSingleton<Files.HomeFolderService>();
            services.AddSingleton<ServerGuard.Core.Directory.IHomeFolderProvisioner>(sp =>
                OperatingSystem.IsWindows() ? sp.GetRequiredService<Files.HomeFolderService>() : throw new PlatformNotSupportedException());
            services.AddSingleton<Security.EventCollector>();
            services.AddSingleton<Security.CanaryService>();
            services.AddSingleton<Security.DecoyAccessLog>();
            services.AddSingleton<Backup.RansomCases>();
            services.AddSingleton<Backup.IRecoveryArchives, Backup.EngineRecoveryArchives>();
            services.AddSingleton<Backup.IRecoveryShares>(sp => OperatingSystem.IsWindows()
                ? new Backup.FileServerRecoveryShares(sp.GetRequiredService<Files.FileServerService>()) : throw new PlatformNotSupportedException());
            services.AddSingleton<Backup.RansomRecovery>();
        }

        return services;
    }
}
