using ServerGuard.Api.Hosting;
using ServerGuard.Core.Backup;
using ServerGuard.Infrastructure;
using ServerGuard.Infrastructure.Backup;
using ServerGuard.Infrastructure.Recovery;

namespace ServerGuard.Api.Cli;

/// <summary>
/// Offline disaster-recovery commands. ServerGuard.exe is self-contained, so it can run from a USB stick on a
/// fresh server with nothing installed: list / verify / restore archives with the Recovery Key and rebuild the vault.
/// </summary>
public static class DrCommands
{
    public static async Task<int> RunAsync(string[] args)
    {
        var sub = args.ElementAtOrDefault(1)?.ToLowerInvariant();
        string? Opt(string name) { var i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase)); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
        bool Flag(string name) => args.Contains(name, StringComparer.OrdinalIgnoreCase);
        string Arg(int i, string what) => args.ElementAtOrDefault(i) is { } v && !v.StartsWith("--", StringComparison.Ordinal) ? v : throw new CliException($"Missing {what}.");

        if (sub is null or "runbook" or "help") { PrintRunbook(); return 0; }

        using var sp = BuildServices();
        var recovery = sp.GetRequiredService<RecoveryService>();
        var key = Opt("--recovery-key");
        try
        {
            switch (sub)
            {
                case "list":
                {
                    var folder = Arg(2, "folder");
                    foreach (var file in Directory.GetFiles(folder, "*" + SgArchive.Extension).OrderBy(f => f))
                    {
                        try
                        {
                            await using var s = File.OpenRead(file);
                            var h = SgArchive.ReadHeader(s);
                            Console.WriteLine($"{h.CreatedUtc.ToLocalTime():yyyy-MM-dd HH:mm}  {h.JobName,-20} {h.Host,-15} {s.Length / 1048576.0,9:0.0} MB  {Path.GetFileName(file)}");
                        }
                        catch (Exception ex) when (ex is ArchiveCorruptException or IOException) { Console.WriteLine($"DAMAGED  {Path.GetFileName(file)}: {ex.Message}"); }
                    }
                    foreach (var env in Directory.GetFiles(folder, "serverguard-vault-*.json")) Console.WriteLine($"vault file: {Path.GetFileName(env)}");
                    return 0;
                }
                case "verify":
                {
                    var v = await recovery.VerifyAnyAsync(Arg(2, "archive path"), key);
                    if (v.Valid) { Cli.WriteColored(ConsoleColor.Green, $"Archive is intact: {v.FilesChecked} files, {v.BytesChecked / 1048576.0:0.0} MB checked."); return 0; }
                    Cli.WriteColored(ConsoleColor.Red, "ARCHIVE IS DAMAGED: " + v.Error);
                    return 2;
                }
                case "restore":
                {
                    var r = await recovery.ExtractAnyAsync(Arg(2, "archive path"), Arg(3, "destination folder"), Opt("--prefix"), key, Flag("--strip"));
                    Cli.WriteColored(ConsoleColor.Green, $"Restored {r.FilesRestored} files ({r.BytesRestored / 1048576.0:0.0} MB); every file matched its hash.");
                    return 0;
                }
                case "rebind":
                {
                    Admin();
                    if (key is null) throw new CliException("--recovery-key is required.");
                    var id = recovery.Rebind(Arg(2, "folder with serverguard-vault-*.json"), key, Flag("--force"));
                    Cli.WriteColored(ConsoleColor.Green, $"Encryption key {id} restored on this server. Existing archives can be read and new backups continue with it.");
                    return 0;
                }
                case "restore-platform":
                {
                    Admin();
                    var running = OperatingSystem.IsWindows() && ServiceManager.Status() == System.ServiceProcess.ServiceControllerStatus.Running;
                    if (running) { Console.WriteLine("Stopping the ServerGuard service..."); ServiceManager.Stop(); }
                    var restored = await recovery.RestorePlatformAsync(Arg(2, "archive path"), key);
                    Cli.WriteColored(ConsoleColor.Green, $"Restored: {string.Join(", ", restored)}");
                    Console.WriteLine("Re-enter on the new server: MFA enrollment, cloud account connections and notification passwords (machine-bound secrets).");
                    if (running) ServiceManager.Start();
                    return 0;
                }
                default:
                    PrintRunbook();
                    return 1;
            }
        }
        catch (BackupConfigException ex) { throw new CliException(ex.Message); }
    }

    private static void Admin()
    {
        if (OperatingSystem.IsWindows() && !new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent())
                .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
            throw new CliException("Run this command as Administrator.");
    }

    private static ServiceProvider BuildServices()
    {
        var root = AppPaths.ContentRoot ?? AppContext.BaseDirectory;
        var config = new ConfigurationBuilder()
            .AddJsonFile(Path.Combine(root, "appsettings.json"), optional: true)
            .AddJsonFile(Path.Combine(root, "appsettings.Production.json"), optional: true)
            .Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddServerGuardInfrastructure(config);
        return services.BuildServiceProvider();
    }

    public static void PrintRunbook() => Console.WriteLine("""
        ServerGuard disaster recovery (works offline, from a USB stick)

          ServerGuard.exe dr list <folder>                               Archives and vault files in a folder
          ServerGuard.exe dr verify <archive> [--recovery-key KEY]       Decrypt and check every file
          ServerGuard.exe dr restore <archive> <empty-folder> [--prefix files/D_Shares/] [--strip] [--recovery-key KEY]
          ServerGuard.exe dr rebind <backup-folder> --recovery-key KEY [--force]
                                                                         Restore the encryption key on a NEW server
          ServerGuard.exe dr restore-platform <archive> [--recovery-key KEY]
                                                                         Put jobs, audit log, settings back (stops/starts the service)

        Server lost - recovery order:
          1. Install Windows Server (same name and IP if possible) and ServerGuard-Setup.exe.
          2. ServerGuard.exe dr rebind <USB-or-NAS-backup-folder> --recovery-key <printed key>
          3. ServerGuard.exe dr restore-platform <newest archive>
          4. Another DC still alive?  Promote this server as an additional DC from the Domain page (no AD restore needed).
             All DCs lost?  Restore System State:
               a) ServerGuard.exe dr restore <archive> X:\WindowsImageBackup\<OLD-SERVER-NAME> --prefix systemstate/ --strip
               b) bcdedit /set {default} safeboot dsrepair   then restart (Directory Services Restore Mode)
               c) wbadmin get versions -backupTarget:X:
               d) wbadmin start systemstaterecovery -version:<version> -backupTarget:X: -machine:<OLD-SERVER-NAME> -authsysvol -quiet
               e) bcdedit /deletevalue {default} safeboot   then restart
          5. Group Policy (if needed): restore prefix gpo/ to a folder, then  Restore-GPO -All -Path <folder>
          6. File shares: restore prefix files/<folder>/ with --strip into the data disk, then re-create the shares.
          7. Re-enroll MFA, reconnect cloud accounts, re-enter notification passwords; run a backup and a restore test.
        """);
}
