using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ServerGuard.Api.Hosting;

/// <summary>
/// Running ServerGuard.exe by hand (double-click, a shortcut, a copy from the ZIP) while the ServerGuard service is installed
/// used to start a SECOND server: on http://localhost:5000 (no production settings next to it) and on the same data folder as
/// the service (schedulers twice, concurrent writes). Instead, open the service's dashboard and exit.
/// </summary>
[SupportedOSPlatform("windows")]
public static partial class SecondInstanceGuard
{
    /// <returns>true when this process must not start a server.</returns>
    public static bool RedirectToService()
    {
        if (AppPaths.IsService || !AppPaths.IsSingleFileBundle) return false; // the service itself, or `dotnet run` in development
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{AppPaths.ServiceName}");
        if (key?.GetValue("ImagePath") is not string imagePath) return false; // no service installed: console mode is allowed

        var exe = imagePath.Trim().StartsWith('"') ? imagePath.Trim().Split('"')[1] : imagePath.Trim().Split(' ')[0];
        var url = $"https://localhost:{ServicePort(Path.GetDirectoryName(exe)) ?? 8443}/";
        Console.WriteLine("ServerGuard already runs as a Windows service; a second copy is not started.");
        Console.WriteLine($"Dashboard: {url}  (from other computers: https://{Environment.MachineName}:{ServicePort(Path.GetDirectoryName(exe)) ?? 8443}/)");
        Console.WriteLine("Service commands: ServerGuard.exe service status | start | stop");
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
        return true;
    }

    /// <summary>Port from the service's appsettings.Production.json ("Urls": "https://*:8443").</summary>
    public static int? ServicePort(string? installDir)
    {
        if (installDir is null) return null;
        var file = Path.Combine(installDir, "appsettings.Production.json");
        try
        {
            if (!File.Exists(file)) return null;
            using var doc = JsonDocument.Parse(File.ReadAllText(file), new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            return doc.RootElement.TryGetProperty("Urls", out var urls) ? PortOf(urls.GetString()) : null;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { return null; }
    }

    [GeneratedRegex(@"^https://[^;]*:(\d+)", RegexOptions.IgnoreCase)]
    private static partial Regex HttpsPort();

    public static int? PortOf(string? urls)
    {
        foreach (var u in (urls ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (HttpsPort().Match(u) is { Success: true } m) return int.Parse(m.Groups[1].Value);
        return null;
    }
}
