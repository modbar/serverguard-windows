using Microsoft.Extensions.Hosting.WindowsServices;

namespace ServerGuard.Api.Hosting;

/// <summary>
/// Where things live at runtime. Matters because:
///  * as a Windows Service the working directory is C:\Windows\System32, not the install folder;
///  * as a single-file EXE, AppContext.BaseDirectory is the self-extraction folder, not the install folder.
/// The install folder (next to ServerGuard.exe) holds appsettings*.json and wwwroot.
/// </summary>
public static class AppPaths
{
    public const string ServiceName = "ServerGuard";

    public static string ExePath => Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "ServerGuard.exe");

    public static string InstallDirectory => Path.GetDirectoryName(ExePath) ?? AppContext.BaseDirectory;

    public static string DataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ServerGuard");

    public static string LogDirectory => Path.Combine(DataDirectory, "logs");

    /// <summary>Single-file bundles extract here (set for the service via its registry Environment).</summary>
    public static string ExtractionDirectory => Path.Combine(DataDirectory, "runtime");

    public static bool IsSingleFileBundle =>
        !string.Equals(Normalize(AppContext.BaseDirectory), Normalize(InstallDirectory), StringComparison.OrdinalIgnoreCase);

    public static bool IsService => OperatingSystem.IsWindows() && WindowsServiceHelpers.IsWindowsService();

    /// <summary>Content root = install folder for services and single-file builds; default (cwd) for `dotnet run`.</summary>
    public static string? ContentRoot => IsService || IsSingleFileBundle ? InstallDirectory : null;

    /// <summary>wwwroot next to the EXE if present, else inside the extraction folder (if it was bundled).</summary>
    public static string? WebRoot(string? contentRoot)
    {
        if (contentRoot is null || Directory.Exists(Path.Combine(contentRoot, "wwwroot"))) return null;
        var bundled = Path.Combine(AppContext.BaseDirectory, "wwwroot");
        return Directory.Exists(bundled) ? bundled : null;
    }

    private static string Normalize(string path) => Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
}
