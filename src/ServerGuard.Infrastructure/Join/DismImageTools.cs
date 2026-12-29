using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace ServerGuard.Infrastructure.Join;

/// <summary>The real <see cref="IImageTools"/>: Mount-DiskImage for the ISO, dism.exe for everything inside it.</summary>
public sealed partial class DismImageTools : IImageTools
{
    private static readonly TimeSpan Long = TimeSpan.FromHours(2);

    public async Task<IReadOnlyList<ImageEdition>> EditionsAsync(string iso, CancellationToken ct)
    {
        var drive = await MountAsync(iso, ct);
        try
        {
            var wim = InstallImage(drive);
            var list = ParseIndexes(await DismAsync(["/English", "/Get-WimInfo", $"/WimFile:{wim}"], TimeSpan.FromMinutes(5), ct));
            var editions = new List<ImageEdition>();
            foreach (var (index, name) in list)
            {
                var (arch, version, language) = ParseDetail(await DismAsync(["/English", "/Get-WimInfo", $"/WimFile:{wim}", $"/Index:{index}"],
                    TimeSpan.FromMinutes(5), ct));
                editions.Add(new ImageEdition(index, name, version, language, arch));
            }
            return editions;
        }
        finally { await DismountAsync(iso); }
    }

    public async Task ExtractAsync(string iso, int index, string outDir, string startnet, CancellationToken ct)
    {
        Directory.CreateDirectory(outDir);
        var drive = await MountAsync(iso, ct);
        var mount = Path.Combine(outDir, "mount");
        try
        {
            await DismAsync(["/English", "/Export-Image", $"/SourceImageFile:{InstallImage(drive)}", $"/SourceIndex:{index}",
                $"/DestinationImageFile:{Path.Combine(outDir, "install.wim")}", "/Compress:max", "/CheckIntegrity"], Long, ct);
            var boot = Path.Combine(outDir, "boot.wim");
            await DismAsync(["/English", "/Export-Image", $"/SourceImageFile:{drive}\\sources\\boot.wim", "/SourceIndex:1",
                $"/DestinationImageFile:{boot}"], Long, ct);
            File.Copy($"{drive}\\boot\\boot.sdi", Path.Combine(outDir, "boot.sdi"), overwrite: true);

            Directory.CreateDirectory(mount);
            await DismAsync(["/English", "/Mount-Image", $"/ImageFile:{boot}", "/Index:1", $"/MountDir:{mount}"], Long, ct);
            var committed = false;
            try
            {
                await File.WriteAllTextAsync(Path.Combine(mount, "Windows", "System32", "startnet.cmd"), startnet, Encoding.ASCII, ct);
                await DismAsync(["/English", "/Unmount-Image", $"/MountDir:{mount}", "/Commit"], Long, ct);
                committed = true;
            }
            finally
            {
                if (!committed) await DismAsync(["/English", "/Unmount-Image", $"/MountDir:{mount}", "/Discard"], Long, CancellationToken.None, throwOnError: false);
            }
        }
        finally
        {
            await DismountAsync(iso);
            try { if (Directory.Exists(mount)) Directory.Delete(mount, recursive: true); } catch (IOException) { }
        }
    }

    private static string InstallImage(string drive)
    {
        var wim = $"{drive}\\sources\\install.wim";
        var esd = $"{drive}\\sources\\install.esd";
        return File.Exists(wim) ? wim : File.Exists(esd) ? esd : throw new InvalidOperationException("This ISO has no sources\\install.wim or install.esd.");
    }

    /// <summary>The "Index : n" / "Name : ..." pairs of <c>dism /Get-WimInfo</c>.</summary>
    public static IReadOnlyList<(int Index, string Name)> ParseIndexes(string output)
    {
        var list = new List<(int, string)>();
        int? index = null;
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (Field(line, "Index") is { } i && int.TryParse(i, out var n)) index = n;
            else if (index is { } current && Field(line, "Name") is { } name) { list.Add((current, name)); index = null; }
        }
        return list;
    }

    /// <summary>Architecture, version and default language of <c>dism /Get-WimInfo /Index:n</c>.</summary>
    public static (string Architecture, string Version, string Language) ParseDetail(string output)
    {
        string arch = "", version = "", language = "";
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (Field(line, "Architecture") is { } a) arch = a;
            else if (Field(line, "Version") is { } v) version = v;
            else if (line.EndsWith("(Default)", StringComparison.OrdinalIgnoreCase)) language = line[..^"(Default)".Length].Trim();
        }
        return (arch, version, language);
    }

    private static string? Field(string line, string name)
    {
        var m = FieldLine().Match(line);
        return m.Success && m.Groups[1].Value.Trim().Equals(name, StringComparison.OrdinalIgnoreCase) ? m.Groups[2].Value.Trim() : null;
    }

    [GeneratedRegex(@"^([A-Za-z ]+?)\s*:\s*(.+)$")]
    private static partial Regex FieldLine();

    private static async Task<string> MountAsync(string iso, CancellationToken ct)
    {
        var letter = (await RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
            $"$i = Mount-DiskImage -ImagePath '{iso.Replace("'", "''")}' -PassThru; ($i | Get-Volume).DriveLetter"], TimeSpan.FromMinutes(2), ct)).Trim();
        if (letter.Length != 1 || !char.IsLetter(letter[0])) throw new InvalidOperationException("Windows could not open the ISO: " + letter);
        return letter + ":";
    }

    private static Task DismountAsync(string iso) => RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
        $"Dismount-DiskImage -ImagePath '{iso.Replace("'", "''")}' | Out-Null"], TimeSpan.FromMinutes(2), CancellationToken.None, throwOnError: false);

    private static Task<string> DismAsync(string[] args, TimeSpan timeout, CancellationToken ct, bool throwOnError = true) =>
        RunAsync(Path.Combine(Environment.SystemDirectory, "dism.exe"), args, timeout, ct, throwOnError);

    private static async Task<string> RunAsync(string exe, string[] args, TimeSpan timeout, CancellationToken ct, bool throwOnError = true)
    {
        var psi = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException($"{exe} did not start.");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        var stdout = p.StandardOutput.ReadToEndAsync(cts.Token);
        var stderr = p.StandardError.ReadToEndAsync(cts.Token);
        try { await p.WaitForExitAsync(cts.Token); }
        catch (OperationCanceledException) { try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { } throw; }
        var output = await stdout + await stderr;
        if (throwOnError && p.ExitCode != 0)
            throw new InvalidOperationException($"{Path.GetFileName(exe)} failed ({p.ExitCode}): {output.Trim()}");
        return output;
    }
}
