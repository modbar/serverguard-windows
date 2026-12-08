using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ServerGuard.Infrastructure.Crypto;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Telemetry;

/// <summary>Checks that a file carries a valid Authenticode signature and returns the signer's subject.</summary>
public interface ISignatureChecker
{
    /// <summary>(valid, signer subject or the reason it is not valid).</summary>
    (bool Valid, string Signer) Check(string file);
}

/// <summary>WinVerifyTrust on the embedded signature (shared <see cref="Authenticode"/>; revocation not checked so it works offline).</summary>
[SupportedOSPlatform("windows")]
public sealed class WinTrustChecker : ISignatureChecker
{
    public (bool Valid, string Signer) Check(string file)
    {
        var info = Authenticode.Inspect(file);
        return info.Valid ? (true, info.Subject ?? "") : (false, info.Problem ?? "signature not valid");
    }
}

public sealed record SysmonBinary(string Version, string Sha256, long Size, string Signer, DateTimeOffset AddedUtc, string AddedBy, string Source);

/// <summary>
/// The Sysmon64.exe the agents install: uploaded by an admin (or the Sysmon.zip downloaded from Microsoft on request),
/// accepted only when it is validly signed by Microsoft.
/// </summary>
public sealed class SysmonBinaryStore(ISignatureChecker signatures, TimeProvider clock)
{
    public const long MaxBytes = 40L * 1024 * 1024;
    public const string MicrosoftZip = "https://download.sysinternals.com/files/Sysmon.zip";

    private readonly string _exe = JsonFile.PathOf("telemetry", "Sysmon64.exe");
    private readonly string _meta = JsonFile.PathOf("telemetry", "sysmon-binary.json");
    private readonly Lock _gate = new();

    public SysmonBinary? Current => File.Exists(_exe) ? JsonFile.Load<SysmonBinary>(_meta) : null;

    public Stream Open() => new FileStream(_exe, FileMode.Open, FileAccess.Read, FileShare.Read);

    /// <summary>Stores an uploaded Sysmon64.exe or Sysmon.zip (Sysmon64.exe is taken out of the zip).</summary>
    public async Task<SysmonBinary> StoreAsync(Stream body, string fileName, string by, string source, CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_exe)!);
        var temp = _exe + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        try
        {
            await using (var f = File.Create(temp)) await CopyLimitedAsync(body, f, ct);
            if (fileName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) || StartsWith(temp, "PK"u8))
            {
                var exe = temp + ".exe";
                ExtractSysmon64(temp, exe);
                File.Delete(temp);
                temp = exe;
            }
            if (!StartsWith(temp, "MZ"u8)) throw new ArgumentException("This is not a Windows program (Sysmon64.exe or Sysmon.zip expected).");
            var (valid, signer) = signatures.Check(temp);
            if (!valid) throw new ArgumentException($"Sysmon64.exe is not validly signed: {signer}.");
            if (!signer.Contains("O=Microsoft Corporation", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException($"Sysmon64.exe must be signed by Microsoft (signed by {signer}).");
            var vi = FileVersionInfo.GetVersionInfo(temp);
            if (!string.Equals(vi.OriginalFilename, "Sysmon.exe", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(vi.InternalName, "System Monitor", StringComparison.OrdinalIgnoreCase)
                && vi.ProductName?.Contains("Sysinternals", StringComparison.OrdinalIgnoreCase) != true)
                throw new ArgumentException($"This Microsoft program is not Sysmon ({vi.ProductName} {vi.OriginalFilename}).");
            string sha;
            await using (var fs = File.OpenRead(temp)) sha = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct));
            var meta = new SysmonBinary(vi.FileVersion ?? "?", sha, new FileInfo(temp).Length, signer, clock.GetUtcNow(), by, source);
            lock (_gate)
            {
                File.Move(temp, _exe, overwrite: true);
                JsonFile.Save(_meta, meta);
            }
            return meta;
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }

    /// <summary>Downloads Sysmon.zip from Microsoft (only when an admin presses the button).</summary>
    public async Task<SysmonBinary> DownloadAsync(string by, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
        await using var s = await http.GetStreamAsync(MicrosoftZip, ct);
        return await StoreAsync(s, "Sysmon.zip", by, MicrosoftZip, ct);
    }

    /// <summary>Takes Sysmon64.exe out of Sysmon.zip (unit-tested).</summary>
    public static void ExtractSysmon64(string zip, string target)
    {
        try
        {
            using var archive = ZipFile.OpenRead(zip);
            var entry = archive.Entries.FirstOrDefault(e => e.Name.Equals("Sysmon64.exe", StringComparison.OrdinalIgnoreCase))
                ?? throw new ArgumentException("Sysmon64.exe is not in this zip.");
            if (entry.Length > MaxBytes) throw new ArgumentException("Sysmon64.exe in the zip is too large.");
            entry.ExtractToFile(target, overwrite: true);
        }
        catch (InvalidDataException) { throw new ArgumentException("The zip file is damaged."); }
    }

    private static async Task CopyLimitedAsync(Stream from, Stream to, CancellationToken ct)
    {
        var buffer = new byte[81920];
        long total = 0;
        int n;
        while ((n = await from.ReadAsync(buffer, ct)) > 0)
        {
            total += n;
            if (total > MaxBytes) throw new ArgumentException("The file is larger than 40 MB.");
            await to.WriteAsync(buffer.AsMemory(0, n), ct);
        }
        if (total == 0) throw new ArgumentException("The file is empty.");
    }

    private static bool StartsWith(string file, ReadOnlySpan<byte> magic)
    {
        Span<byte> head = stackalloc byte[2];
        using var f = File.OpenRead(file);
        return f.Read(head) == 2 && head.SequenceEqual(magic);
    }
}
