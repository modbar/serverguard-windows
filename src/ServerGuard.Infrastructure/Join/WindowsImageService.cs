using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Distribution;
using ServerGuard.Core.Join;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Join;

public static class WindowsImageStates
{
    public const string None = "none";
    /// <summary>An ISO is on the server; an edition has to be chosen.</summary>
    public const string Uploaded = "uploaded";
    public const string Extracting = "extracting";
    public const string Ready = "ready";
    public const string Failed = "failed";
}

/// <summary>What the web shows: the upload in progress and the image PCs get. The licence key is never in it.</summary>
public sealed record WindowsImageView(string State, string? IsoName, IReadOnlyList<ImageEdition> Editions, int? Index, string? Edition, string? Version,
    string? Language, IReadOnlyList<WindowsImageFile> Files, string? Error, bool HasKey, DateTimeOffset? UpdatedUtc, string? UpdatedBy);

/// <summary>The image PCs get: one edition of one Windows, with WinPE and boot.sdi.</summary>
public sealed record WindowsImage(int Index, string Edition, string Version, string Language, IReadOnlyList<WindowsImageFile> Files);

/// <summary>The server's one Windows image for "Install fresh Windows and join": an ISO is uploaded, one edition is taken out of it with
/// WinPE (the ISO is then deleted), and the files are offered to PCs from HQ or the branch distribution point. A new upload does not
/// touch the current image until its extraction succeeds.</summary>
public sealed partial class WindowsImageService(IImageTools tools, SecretBox secrets, TimeProvider clock, ILogger<WindowsImageService> logger)
{
    private sealed class Record
    {
        public string State { get; set; } = WindowsImageStates.None;
        public string? IsoName { get; set; }
        public List<ImageEdition> Editions { get; set; } = [];
        public string? Error { get; set; }
        public WindowsImage? Image { get; set; }
        public string? SealedKey { get; set; }
        public DateTimeOffset? UpdatedUtc { get; set; }
        public string? UpdatedBy { get; set; }
        /// <summary>The image's folder under windows-image (a new one per extraction, so files still being served are never touched).</summary>
        public string? Folder { get; set; }
    }

    private readonly string _root = JsonFile.PathOf("windows-image");
    private readonly Lock _lock = new();
    private string RecordFile => Path.Combine(_root, "windows-image.json");
    private string IsoFile => Path.Combine(_root, "upload.iso");
    private string FolderOf(Record r) => Path.Combine(_root, r.Folder ?? "files");
    private volatile bool _extracting;

    /// <summary>The extraction running in the background (completed when none is).</summary>
    public Task Extraction { get; private set; } = Task.CompletedTask;

    private Record Load()
    {
        var r = JsonFile.Load<Record>(RecordFile) ?? new Record();
        if (r.State == WindowsImageStates.Extracting && !_extracting)
        {
            r.State = WindowsImageStates.Failed; // the server stopped during the extraction
            r.Error = "The server restarted during the extraction; choose the edition again.";
        }
        return r;
    }

    private void Save(Record r, string actor)
    {
        r.UpdatedUtc = clock.GetUtcNow();
        r.UpdatedBy = actor;
        JsonFile.Save(RecordFile, r);
    }

    private WindowsImageView ViewOf(Record r) => new(r.State, r.IsoName, r.Editions, r.Image?.Index, r.Image?.Edition, r.Image?.Version, r.Image?.Language,
        r.Image?.Files ?? [], r.Error, r.SealedKey is not null, r.UpdatedUtc, r.UpdatedBy);

    public WindowsImageView View() { lock (_lock) return ViewOf(Load()); }

    public async Task<WindowsImageView> StoreIsoAsync(string fileName, Stream body, string actor, CancellationToken ct)
    {
        lock (_lock)
            if (Load().State == WindowsImageStates.Extracting) throw new InvalidOperationException("An edition is being extracted; wait for it to finish.");
        Directory.CreateDirectory(_root);
        var tmp = IsoFile + ".tmp";
        await using (var f = File.Create(tmp)) await body.CopyToAsync(f, ct);
        File.Move(tmp, IsoFile, overwrite: true);

        IReadOnlyList<ImageEdition> editions;
        try { editions = await tools.EditionsAsync(IsoFile, ct); }
        catch (Exception ex) when (ex is InvalidOperationException or IOException)
        {
            File.Delete(IsoFile);
            throw new ArgumentException("This file could not be read as a Windows ISO: " + ex.Message);
        }
        if (editions.Count == 0)
        {
            File.Delete(IsoFile);
            throw new ArgumentException("No Windows editions were found in this ISO.");
        }
        lock (_lock)
        {
            var r = Load();
            r.State = WindowsImageStates.Uploaded;
            r.IsoName = Path.GetFileName(fileName);
            r.Editions = [.. editions];
            r.Error = null;
            Save(r, actor);
            logger.LogInformation("Windows ISO {Name} uploaded by {Actor}: {Count} editions", r.IsoName, actor, editions.Count);
            return ViewOf(r);
        }
    }

    public Task<WindowsImageView> ChooseEditionAsync(int index, string actor, CancellationToken ct)
    {
        ImageEdition edition;
        lock (_lock)
        {
            var r = Load();
            if (r.State is not (WindowsImageStates.Uploaded or WindowsImageStates.Failed) || !File.Exists(IsoFile))
                throw new InvalidOperationException("Upload a Windows ISO first.");
            edition = r.Editions.FirstOrDefault(e => e.Index == index) ?? throw new ArgumentException($"The ISO has no edition {index}.");
            if (!edition.Architecture.Equals("x64", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException($"{edition.Name} is {edition.Architecture}; only x64 PCs are supported.");
            r.State = WindowsImageStates.Extracting;
            r.Error = null;
            _extracting = true;
            Save(r, actor);
        }
        Extraction = Task.Run(() => ExtractAsync(edition, actor), CancellationToken.None);
        return Task.FromResult(View());
    }

    private async Task ExtractAsync(ImageEdition edition, string actor)
    {
        var work = Path.Combine(_root, "files-new");
        try
        {
            if (Directory.Exists(work)) Directory.Delete(work, recursive: true);
            await tools.ExtractAsync(IsoFile, edition.Index, work, StartnetCmd(), CancellationToken.None);
            var files = new List<WindowsImageFile>();
            foreach (var name in new[] { WindowsImageFiles.BootWim, WindowsImageFiles.BootSdi, WindowsImageFiles.InstallWim })
            {
                var path = Path.Combine(work, name);
                await using var s = File.OpenRead(path);
                files.Add(new WindowsImageFile(name, Convert.ToHexString(await SHA256.HashDataAsync(s)), s.Length));
            }
            lock (_lock)
            {
                var folder = "files-" + Guid.NewGuid().ToString("N")[..8];
                Directory.Move(work, Path.Combine(_root, folder));
                var mount = Path.Combine(_root, folder, "mount");
                if (Directory.Exists(mount)) Directory.Delete(mount, recursive: true);
                File.Delete(IsoFile);
                var r = Load();
                r.Folder = folder;
                r.State = WindowsImageStates.Ready;
                r.Image = new WindowsImage(edition.Index, edition.Name, edition.Version, edition.Language, files);
                r.Editions = [];
                r.IsoName = null;
                Save(r, actor);
                _extracting = false;
                DeleteOldFolders(folder);
            }
            logger.LogInformation("Windows image ready: {Edition} {Version} {Language}", edition.Name, edition.Version, edition.Language);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Windows image extraction failed");
            try { if (Directory.Exists(work)) Directory.Delete(work, recursive: true); } catch (IOException) { }
            lock (_lock)
            {
                _extracting = false;
                var r = Load();
                r.State = WindowsImageStates.Failed;
                r.Error = ex.Message;
                Save(r, actor);
            }
        }
    }

    /// <summary>Earlier images' folders, best effort: one still being served (a branch downloading it) stays until the next time.</summary>
    private void DeleteOldFolders(string? keep)
    {
        if (!Directory.Exists(_root)) return;
        foreach (var dir in Directory.GetDirectories(_root))
        {
            var name = Path.GetFileName(dir);
            if (name == keep || name == "files-new" || !(name == "files" || name.StartsWith("files-", StringComparison.Ordinal))) continue;
            try { Directory.Delete(dir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { logger.LogInformation("Old Windows image folder {Dir} is in use; deleted later", name); }
        }
    }

    [GeneratedRegex(@"^[A-Z0-9]{5}(-[A-Z0-9]{5}){4}$")]
    private static partial Regex KeyShape();

    /// <summary>The one licence key (MAK or volume key) for every PC; null clears it (Windows stays unactivated).</summary>
    public void SetKey(string? key, string actor)
    {
        var k = key?.Trim().ToUpperInvariant();
        if (k is { Length: > 0 } && !KeyShape().IsMatch(k)) throw new ArgumentException("A product key looks like XXXXX-XXXXX-XXXXX-XXXXX-XXXXX.");
        lock (_lock)
        {
            var r = Load();
            r.SealedKey = k is { Length: > 0 } ? secrets.Protect(k) : null;
            Save(r, actor);
        }
    }

    public string? KeyFor() { lock (_lock) return secrets.Unprotect(Load().SealedKey); }

    public WindowsImage? Ready() { lock (_lock) return Load().Image; }

    /// <summary>The file on the server for one of the image's SHA-256s; null for anything else.</summary>
    public string? FilePath(string sha256)
    {
        var f = Ready()?.Files.FirstOrDefault(x => x.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase));
        if (f is null) return null;
        lock (_lock) return Path.Combine(FolderOf(Load()), f.Name);
    }

    /// <summary>The image as distribution point content.</summary>
    public IReadOnlyList<DpContentItem> Content() =>
        Ready()?.Files.Select(f => new DpContentItem(f.Sha256, f.Size, DpContentKinds.Image, "Windows " + f.Name)).ToList() ?? [];

    public void Delete(string actor)
    {
        lock (_lock)
        {
            if (Load().State == WindowsImageStates.Extracting) throw new InvalidOperationException("An edition is being extracted; wait for it to finish.");
            if (File.Exists(IsoFile)) File.Delete(IsoFile);
            var key = Load().SealedKey;
            File.Delete(RecordFile);
            if (key is not null) Save(new Record { SealedKey = key }, actor);
            DeleteOldFolders(null);
            logger.LogInformation("Windows image deleted by {Actor}", actor);
        }
    }

    /// <summary>WinPE's startnet.cmd (generic, baked into boot.wim): find the SGIMAGE partition and run the job's script.</summary>
    public static string StartnetCmd()
    {
        using var s = typeof(WindowsImageService).Assembly.GetManifestResourceStream("ServerGuard.Infrastructure.Join.startnet.cmd")
            ?? throw new InvalidOperationException("Missing embedded startnet.cmd.");
        using var r = new StreamReader(s);
        return r.ReadToEnd().Replace("\r\n", "\n").Replace("\n", "\r\n");
    }
}
