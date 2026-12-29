using System.Security.Cryptography;

namespace ServerGuard.Agent.Distribution;

/// <summary>The distribution point's folder: content\{sha256} (verified files) and partial\{sha256} (downloads in progress).</summary>
public sealed class DpStore(string root)
{
    public string Root { get; } = root;
    private string ContentDir => Path.Combine(Root, "content");
    private string PartialDir => Path.Combine(Root, "partial");

    public static bool IsSha(string? s) => s is { Length: 64 } && s.All(Uri.IsHexDigit);

    public string ContentPath(string sha) => Path.Combine(ContentDir, sha.ToLowerInvariant());
    public string PartialPath(string sha) => Path.Combine(PartialDir, sha.ToLowerInvariant());

    /// <summary>Verified files by SHA-256 (lower case) with their size; anything else in the folder is ignored.</summary>
    public IReadOnlyDictionary<string, long> Held()
    {
        if (!Directory.Exists(ContentDir)) return new Dictionary<string, long>();
        return new DirectoryInfo(ContentDir).EnumerateFiles().Where(f => IsSha(f.Name))
            .ToDictionary(f => f.Name.ToLowerInvariant(), f => f.Length, StringComparer.OrdinalIgnoreCase);
    }

    public long BytesUsed() =>
        Held().Values.Sum() + (Directory.Exists(PartialDir) ? new DirectoryInfo(PartialDir).EnumerateFiles().Sum(f => f.Length) : 0);

    public void Delete(string sha)
    {
        try { File.Delete(ContentPath(sha)); } catch (IOException) { }
        try { File.Delete(PartialPath(sha)); } catch (IOException) { }
    }

    /// <summary>Partials of files no longer wanted.</summary>
    public void DeletePartialsExcept(IReadOnlySet<string> keep)
    {
        if (!Directory.Exists(PartialDir)) return;
        foreach (var f in new DirectoryInfo(PartialDir).EnumerateFiles().Where(f => !keep.Contains(f.Name)))
            try { f.Delete(); } catch (IOException) { }
    }

    /// <summary>Hash the finished download: a match moves it into content, a mismatch deletes it.</summary>
    public bool Promote(string sha)
    {
        var partial = PartialPath(sha);
        string hash;
        using (var fs = new FileStream(partial, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20))
            hash = Convert.ToHexString(SHA256.HashData(fs));
        if (!string.Equals(hash, sha, StringComparison.OrdinalIgnoreCase))
        {
            File.Delete(partial);
            return false;
        }
        Directory.CreateDirectory(ContentDir);
        File.Move(partial, ContentPath(sha), overwrite: true);
        return true;
    }

    public void EnsureFolders()
    {
        Directory.CreateDirectory(ContentDir);
        Directory.CreateDirectory(PartialDir);
    }
}
