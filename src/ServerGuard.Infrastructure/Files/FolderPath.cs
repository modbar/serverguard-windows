using ServerGuard.Core.Directory;

namespace ServerGuard.Infrastructure.Files;

/// <summary>
/// Turns a folder path relative to a share's root into a full path, and refuses anything that would
/// leave the share: "..", absolute paths, missing folders and junctions/symlinks (reparse points).
/// </summary>
public static class FolderPath
{
    private static readonly char[] Invalid = [.. Path.GetInvalidFileNameChars(), ':'];

    public static string Resolve(string shareRoot, string? relative)
    {
        var root = Path.GetFullPath(shareRoot).TrimEnd('\\');
        var current = root;
        foreach (var seg in (relative ?? "").Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg is "." or ".." || seg.Length > 255 || seg.IndexOfAny(Invalid) >= 0 || seg.Trim().Length == 0)
                throw new DirectoryValidationException("Invalid folder path.");
            current = Path.Combine(current, seg);
            var info = new DirectoryInfo(current);
            if (!info.Exists) throw new DirectoryValidationException($"Folder '{relative}' was not found.");
            if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new DirectoryValidationException("Links and junctions cannot be managed here.");
        }
        var full = Path.GetFullPath(current).TrimEnd('\\');
        if (!full.Equals(root, StringComparison.OrdinalIgnoreCase) && !full.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase))
            throw new DirectoryValidationException("Invalid folder path.");
        return full;
    }

    /// <summary>The folders above <paramref name="full"/>, nearest first, up to and including the share root.</summary>
    public static IReadOnlyList<string> Ancestors(string shareRoot, string full)
    {
        var root = Path.GetFullPath(shareRoot).TrimEnd('\\');
        var list = new List<string>();
        var cur = Path.GetFullPath(full).TrimEnd('\\');
        while (!cur.Equals(root, StringComparison.OrdinalIgnoreCase))
        {
            cur = Path.GetDirectoryName(cur) ?? throw new DirectoryValidationException("Folder is outside the share.");
            if (cur.Length < root.Length) throw new DirectoryValidationException("Folder is outside the share.");
            list.Add(cur);
        }
        return list;
    }

    public static string Relative(string shareRoot, string full)
    {
        var rel = Path.GetRelativePath(shareRoot, full);
        return rel == "." ? "" : rel;
    }
}
