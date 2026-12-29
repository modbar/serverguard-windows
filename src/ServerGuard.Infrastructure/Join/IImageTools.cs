namespace ServerGuard.Infrastructure.Join;

/// <summary>One edition inside a Windows ISO's install image.</summary>
public sealed record ImageEdition(int Index, string Name, string Version, string Language, string Architecture);

/// <summary>Reads a Microsoft Windows ISO and takes out what a remote install needs (the real one runs dism.exe on the server).</summary>
public interface IImageTools
{
    Task<IReadOnlyList<ImageEdition>> EditionsAsync(string iso, CancellationToken ct);

    /// <summary>Writes <c>boot.wim</c> (WinPE, index 1 only, with <paramref name="startnet"/> as its startnet.cmd), <c>boot.sdi</c> and
    /// <c>install.wim</c> (the one edition <paramref name="index"/>) into <paramref name="outDir"/>.</summary>
    Task ExtractAsync(string iso, int index, string outDir, string startnet, CancellationToken ct);
}
