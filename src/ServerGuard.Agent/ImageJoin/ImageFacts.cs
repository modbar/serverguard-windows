using System.Text.Json;
using ServerGuard.Core.Join;

namespace ServerGuard.Agent.ImageJoin;

/// <summary>Reads the facts script's JSON (Get-Partition, Get-Disk, Get-Tpm...) into <see cref="DiskFacts"/>; where image files go.</summary>
public static class ImageFacts
{
    public static DiskFacts Parse(string json, bool dataKeysEscrowed)
    {
        using var d = JsonDocument.Parse(json);
        var r = d.RootElement;
        string S(string n) => r.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
        bool B(string n) => r.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.True;
        long L(string n) => r.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt64() : 0;
        var style = S("style").ToUpperInvariant();
        var firmware = S("firmware").Equals("UEFI", StringComparison.OrdinalIgnoreCase) ? "UEFI" : "BIOS";
        var diskId = S("diskId");
        // Get-Tpm's SpecVersion is "2.0, 0, 1.59" on TPM 2.0 and "1.2, 2, 3" on old chips.
        var tpm20 = S("tpm").TrimStart().StartsWith("2.", StringComparison.Ordinal);
        return new DiskFacts(style, B("dynamic"), (int)L("count"), B("extended"), B("active"), firmware, (int)L("disk"), (int)L("partition"), L("offset"),
            L("size"), diskId.Length == 0 ? null : style == "MBR" ? diskId.ToUpperInvariant() : diskId, L("shrinkable"), L("free"), B("encrypted"), tpm20,
            B("secureBoot"), S("arch"), (int)L("productType"), dataKeysEscrowed);
    }

    /// <summary>Where WinPE's boot entry and script expect each image file on the temporary partition.</summary>
    public static string PathOn(string volume, string fileName) => fileName switch
    {
        WindowsImageFiles.BootWim => $@"{volume}\sources\boot.wim",
        WindowsImageFiles.BootSdi => $@"{volume}\boot\boot.sdi",
        WindowsImageFiles.InstallWim => $@"{volume}\install.wim",
        _ => throw new ArgumentException($"Not a Windows image file: {fileName}", nameof(fileName)),
    };
}
