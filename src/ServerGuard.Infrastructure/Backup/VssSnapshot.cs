using System.Collections;
using ServerGuard.Core.Execution;

namespace ServerGuard.Infrastructure.Backup;

/// <summary>
/// A Volume Shadow Copy of one volume: a frozen, consistent view so open files (databases, Office documents)
/// are copied correctly. Windows Server only (Win32_ShadowCopy.Create is not available on client editions).
/// </summary>
public sealed class VssSnapshot : IAsyncDisposable
{
    private readonly IPowerShellExecutor _ps;
    private readonly string _shadowId;

    public string VolumeRoot { get; }   // "E:\"
    public string DeviceRoot { get; }   // "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\"

    private VssSnapshot(IPowerShellExecutor ps, string shadowId, string volumeRoot, string deviceRoot)
    {
        _ps = ps;
        _shadowId = shadowId;
        VolumeRoot = volumeRoot;
        DeviceRoot = deviceRoot;
    }

    public static async Task<VssSnapshot> CreateAsync(IPowerShellExecutor ps, string volumeRoot, CancellationToken ct)
    {
        var create = await ps.InvokeAsync(PsCommand.Of("Invoke-CimMethod")
            .With("ClassName", "Win32_ShadowCopy").With("MethodName", "Create")
            .With("Arguments", new Hashtable { ["Volume"] = volumeRoot, ["Context"] = "ClientAccessible" })
            .WithTimeout(TimeSpan.FromMinutes(5)), ct);
        create.EnsureSuccess();
        var o = create.Objects.FirstOrDefault();
        var rc = o?.Str("ReturnValue");
        if (o is null || rc != "0" || !Guid.TryParse(o.Str("ShadowID"), out var id))
            throw new PowerShellExecutionException($"Shadow copy of {volumeRoot} failed (code {rc ?? "?"}).");

        var shadowId = id.ToString("B").ToUpperInvariant();
        var info = await ps.InvokeAsync(PsCommand.Of("Get-CimInstance").With("ClassName", "Win32_ShadowCopy")
            .With("Filter", $"ID='{shadowId}'"), ct);
        var device = info.Objects.FirstOrDefault()?.Str("DeviceObject")
            ?? throw new PowerShellExecutionException("Shadow copy was created but its device path was not found.");
        return new VssSnapshot(ps, shadowId, volumeRoot, device.TrimEnd('\\') + "\\");
    }

    /// <summary>Maps "E:\Shares\x" to the same path inside the snapshot.</summary>
    public string Map(string path) => DeviceRoot + path[VolumeRoot.Length..];

    public async ValueTask DisposeAsync()
    {
        await _ps.InvokePipelineAsync([
            PsCommand.Of("Get-CimInstance").With("ClassName", "Win32_ShadowCopy").With("Filter", $"ID='{_shadowId}'"),
            PsCommand.Of("Remove-CimInstance"),
        ]);
    }
}
