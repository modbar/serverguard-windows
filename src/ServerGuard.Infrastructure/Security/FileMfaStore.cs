using System.Text.Json;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Crypto;
using ServerGuard.Core.Security;

namespace ServerGuard.Infrastructure.Security;

public sealed class MfaStoreOptions
{
    public string FilePath { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ServerGuard", "secrets", "mfa.bin");
}

/// <summary>TOTP secrets in a single file, encrypted with the machine key protector (DPAPI).</summary>
public sealed class FileMfaStore(IOptions<MfaStoreOptions> options, IMachineKeyProtector protector) : IMfaStore
{
    private readonly string _path = options.Value.FilePath;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public async Task<MfaRecord?> GetAsync(string user, CancellationToken ct = default)
    {
        var all = await LoadAsync(ct);
        return all.GetValueOrDefault(Normalize(user));
    }

    public Task SaveAsync(MfaRecord record, CancellationToken ct = default) =>
        MutateAsync(all => all[Normalize(record.User)] = record, ct);

    public Task DeleteAsync(string user, CancellationToken ct = default) =>
        MutateAsync(all => all.Remove(Normalize(user)), ct);

    private async Task MutateAsync(Action<Dictionary<string, MfaRecord>> change, CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            var all = await LoadAsync(ct);
            change(all);
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var tmp = _path + ".tmp";
            await File.WriteAllBytesAsync(tmp, protector.Protect(JsonSerializer.SerializeToUtf8Bytes(all)), ct);
            File.Move(tmp, _path, overwrite: true); // atomic replace
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task<Dictionary<string, MfaRecord>> LoadAsync(CancellationToken ct)
    {
        if (!File.Exists(_path)) return new(StringComparer.OrdinalIgnoreCase);
        var json = protector.Unprotect(await File.ReadAllBytesAsync(_path, ct));
        return new(JsonSerializer.Deserialize<Dictionary<string, MfaRecord>>(json) ?? [], StringComparer.OrdinalIgnoreCase);
    }

    private static string Normalize(string user) => user.Trim().ToUpperInvariant();
}
