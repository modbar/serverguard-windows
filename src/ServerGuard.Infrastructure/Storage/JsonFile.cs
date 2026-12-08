using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ServerGuard.Core.Crypto;

namespace ServerGuard.Infrastructure.Storage;

/// <summary>Small JSON documents under C:\ProgramData\ServerGuard, written atomically (temp file + rename).</summary>
public static class JsonFile
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string DataDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ServerGuard");

    public static string PathOf(params string[] parts) => Path.Combine([DataDirectory, .. parts]);

    public static T? Load<T>(string path) where T : class
    {
        if (!File.Exists(path)) return null;
        try { return JsonSerializer.Deserialize<T>(File.ReadAllBytes(path), Options); }
        catch (JsonException) { return null; }
    }

    public static void Save<T>(string path, T value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(value, Options));
        File.Move(tmp, path, overwrite: true);
    }
}

/// <summary>Encrypts small secrets (tokens, passwords, webhook URLs) with the machine key protector (DPAPI).</summary>
public sealed class SecretBox(IMachineKeyProtector protector)
{
    public string? Protect(string? plain) =>
        string.IsNullOrEmpty(plain) ? null : Convert.ToBase64String(protector.Protect(Encoding.UTF8.GetBytes(plain)));

    public string? Unprotect(string? sealedValue)
    {
        if (string.IsNullOrEmpty(sealedValue)) return null;
        try { return Encoding.UTF8.GetString(protector.Unprotect(Convert.FromBase64String(sealedValue))); }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or FormatException) { return null; }
    }
}
