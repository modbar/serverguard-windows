using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ServerGuard.Agent;

/// <summary>Agent settings in C:\ProgramData\ServerGuard Agent\agent.json. The secret is DPAPI (LocalMachine) protected.</summary>
[SupportedOSPlatform("windows")]
public sealed class AgentConfig
{
    public string ServerUrl { get; set; } = "";
    public Guid AgentId { get; set; }
    public string ProtectedSecret { get; set; } = "";
    /// <summary>Pinned server certificate thumbprint (SHA-1 or SHA-256 hex); null = normal chain validation.</summary>
    public string? ServerThumbprint { get; set; }
    public int IntervalSeconds { get; set; } = 60;
    /// <summary>Standby servers sent by the server: tried when it stops answering (the first one that accepts this agent wins).</summary>
    public List<ServerGuard.Core.Agents.FailoverServer>? FailoverServers { get; set; }

    public static string DataDirectory { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ServerGuard Agent");
    public static string FilePath => Path.Combine(DataDirectory, "agent.json");

    private static readonly byte[] Entropy = "ServerGuard.Agent.v1"u8.ToArray();
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public string Secret
    {
        get => Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(ProtectedSecret), Entropy, DataProtectionScope.LocalMachine));
        set => ProtectedSecret = Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), Entropy, DataProtectionScope.LocalMachine));
    }

    public static AgentConfig? Load() =>
        File.Exists(FilePath) ? JsonSerializer.Deserialize<AgentConfig>(File.ReadAllText(FilePath)) : null;

    public void Save()
    {
        Directory.CreateDirectory(DataDirectory);
        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
        File.Move(tmp, FilePath, overwrite: true);
    }
}

public static class AgentLog
{
    private static readonly Lock Gate = new();

    public static void Write(string message)
    {
        try
        {
            lock (Gate)
            {
                Directory.CreateDirectory(AgentConfigPaths.Data);
                var path = Path.Combine(AgentConfigPaths.Data, "agent.log");
                if (File.Exists(path) && new FileInfo(path).Length > 5 * 1024 * 1024) File.Move(path, path + ".1", overwrite: true);
                File.AppendAllText(path, $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss} {message}{Environment.NewLine}");
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

internal static class AgentConfigPaths
{
    public static string Data { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ServerGuard Agent");
}
