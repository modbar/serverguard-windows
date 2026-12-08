using System.Diagnostics;
using System.Net.Http.Json;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Microsoft.Win32;
using ServerGuard.Core.Join;

namespace ServerGuard.Join;

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(JoinRequest))]
[JsonSerializable(typeof(JoinResponse))]
[JsonSerializable(typeof(JoinCompletion))]
[JsonSerializable(typeof(JoinError))]
internal sealed partial class JoinJson : JsonSerializerContext;

public static class Log
{
    private static readonly string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ServerGuard Join");

    public static void Step(string text) => Write(ConsoleColor.Cyan, $"==> {text}");
    public static void Ok(string text) => Write(ConsoleColor.Green, $"    OK  {text}");
    public static void Info(string text) => Write(Console.ForegroundColor, $"    {text}");
    public static void Warn(string text) => Write(ConsoleColor.Yellow, $"    !   {text}");
    public static void Error(string text) => Write(ConsoleColor.Red, $"    X   {text}");

    private static void Write(ConsoleColor color, string text)
    {
        var old = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(text);
        Console.ForegroundColor = old;
        try
        {
            Directory.CreateDirectory(Dir);
            File.AppendAllText(Path.Combine(Dir, "join.log"), $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss} {text}{Environment.NewLine}");
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

public sealed record ProcessResult(int ExitCode, string Output);

[SupportedOSPlatform("windows")]
public static class Sys
{
    public static async Task<ProcessResult> RunAsync(string exe, IEnumerable<string> args, IDictionary<string, string>? env = null, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        if (env is not null) foreach (var (k, v) in env) psi.Environment[k] = v;
        using var p = Process.Start(psi) ?? throw new InvalidOperationException($"Cannot start {exe}");
        var stdout = p.StandardOutput.ReadToEndAsync(ct);
        var stderr = p.StandardError.ReadToEndAsync(ct);
        await p.WaitForExitAsync(ct);
        return new ProcessResult(p.ExitCode, ((await stdout) + (await stderr)).Trim());
    }

    /// <summary>Runs a FIXED PowerShell script; variable data is passed only through environment variables (no injection).</summary>
    public static Task<ProcessResult> PowerShellAsync(string script, IDictionary<string, string>? env = null, CancellationToken ct = default) =>
        RunAsync(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], env, ct);

    public static string? Registry(string key, string name) => Microsoft.Win32.Registry.LocalMachine.OpenSubKey(key)?.GetValue(name)?.ToString();

    public static string Edition => Registry(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID") ?? "";
    public static string ProductName => Registry(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName") ?? Environment.OSVersion.VersionString;

    public static IReadOnlyList<string> Macs() => NetworkInterface.GetAllNetworkInterfaces()
        .Where(n => n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.GigabitEthernet)
        .Select(n => n.GetPhysicalAddress().ToString()).Where(m => m.Length == 12 && m != "000000000000").Distinct().ToList();

    public static async Task<string?> SerialAsync()
    {
        var r = await PowerShellAsync("(Get-CimInstance -ClassName Win32_BIOS).SerialNumber");
        return r.ExitCode == 0 && r.Output.Length > 0 ? r.Output.Split('\n')[0].Trim() : null;
    }

    public static bool IsAdmin()
    {
        using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    public static bool ServiceExists(string name)
    {
        using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
        return k is not null;
    }

    // ---- domain membership
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetGetJoinInformation(string? server, out IntPtr domain, out int status);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);

    /// <summary>The AD domain this PC belongs to, or null (workgroup).</summary>
    public static string? JoinedDomain()
    {
        if (NetGetJoinInformation(null, out var buf, out var status) != 0) return null;
        try { return status == 3 ? Marshal.PtrToStringUni(buf) : null; } // NetSetupDomainName
        finally { NetApiBufferFree(buf); }
    }

    // ---- console ownership: pause before closing a window we opened (double-click / UAC elevation)
    [DllImport("kernel32.dll")]
    private static extern uint GetConsoleProcessList(uint[] list, uint count);

    public static bool OwnsConsole() => GetConsoleProcessList(new uint[4], 4) <= 1;
}

/// <summary>HTTPS client to ServerGuard with optional pinning of the server's self-signed certificate.</summary>
public sealed class ServerApi : IDisposable
{
    private readonly HttpClient _http;

    public ServerApi(string server, string? thumbprint)
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
            {
                if (cert is null) return false;
                if (errors == System.Net.Security.SslPolicyErrors.None) return true;
                if (string.IsNullOrWhiteSpace(thumbprint)) return false;
                var pin = thumbprint.Replace(" ", "").Replace(":", "");
                return string.Equals(pin, cert.Thumbprint, StringComparison.OrdinalIgnoreCase)
                       || string.Equals(pin, cert.GetCertHashString(HashAlgorithmName.SHA256), StringComparison.OrdinalIgnoreCase);
            },
        };
        _http = new HttpClient(handler) { BaseAddress = new Uri(server.TrimEnd('/') + "/"), Timeout = TimeSpan.FromSeconds(120) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("ServerGuard-Join/" + Program.Version);
    }

    public async Task<JoinResponse> RequestAsync(JoinRequest req, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync("api/join/request", req, JoinJson.Default.JoinRequest, ct);
        if (!res.IsSuccessStatusCode) throw new JoinFailedException(await ErrorOf(res, ct));
        return (await res.Content.ReadFromJsonAsync(JoinJson.Default.JoinResponse, ct))!;
    }

    public async Task CompleteAsync(JoinCompletion c, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync("api/join/complete", c, JoinJson.Default.JoinCompletion, ct);
        if (!res.IsSuccessStatusCode) throw new JoinFailedException(await ErrorOf(res, ct));
    }

    public async Task DownloadAsync(string path, string target, CancellationToken ct)
    {
        using var res = await _http.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, ct);
        res.EnsureSuccessStatusCode();
        await using var f = File.Create(target);
        await res.Content.CopyToAsync(f, ct);
    }

    private static async Task<string> ErrorOf(HttpResponseMessage res, CancellationToken ct)
    {
        var text = await res.Content.ReadAsStringAsync(ct);
        try
        {
            if (JsonSerializer.Deserialize(text, JoinJson.Default.JoinError) is { Error.Length: > 0 } e) return e.Error;
        }
        catch (JsonException) { }
        return $"Server returned {(int)res.StatusCode} {res.ReasonPhrase}";
    }

    public void Dispose() => _http.Dispose();
}

public sealed class JoinFailedException(string message) : Exception(message);

/// <summary>ZeroTier One on this PC: install, join the network, wait for approval.</summary>
[SupportedOSPlatform("windows")]
public static class ZeroTier
{
    public const string OfficialMsi = "https://download.zerotier.com/dist/ZeroTier%20One.msi";
    private static string Cli => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"ZeroTier\One\zerotier-one_x64.exe");

    public static bool Installed => Sys.ServiceExists("ZeroTierOneService") && File.Exists(Cli);

    public static async Task InstallAsync(string? msiPath, CancellationToken ct)
    {
        var msi = msiPath;
        if (msi is null)
        {
            var beside = Path.Combine(AppContext.BaseDirectory, "ZeroTier One.msi");
            if (File.Exists(beside)) msi = beside;
        }
        if (msi is null)
        {
            Log.Info($"Downloading ZeroTier One from {OfficialMsi}");
            msi = Path.Combine(Path.GetTempPath(), "ZeroTierOne-" + Guid.NewGuid().ToString("N")[..8] + ".msi");
            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
            await using (var f = File.Create(msi)) await (await http.GetStreamAsync(OfficialMsi, ct)).CopyToAsync(f, ct);
        }
        // Only a validly signed ZeroTier installer is run.
        var sig = await Sys.PowerShellAsync("$s = Get-AuthenticodeSignature -LiteralPath $env:SG_FILE; '{0}|{1}' -f $s.Status, $s.SignerCertificate.Subject",
            new Dictionary<string, string> { ["SG_FILE"] = msi }, ct);
        if (!sig.Output.StartsWith("Valid|", StringComparison.Ordinal) || !sig.Output.Contains("ZeroTier", StringComparison.OrdinalIgnoreCase))
            throw new JoinFailedException($"The ZeroTier installer is not validly signed by ZeroTier ({sig.Output}). Not installing.");
        Log.Ok("Installer signature: " + sig.Output.Split('|')[1].Split(',')[0]);
        var r = await Sys.RunAsync("msiexec.exe", ["/i", msi, "/qn", "/norestart"], ct: ct);
        if (r.ExitCode is not (0 or 3010)) throw new JoinFailedException($"ZeroTier installation failed (msiexec exit {r.ExitCode}).");
        for (var i = 0; i < 60 && !Installed; i++) await Task.Delay(1000, ct);
        if (!Installed) throw new JoinFailedException("ZeroTier was installed but its service did not start.");
    }

    private static async Task<JsonNode?> JsonAsync(string command, CancellationToken ct)
    {
        var r = await Sys.RunAsync(Cli, ["-q", "-j", command], ct: ct);
        if (r.ExitCode != 0) return null;
        try { return JsonNode.Parse(r.Output); } catch (JsonException) { return null; }
    }

    public static async Task<string> NodeIdAsync(CancellationToken ct)
    {
        for (var i = 0; i < 30; i++)
        {
            if ((await JsonAsync("info", ct))?["address"]?.GetValue<string>() is { Length: 10 } id) return id;
            await Task.Delay(1000, ct);
        }
        throw new JoinFailedException("ZeroTier service is not responding.");
    }

    public static async Task JoinAsync(string networkId, CancellationToken ct)
    {
        var r = await Sys.RunAsync(Cli, ["-q", "join", networkId], ct: ct);
        if (r.ExitCode != 0) throw new JoinFailedException($"zerotier join failed: {r.Output}");
        await DisallowManagedDnsAsync(networkId, ct);
    }

    /// <summary>
    /// allowDNS=0: ZeroTier must not manage the adapter's DNS. With allowDNS=1 and no DNS configured on the network,
    /// ZeroTier clears the adapter's DNS servers every time its service starts, and the PC loses the domain controller.
    /// </summary>
    public static async Task DisallowManagedDnsAsync(string networkId, CancellationToken ct) =>
        await Sys.RunAsync(Cli, ["-q", "set", networkId, "allowDNS=0"], ct: ct);

    /// <summary>(status, first assigned IPv4) of the network on this PC.</summary>
    public static async Task<(string? Status, string? Address)> NetworkAsync(string networkId, CancellationToken ct)
    {
        var list = await JsonAsync("listnetworks", ct) as JsonArray;
        var n = list?.OfType<JsonObject>().FirstOrDefault(x => x["nwid"]?.GetValue<string>() == networkId);
        var ip = (n?["assignedAddresses"] as JsonArray)?.Select(a => a?.GetValue<string>()).OfType<string>()
            .Select(a => a.Split('/')[0]).FirstOrDefault(a => a.Contains('.'));
        return (n?["status"]?.GetValue<string>(), ip);
    }
}

/// <summary>
/// The agent this tool installs must come from the same publisher as the tool itself. A signed join tool (an official
/// signed build) refuses an agent that is unsigned or signed by someone else; an unsigned tool has nothing to compare.
/// </summary>
public static class AgentSignature
{
    public const string Script =
        "$a = Get-AuthenticodeSignature -LiteralPath $env:SG_SELF; $b = Get-AuthenticodeSignature -LiteralPath $env:SG_FILE; " +
        "function P($s) { if ($s.SignerCertificate) { ($s.SignerCertificate.Subject + ' / ' + $s.SignerCertificate.Issuer) -replace '[|]', ' ' } }; " +
        "'{0}|{1}|{2}|{3}|{4}|{5}' -f $a.Status, $a.SignerCertificate.Thumbprint, $b.Status, $b.SignerCertificate.Thumbprint, (P $a), (P $b)";

    /// <summary>
    /// Decision on the script output "selfStatus|selfThumb|agentStatus|agentThumb|selfPublisher|agentPublisher" (pure: unit-tested).
    /// Publisher = subject / issuer. Short-lived certificates (Artifact Signing, the ServerGuard signing authority) change with
    /// every build, so a validly signed agent with the same subject from the same issuing CA counts as the same publisher.
    /// </summary>
    public static (bool Ok, string Note) Check(string output)
    {
        var p = (output ?? "").Trim().Split('|');
        if (p.Length is not (4 or 6)) return (false, $"could not read the signatures ({output?.Trim()})");
        if (p[0] != "Valid") return (true, "this join tool is not signed, so the agent's publisher is not compared");
        if (p[2] != "Valid") return (false, $"the downloaded agent is not validly signed ({p[2]})");
        if (string.Equals(p[1], p[3], StringComparison.OrdinalIgnoreCase)) return (true, "agent signed by the same publisher as this tool");
        if (p.Length == 6 && p[4].Length > 0 && string.Equals(p[4], p[5], StringComparison.OrdinalIgnoreCase))
            return (true, "agent signed by the same publisher as this tool (a newer certificate from the same CA)");
        return (false, $"the downloaded agent is signed by another certificate ({p[3]}, expected {p[1]})");
    }
}

/// <summary>
/// Turns what an administrator pastes into the prompt into arguments: the whole command from the "How to join" page
/// (with or without "ServerGuard.Join.exe", quotes, or the leading dashes) or just the server address.
/// </summary>
public static class PastedCommand
{
    private static readonly string[] Options = ["server", "key", "thumbprint", "zerotier", "zerotier-msi"];
    private static readonly string[] Flags = ["no-agent", "no-reboot", "quiet"];

    public static string[] Parse(string line)
    {
        var tokens = Split(line);
        // Drop the program name ("ServerGuard.Join.exe", ".\ServerGuard.Join.exe", "& 'C:\...\ServerGuard.Join.exe'").
        tokens.RemoveAll(t => t == "&" || t.EndsWith("ServerGuard.Join.exe", StringComparison.OrdinalIgnoreCase));
        var result = new List<string>();
        for (var i = 0; i < tokens.Count; i++)
        {
            var t = tokens[i];
            var name = t.TrimStart('-', '/').ToLowerInvariant();
            if (Options.Contains(name) && i + 1 < tokens.Count) { result.Add("--" + name); result.Add(tokens[++i]); }
            else if (Flags.Contains(name)) result.Add("--" + name);
            else if (t.StartsWith("https://", StringComparison.OrdinalIgnoreCase) && !result.Contains("--server")) { result.Add("--server"); result.Add(t); }
            else if (t.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !result.Contains("--server")) { result.Add("--server"); result.Add(t); }
        }
        return [.. result];
    }

    private static List<string> Split(string line)
    {
        var list = new List<string>();
        var current = new System.Text.StringBuilder();
        char? quote = null;
        foreach (var c in line.Trim())
        {
            if (quote is not null)
            {
                if (c == quote) quote = null; else current.Append(c);
            }
            else if (c is '"' or '\'') quote = c;
            else if (char.IsWhiteSpace(c)) { if (current.Length > 0) { list.Add(current.ToString()); current.Clear(); } }
            else current.Append(c);
        }
        if (current.Length > 0) list.Add(current.ToString());
        return list;
    }
}
