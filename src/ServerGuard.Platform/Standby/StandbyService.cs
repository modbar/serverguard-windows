using System.Globalization;
using System.IO.Compression;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Crypto;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Platform.Standby;

public static class StandbyRoles
{
    public const string Off = "off", Primary = "primary", Standby = "standby";
}

/// <param name="SharedKey">Same key on both servers (stored encrypted). Encrypts and authenticates every copy.</param>
/// <param name="PeerUrl">Primary: the standby's address (copies are sent there; agents fail over to it).</param>
/// <param name="PrimaryUrl">Standby: the primary's address, checked every minute for automatic failover.</param>
/// <param name="AutoFailover">Standby: take over by itself when the primary is down for <paramref name="FailoverMinutes"/>.</param>
/// <param name="Witnesses">Standby: hosts (host or host:port, default 443) that must still answer before taking over, so a
/// standby that is itself cut off from the network never takes over (e.g. the firewall or another domain controller).</param>
public sealed record StandbySettings(
    string Role = StandbyRoles.Off, string? PeerUrl = null, string? SharedKey = null, int IntervalMinutes = 15,
    string? PrimaryUrl = null, bool AutoFailover = false, int FailoverMinutes = 30, IReadOnlyList<string>? Witnesses = null)
{
    public IReadOnlyList<string> WitnessList => Witnesses ?? [];
}

public sealed record StandbySnapshot(string Name, DateTimeOffset At, long Bytes);

/// <summary>What the automatic failover sees right now (standby).</summary>
public sealed record FailoverView(
    bool Armed, DateTimeOffset? PrimaryOkUtc, string? PrimaryError, bool PrimaryUnverified, DateTimeOffset? WitnessOkUtc, string? WitnessError,
    DateTimeOffset? PausedUntilUtc, DateTimeOffset? FailoverAtUtc, string? Waiting);

public sealed record StandbyStatus(
    StandbySettings Settings, DateTimeOffset? LastSentUtc, string? LastSendError, int SendFailures, DateTimeOffset? LastReceivedUtc, string? LastReceivedFrom,
    int? PeerIntervalMinutes, IReadOnlyList<StandbySnapshot> Snapshots, bool RestorePending, string DataDirectory,
    int SecretsSent, int SecretsReceived, string? PeerThumbprint, FailoverView? Failover, DateTimeOffset? TookOverUtc, string? TookOverHow,
    DateTimeOffset? SupersededUtc, string? SupersededBy, IReadOnlyList<FailoverServer> AgentFailover);

/// <summary>The standby answered that it has taken over (409): the sender must stop acting as the primary.</summary>
public sealed class SupersededException(DateTimeOffset at, string machine, string proof) : Exception("This server has taken over as the primary.")
{
    public DateTimeOffset At { get; } = at;
    public string Machine { get; } = machine;
    public string Proof { get; } = proof;
}

/// <summary>
/// Warm standby on the second domain controller. The primary sends an encrypted copy of its data folder
/// (C:\ProgramData\ServerGuard: settings, branches, jobs, history...) to the standby every few minutes, with every secret
/// moved across (see <see cref="SecretTransfer"/>). The standby keeps the last copies without touching its own data;
/// "Activate" (by hand, or automatically when the primary is down and a witness still answers) restores the newest copy at
/// the next service start, and the agents move to it. Copies are AES-256-GCM with a key derived from the shared key, so the
/// HTTPS certificate does not need to be trusted for the copy itself; the standby proves its certificate with the same key
/// so agents can pin it.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class StandbyService(
    SecretBox secrets, IMachineKeyProtector machine, AgentRegistry agents, AlertService alerts, IConfiguration config, TimeProvider clock,
    ILogger<StandbyService> logger)
{
    private static readonly HttpClient Http = new(new HttpClientHandler
    {
        // Content is end-to-end encrypted and authenticated with the shared key (see Seal/Open/Proof), so the peer's
        // self-signed certificate is accepted here.
        ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,
    }) { Timeout = TimeSpan.FromMinutes(10) };

    private static readonly byte[] Magic = "SGSB1"u8.ToArray();
    private static readonly string[] Excluded = ["standby", "staging", "logs"];
    private const int KeepSnapshots = 5;
    public const long MaxPackageBytes = 1L << 30;

    private readonly string _settingsFile = JsonFile.PathOf("standby", "settings.json");
    private static string StateFile => JsonFile.PathOf("standby", "state.json");
    private readonly string _snapshotDir = JsonFile.PathOf("standby", "snapshots");
    private static string PendingFile => JsonFile.PathOf("standby", "restore-pending.txt");
    private readonly Lock _gate = new();
    private readonly DateTimeOffset _started = clock.GetUtcNow();

    private sealed record State(DateTimeOffset? LastSentUtc = null, string? LastSendError = null, int SendFailures = 0,
        DateTimeOffset? LastReceivedUtc = null, string? LastReceivedFrom = null, int? PeerIntervalMinutes = null, long LastStamp = 0,
        int SecretsSent = 0, int SecretsReceived = 0, string? PeerThumbprint = null,
        DateTimeOffset? PrimaryOkUtc = null, string? PrimaryError = null, bool PrimaryUnverified = false,
        DateTimeOffset? WitnessOkUtc = null, string? WitnessError = null, DateTimeOffset? PausedUntilUtc = null,
        DateTimeOffset? TookOverUtc = null, string? TookOverHow = null,
        DateTimeOffset? SupersededUtc = null, string? SupersededBy = null, string? SupersededUrl = null, string? SupersededThumbprint = null);

    private static State LoadState() => JsonFile.Load<State>(StateFile) ?? new State();
    private void SaveState(Func<State, State> change) { lock (_gate) JsonFile.Save(StateFile, change(LoadState())); }

    public StandbySettings Settings()
    {
        var s = JsonFile.Load<StandbySettings>(_settingsFile) ?? new StandbySettings();
        return s with { SharedKey = secrets.Unprotect(s.SharedKey) };
    }

    /// <summary>This server's own HTTPS certificate (null in development: the ASP.NET Core dev certificate).</summary>
    private string? OwnThumbprint => config["ServerGuard:Https:Thumbprint"]?.Replace(" ", "").ToUpperInvariant() is { Length: > 0 } t ? t : null;

    public StandbyStatus Status()
    {
        var s = Settings();
        var st = LoadState();
        return new StandbyStatus(s with { SharedKey = string.IsNullOrEmpty(s.SharedKey) ? null : "********" }, st.LastSentUtc, st.LastSendError, st.SendFailures,
            st.LastReceivedUtc, st.LastReceivedFrom, st.PeerIntervalMinutes, Snapshots(), File.Exists(PendingFile), JsonFile.DataDirectory,
            st.SecretsSent, st.SecretsReceived, st.PeerThumbprint, s.Role == StandbyRoles.Standby ? View(s, st) : null, st.TookOverUtc, st.TookOverHow,
            st.SupersededUtc, st.SupersededBy, RoutingFor(s, st).Failover ?? []);
    }

    public StandbySettings Save(StandbySettings incoming)
    {
        if (incoming.Role is not (StandbyRoles.Off or StandbyRoles.Primary or StandbyRoles.Standby)) throw new ArgumentException("Role must be off, primary or standby.");
        if (incoming.IntervalMinutes is < 5 or > 1440) throw new ArgumentException("Interval must be 5–1440 minutes.");
        if (incoming.FailoverMinutes is < 10 or > 1440) throw new ArgumentException("Failover time must be 10–1440 minutes.");
        var current = Settings();
        var key = string.IsNullOrEmpty(incoming.SharedKey) || incoming.SharedKey == "********" ? current.SharedKey : incoming.SharedKey.Trim();
        if (incoming.Role != StandbyRoles.Off && (key is null || key.Length < 24))
            throw new ArgumentException("The shared key must be at least 24 characters (use the same key on both servers).");
        string? peer = null, primary = null;
        if (incoming.Role == StandbyRoles.Primary)
            peer = Url(incoming.PeerUrl) ?? throw new ArgumentException("Enter the standby server address, e.g. https://dc2.contoso.local:8443");
        var witnesses = incoming.WitnessList.Select(w => w.Trim()).Where(w => w.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (incoming.Role == StandbyRoles.Standby)
        {
            primary = incoming.PrimaryUrl is { Length: > 0 } ? Url(incoming.PrimaryUrl) ?? throw new ArgumentException("Enter the primary server address, e.g. https://dc1.contoso.local:8443") : null;
            if (incoming.AutoFailover && primary is null) throw new ArgumentException("Automatic failover needs the primary server address.");
            if (incoming.AutoFailover && witnesses.Count == 0)
                throw new ArgumentException("Automatic failover needs at least one witness (e.g. the firewall or another domain controller) so a cut-off standby never takes over.");
        }
        if (witnesses.Count > 10 || witnesses.Any(w => ParseWitness(w) is null)) throw new ArgumentException("Witnesses must be host or host:port (at most 10).");
        var saved = new StandbySettings(incoming.Role, peer, secrets.Protect(key), incoming.IntervalMinutes, primary,
            incoming.Role == StandbyRoles.Standby && incoming.AutoFailover, incoming.FailoverMinutes, witnesses);
        JsonFile.Save(_settingsFile, saved);
        if (incoming.Role != StandbyRoles.Primary) SaveState(st => st with { PeerThumbprint = null });
        if (incoming.Role == StandbyRoles.Primary && current.PeerUrl != peer) SaveState(st => st with { PeerThumbprint = null }); // proven again at the next copy
        RefreshRouting();
        return saved with { SharedKey = key is null ? null : "********" };
    }

    private static string? Url(string? raw) =>
        Uri.TryCreate(raw?.Trim().TrimEnd('/'), UriKind.Absolute, out var u) && u.Scheme is "https" or "http" ? u.ToString().TrimEnd('/') : null;

    public static (string Host, int Port)? ParseWitness(string w)
    {
        if (w.Length is 0 or > 260 || w.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c is '/' or '\\' or '@')) return null;
        var i = w.LastIndexOf(':');
        if (i > 0 && w.IndexOf(':') == i)
            return int.TryParse(w[(i + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p is > 0 and < 65536 ? (w[..i], p) : null;
        return (w.Trim('[', ']'), 443);
    }

    public static string NewKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // ---------------- packaging ----------------

    /// <summary>Zips the data folder (without standby copies, staging and logs). Files in use are read shared; unreadable ones are skipped.</summary>
    public static byte[] Package(string dataDir)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var file in Directory.EnumerateFiles(dataDir, "*", SearchOption.AllDirectories))
            {
                var rel = Path.GetRelativePath(dataDir, file);
                var top = rel.Split(Path.DirectorySeparatorChar)[0];
                if (Excluded.Contains(top, StringComparer.OrdinalIgnoreCase) || rel.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)) continue;
                if (SgDatabase.IsDatabaseFile(rel)) continue; // added below as a consistent snapshot
                try
                {
                    using var src = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    var entry = zip.CreateEntry(rel.Replace('\\', '/'), CompressionLevel.Optimal);
                    entry.LastWriteTime = File.GetLastWriteTime(file);
                    using var dst = entry.Open();
                    src.CopyTo(dst);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            // The live database (and its WAL) cannot be copied file by file; take a committed snapshot instead.
            var snapshot = Path.Combine(Path.GetTempPath(), $"sg-db-{Guid.NewGuid():N}.db");
            try
            {
                if (SgDatabase.Snapshot(SgDatabase.PathIn(dataDir), snapshot))
                    zip.CreateEntryFromFile(snapshot, $"{SgDatabase.Folder}/{SgDatabase.FileName}", CompressionLevel.Optimal);
            }
            catch (Exception ex) when (ex is IOException or Microsoft.Data.Sqlite.SqliteException) { }
            finally { try { File.Delete(snapshot); } catch (IOException) { } }
        }
        return ms.ToArray();
    }

    private static byte[] DeriveKey(string sharedKey) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(sharedKey), 32, info: "ServerGuard.Standby.v1"u8.ToArray());

    /// <summary>MAGIC | nonce(12) | tag(16) | ciphertext. The timestamp is authenticated (associated data) against replay.</summary>
    public static byte[] Seal(byte[] plain, string sharedKey, long stamp)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plain.Length];
        using (var aes = new AesGcm(DeriveKey(sharedKey), 16))
            aes.Encrypt(nonce, plain, cipher, tag, Encoding.ASCII.GetBytes(stamp.ToString(CultureInfo.InvariantCulture)));
        return [.. Magic, .. nonce, .. tag, .. cipher];
    }

    public static byte[] Open(byte[] sealedData, string sharedKey, long stamp)
    {
        if (sealedData.Length < Magic.Length + 28 || !sealedData.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new ArgumentException("Not a ServerGuard standby package.");
        var p = Magic.Length;
        var nonce = sealedData.AsSpan(p, 12);
        var tag = sealedData.AsSpan(p + 12, 16);
        var cipher = sealedData.AsSpan(p + 28);
        var plain = new byte[cipher.Length];
        try
        {
            using var aes = new AesGcm(DeriveKey(sharedKey), 16);
            aes.Decrypt(nonce, cipher, tag, plain, Encoding.ASCII.GetBytes(stamp.ToString(CultureInfo.InvariantCulture)));
        }
        catch (AuthenticationTagMismatchException) { throw new UnauthorizedAccessException("Wrong shared key or damaged package."); }
        return plain;
    }

    /// <summary>HMAC that only a holder of the shared key can produce (certificate proofs, pings, take-over notices).</summary>
    public static string Proof(string sharedKey, string message)
    {
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(sharedKey), 32, info: "ServerGuard.Standby.Proof.v1"u8.ToArray());
        return Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(message)));
    }

    public static bool ProofOk(string sharedKey, string message, string? proof) =>
        proof is { Length: 64 } && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Proof(sharedKey, message)), Encoding.ASCII.GetBytes(proof.ToUpperInvariant()));

    // ---------------- primary ----------------

    private sealed record ReceiveAnswer(bool Ok, string? Thumbprint, string? Proof, bool Superseded, string? Machine, long? At, string? Error);

    public async Task SendAsync(CancellationToken ct)
    {
        var s = Settings();
        if (s.Role != StandbyRoles.Primary || s.PeerUrl is null || s.SharedKey is null) throw new InvalidOperationException("This server is not set up as the primary.");
        try
        {
            var (zip, moved) = SecretTransfer.Wrap(Package(JsonFile.DataDirectory), machine, s.SharedKey);
            var stamp = clock.GetUtcNow().ToUnixTimeSeconds();
            using var content = new ByteArrayContent(Seal(zip, s.SharedKey, stamp));
            content.Headers.ContentType = new("application/octet-stream");
            using var req = new HttpRequestMessage(HttpMethod.Post, s.PeerUrl + "/api/standby/receive") { Content = content };
            req.Headers.Add("X-SG-Stamp", stamp.ToString(CultureInfo.InvariantCulture));
            req.Headers.Add("X-SG-From", Environment.MachineName);
            req.Headers.Add("X-SG-Interval", s.IntervalMinutes.ToString(CultureInfo.InvariantCulture));
            using var res = await Http.SendAsync(req, ct);
            ReceiveAnswer? answer = null;
            try { answer = await res.Content.ReadFromJsonAsync<ReceiveAnswer>(JsonFile.Options, ct); }
            catch (System.Text.Json.JsonException) { }
            if (res.StatusCode == System.Net.HttpStatusCode.Conflict && answer is { Superseded: true, At: { } at, Machine: { } m }
                && ProofOk(s.SharedKey, $"superseded|{stamp}|{at}|{m}", answer.Proof))
            {
                StepDown(s, m, DateTimeOffset.FromUnixTimeSeconds(at));
                throw new InvalidOperationException($"The standby {m} took over as the primary; this server stopped sending copies.");
            }
            if (!res.IsSuccessStatusCode) throw new HttpRequestException($"Standby answered {(int)res.StatusCode}: {Trim(answer?.Error ?? "")}");
            // The standby proves its HTTPS certificate with the shared key, so agents can safely pin it for failover.
            string? thumb = answer?.Thumbprint is { Length: > 0 } t && ProofOk(s.SharedKey, $"cert|{stamp}|{t}", answer.Proof) ? t : null;
            SaveState(st => st with { LastSentUtc = clock.GetUtcNow(), LastSendError = null, SendFailures = 0, SecretsSent = moved, PeerThumbprint = thumb });
            alerts.Resolve("standby:send");
            RefreshRouting();
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException && !ct.IsCancellationRequested)
        {
            var failures = 0;
            SaveState(st => st with { LastSendError = ex.Message, SendFailures = failures = st.SendFailures + 1 });
            if (failures >= 3)
                alerts.Raise("standby:send", Severity.Warning, "standby", "Standby server is not receiving copies", $"{s.PeerUrl}: {ex.Message}", "standby");
            throw new InvalidOperationException(ex.Message);
        }
    }

    /// <summary>The standby took over (it said so with a valid proof): stop being the primary and send the agents there.</summary>
    private void StepDown(StandbySettings s, string by, DateTimeOffset at)
    {
        var st = LoadState();
        JsonFile.Save(_settingsFile, (JsonFile.Load<StandbySettings>(_settingsFile) ?? new StandbySettings()) with { Role = StandbyRoles.Off });
        SaveState(x => x with { SupersededUtc = at, SupersededBy = by, SupersededUrl = s.PeerUrl, SupersededThumbprint = st.PeerThumbprint });
        alerts.Raise("standby:superseded", Severity.Critical, "standby", $"{by} took over as the ServerGuard primary",
            $"The standby took over at {at.LocalDateTime:yyyy-MM-dd HH:mm} while this server was unreachable. Agents are being moved there. " +
            "Changes made on this server since then are not on the new primary. Stop using this server, or set it up as the new standby.", "standby");
        logger.LogWarning("Superseded by {Machine} at {At}", by, at);
        RefreshRouting();
    }

    private static string Trim(string s) => s.Length > 300 ? s[..300] : s;

    // ---------------- standby ----------------

    public sealed record ReceiveResult(string? Thumbprint, string? Proof, int Secrets);

    public ReceiveResult Receive(byte[] body, long stamp, string? from, int? interval)
    {
        var s = Settings();
        var st0 = LoadState();
        if (s.Role == StandbyRoles.Off && st0.TookOverUtc is { } took && s.SharedKey is not null)
        {
            Open(body, s.SharedKey, stamp); // only answer a sender that holds the key
            var at = took.ToUnixTimeSeconds();
            throw new SupersededException(took, Environment.MachineName, Proof(s.SharedKey, $"superseded|{stamp}|{at}|{Environment.MachineName}"));
        }
        if (s.Role != StandbyRoles.Standby || s.SharedKey is null) throw new UnauthorizedAccessException("This server is not set up as a standby.");
        var now = clock.GetUtcNow().ToUnixTimeSeconds();
        if (Math.Abs(now - stamp) > 600) throw new UnauthorizedAccessException("Clock difference over 10 minutes (check time sync between the servers).");
        if (stamp <= st0.LastStamp) throw new UnauthorizedAccessException("Old or repeated package.");
        var (zip, secretsIn) = SecretTransfer.Unwrap(Open(body, s.SharedKey, stamp), machine, s.SharedKey);
        using (var check = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read)) _ = check.Entries.Count;
        Directory.CreateDirectory(_snapshotDir);
        var name = DateTimeOffset.FromUnixTimeSeconds(stamp).UtcDateTime.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".zip";
        var path = Path.Combine(_snapshotDir, name);
        File.WriteAllBytes(path + ".tmp", zip);
        File.Move(path + ".tmp", path, overwrite: true);
        foreach (var old in Directory.GetFiles(_snapshotDir, "*.zip").OrderDescending().Skip(KeepSnapshots)) File.Delete(old);
        var cleanFrom = from is { Length: > 0 and <= 64 } f && f.All(ch => char.IsLetterOrDigit(ch) || ch is '-' or '.' or '_') ? f : null;
        SaveState(st => st with
        {
            LastReceivedUtc = clock.GetUtcNow(), LastReceivedFrom = cleanFrom, PeerIntervalMinutes = interval is > 0 and <= 1440 ? interval : null,
            LastStamp = stamp, SecretsReceived = secretsIn,
        });
        alerts.Resolve("standby:stale");
        var thumb = OwnThumbprint;
        return new ReceiveResult(thumb, thumb is null ? null : Proof(s.SharedKey, $"cert|{stamp}|{thumb}"), secretsIn);
    }

    public IReadOnlyList<StandbySnapshot> Snapshots() =>
        !Directory.Exists(_snapshotDir) ? [] : Directory.GetFiles(_snapshotDir, "*.zip").OrderDescending()
            .Select(f => new FileInfo(f)).Select(fi => new StandbySnapshot(fi.Name, fi.LastWriteTimeUtc, fi.Length)).ToList();

    /// <summary>Standby: alert when the primary has not sent anything for three intervals (primary or link down).</summary>
    public void CheckStale()
    {
        if (Settings().Role != StandbyRoles.Standby) return;
        var st = LoadState();
        var limit = TimeSpan.FromMinutes(3 * (st.PeerIntervalMinutes ?? 15));
        if (st.LastReceivedUtc is { } last && clock.GetUtcNow() - last > limit)
            alerts.Raise("standby:stale", Severity.Critical, "standby", "Primary ServerGuard stopped sending copies",
                $"Last copy {last.LocalDateTime:yyyy-MM-dd HH:mm} from {st.LastReceivedFrom}." +
                (Settings().AutoFailover ? " Automatic failover is on." : " If the primary server is down, activate this standby."), "standby");
    }

    /// <summary>Marks the newest (or the named) copy for restore at the next service start.</summary>
    public StandbySnapshot Activate(string? name, string how = "by hand")
    {
        var snap = (name is null ? Snapshots().FirstOrDefault() : Snapshots().FirstOrDefault(s => s.Name == name))
                   ?? throw new InvalidOperationException("No copy received from the primary yet.");
        Directory.CreateDirectory(Path.GetDirectoryName(PendingFile)!);
        File.WriteAllText(PendingFile, snap.Name + "\n" + how);
        logger.LogWarning("Standby activation requested with copy {Name} ({How})", snap.Name, how);
        return snap;
    }

    /// <summary>
    /// Called once at start-up, before any service loads its data: if an activation is pending, saves the current data to
    /// standby\before-activate-*.zip, extracts the chosen copy over the data folder and switches this server to primary (off).
    /// </summary>
    public static string? ApplyPendingRestore()
    {
        var pending = PendingFile;
        if (!File.Exists(pending)) return null;
        var lines = File.ReadAllLines(pending);
        var name = lines.FirstOrDefault()?.Trim() ?? "";
        var how = lines.Length > 1 ? lines[1].Trim() : "by hand";
        File.Delete(pending);
        var data = JsonFile.DataDirectory;
        var snap = Path.Combine(data, "standby", "snapshots", Path.GetFileName(name));
        if (!File.Exists(snap)) return $"Standby copy {name} not found.";
        var before = Path.Combine(data, "standby", $"before-activate-{DateTime.UtcNow:yyyyMMdd-HHmmss}.zip");
        File.WriteAllBytes(before, Package(data));
        using (var zip = ZipFile.OpenRead(snap))
        {
            // A WAL left from the old database would be replayed into the restored one and corrupt it.
            if (zip.Entries.Any(e => SgDatabase.IsDatabaseFile(e.FullName)))
                foreach (var suffix in new[] { "-wal", "-shm" })
                {
                    var stale = SgDatabase.PathIn(data) + suffix;
                    if (File.Exists(stale)) File.Delete(stale);
                }
            var root = Path.GetFullPath(data) + Path.DirectorySeparatorChar;
            foreach (var e in zip.Entries)
            {
                if (e.FullName.EndsWith('/')) continue;
                var target = Path.GetFullPath(Path.Combine(data, e.FullName));
                if (!target.StartsWith(root, StringComparison.OrdinalIgnoreCase)) continue; // zip-slip guard
                if (target.StartsWith(Path.Combine(data, "standby") + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) continue;
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                e.ExtractToFile(target, overwrite: true);
            }
        }
        // This server now runs as the main one; set it up as primary towards a new standby later. It remembers that it took
        // over, so the old primary (if it comes back and sends a copy) is told to step down.
        var settingsFile = Path.Combine(data, "standby", "settings.json");
        var s = JsonFile.Load<StandbySettings>(settingsFile) ?? new StandbySettings();
        JsonFile.Save(settingsFile, s with { Role = StandbyRoles.Off, PeerUrl = null, AutoFailover = false });
        var st = LoadState();
        JsonFile.Save(StateFile, st with { TookOverUtc = DateTimeOffset.UtcNow, TookOverHow = how, SupersededUtc = null, SupersededBy = null });
        return $"Activated standby copy {name} ({how}); previous data saved to {before}.";
    }

    // ---------------- agents ----------------

    /// <summary>Where agents go: to the standby when this primary stops answering; to the new primary when this one was replaced.</summary>
    private (IReadOnlyList<FailoverServer>? Failover, FailoverServer? MoveTo) RoutingFor(StandbySettings s, State st)
    {
        if (st.SupersededUrl is { } url) return ([], new FailoverServer(url, st.SupersededThumbprint));
        if (s.Role == StandbyRoles.Primary && s.PeerUrl is { } peer && (st.PeerThumbprint is not null || st.LastSentUtc is not null))
            return ([new FailoverServer(peer, st.PeerThumbprint)], null);
        return ([], null);
    }

    public void RefreshRouting() => agents.Routing = RoutingFor(Settings(), LoadState());

    // ---------------- automatic failover (standby) ----------------

    public sealed record PingAnswer(string Role, string Machine, string Proof);

    /// <summary>Primary side of the health check: proves it is the real primary (holds the shared key).</summary>
    public PingAnswer? Ping(string nonce)
    {
        var s = Settings();
        if (s.SharedKey is null || nonce.Length is < 16 or > 64 || !nonce.All(char.IsAsciiLetterOrDigit)) return null;
        return new PingAnswer(s.Role, Environment.MachineName, Proof(s.SharedKey, $"ping|{nonce}|{s.Role}|{Environment.MachineName}"));
    }

    /// <summary>Pure decision (unit-tested): when the standby should take over, or what it is still waiting for.</summary>
    public static (bool Go, DateTimeOffset? At, string? Waiting) Decide(
        StandbySettings s, DateTimeOffset now, DateTimeOffset started, DateTimeOffset? lastReceived, DateTimeOffset? primaryOk, bool primaryUnverified,
        bool witnessOk, bool hasSnapshot, DateTimeOffset? pausedUntil, bool alreadyPending)
    {
        if (s.Role != StandbyRoles.Standby || !s.AutoFailover) return (false, null, "off");
        if (alreadyPending) return (false, null, "pending");
        if (pausedUntil is { } p && p > now) return (false, null, "paused");
        if (lastReceived is null || !hasSnapshot) return (false, null, "no-copy");
        // The clock starts at the last sign of life: a copy, a good ping, or this service's own start.
        var lastSign = new[] { lastReceived.Value, primaryOk ?? DateTimeOffset.MinValue, started }.Max();
        var at = lastSign + TimeSpan.FromMinutes(s.FailoverMinutes);
        if (primaryUnverified) return (false, at, "unverified"); // something answers on the primary's address: do not guess
        if (now < at) return (false, at, "waiting");
        if (!witnessOk) return (false, at, "witness");
        return (true, at, null);
    }

    private FailoverView View(StandbySettings s, State st)
    {
        var (_, at, waiting) = Decide(s, clock.GetUtcNow(), _started, st.LastReceivedUtc, st.PrimaryOkUtc, st.PrimaryUnverified,
            st.WitnessOkUtc is { } w && clock.GetUtcNow() - w < TimeSpan.FromMinutes(3), Snapshots().Count > 0, st.PausedUntilUtc, File.Exists(PendingFile));
        return new FailoverView(s.AutoFailover, st.PrimaryOkUtc, st.PrimaryError, st.PrimaryUnverified, st.WitnessOkUtc, st.WitnessError, st.PausedUntilUtc, at, waiting);
    }

    public void Pause(int minutes)
    {
        if (minutes is < 0 or > 7 * 24 * 60) throw new ArgumentException("Pause for 0 minutes to 7 days.");
        SaveState(st => st with { PausedUntilUtc = minutes == 0 ? null : clock.GetUtcNow().AddMinutes(minutes) });
    }

    /// <summary>One check (every minute on the standby). Returns true when it decided to take over (activation is pending).</summary>
    public async Task<bool> CheckFailoverAsync(CancellationToken ct)
    {
        var s = Settings();
        if (s.Role != StandbyRoles.Standby || s.SharedKey is null) return false;
        if (s.PrimaryUrl is { } primaryUrl)
        {
            var (ok, unverified, error) = await PingPrimaryAsync(primaryUrl, s.SharedKey, ct);
            SaveState(st => st with { PrimaryOkUtc = ok ? clock.GetUtcNow() : st.PrimaryOkUtc, PrimaryError = error, PrimaryUnverified = unverified });
        }
        if (!s.AutoFailover) return false;
        var (witnessOk, witnessError) = await WitnessAsync(s.WitnessList, ct);
        SaveState(st => st with { WitnessOkUtc = witnessOk ? clock.GetUtcNow() : st.WitnessOkUtc, WitnessError = witnessError });
        var state = LoadState();
        var (go, _, _) = Decide(s, clock.GetUtcNow(), _started, state.LastReceivedUtc, state.PrimaryOkUtc, state.PrimaryUnverified, witnessOk,
            Snapshots().Count > 0, state.PausedUntilUtc, File.Exists(PendingFile));
        if (!go) return false;
        var snap = Activate(null, "automatic");
        alerts.Raise("standby:failover", Severity.Critical, "standby", $"{Environment.MachineName} took over as the ServerGuard primary",
            $"No sign of the primary since {(state.PrimaryOkUtc ?? state.LastReceivedUtc)?.LocalDateTime:yyyy-MM-dd HH:mm}; witness answered. Restored copy {snap.Name}. " +
            "Agents move here by themselves. When the old primary comes back it is told to step down.", "standby");
        return true;
    }

    private static async Task<(bool Ok, bool Unverified, string? Error)> PingPrimaryAsync(string url, string key, CancellationToken ct)
    {
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            using var res = await Http.GetAsync($"{url}/api/standby/ping?nonce={nonce}", cts.Token);
            if (!res.IsSuccessStatusCode) return (false, true, $"The primary's address answered {(int)res.StatusCode}.");
            var a = await res.Content.ReadFromJsonAsync<PingAnswer>(JsonFile.Options, cts.Token);
            return a is not null && ProofOk(key, $"ping|{nonce}|{a.Role}|{a.Machine}", a.Proof)
                ? (true, false, null)
                : (false, true, "Something answers on the primary's address but cannot prove it holds the shared key.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException && !ct.IsCancellationRequested)
        {
            return (false, false, ex is TaskCanceledException ? "No answer within 15 seconds." : ex.Message);
        }
    }

    private static async Task<(bool Ok, string? Error)> WitnessAsync(IReadOnlyList<string> witnesses, CancellationToken ct)
    {
        var errors = new List<string>();
        foreach (var w in witnesses)
        {
            if (ParseWitness(w) is not { } hp) continue;
            try
            {
                using var tcp = new TcpClient();
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromSeconds(5));
                await tcp.ConnectAsync(hp.Host, hp.Port, cts.Token);
                return (true, null);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException && !ct.IsCancellationRequested)
            {
                errors.Add($"{w}: {(ex is OperationCanceledException ? "no answer" : ex.Message)}");
            }
        }
        return (false, errors.Count == 0 ? "No witness configured." : string.Join("; ", errors));
    }
}

[SupportedOSPlatform("windows")]
public sealed class StandbyWorker(StandbyService standby, IAuditLog audit, ILogger<StandbyWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        standby.RefreshRouting();
        await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
        var lastSend = DateTimeOffset.MinValue;
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            try
            {
                var s = standby.Settings();
                if (s.Role == StandbyRoles.Primary && DateTimeOffset.UtcNow - lastSend >= TimeSpan.FromMinutes(s.IntervalMinutes))
                {
                    lastSend = DateTimeOffset.UtcNow;
                    await standby.SendAsync(stoppingToken);
                }
                standby.CheckStale();
                if (await standby.CheckFailoverAsync(stoppingToken))
                {
                    await audit.AppendAsync(new AuditEvent("ServerGuard", "standby.auto-failover", Environment.MachineName,
                        "primary down past the failover time; witness answered", true, null), stoppingToken);
                    if (!Environment.UserInteractive)
                    {
                        // Exit with an error code: the service restarts on failure and applies the copy at start-up.
                        await Task.Delay(TimeSpan.FromSeconds(3), stoppingToken);
                        Environment.Exit(3);
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogDebug(ex, "Standby cycle failed"); }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
