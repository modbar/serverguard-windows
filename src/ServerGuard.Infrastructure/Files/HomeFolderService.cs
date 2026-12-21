using System.Net;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.RegularExpressions;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Files;

/// <summary>
/// Private home folders: a hidden share (Users$) with one folder per user that only that user (plus SYSTEM and
/// Administrators) can open, and the user's AD HomeDirectory/HomeDrive pointing at it so Windows maps H: at sign-in.
/// ServerGuard never deletes a home folder: removing one only clears the AD setting.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class HomeFolderService(IPowerShellExecutor ps) : IHomeFolderProvisioner
{
    private static readonly string[] HomeProps = ["HomeDirectory", "HomeDrive"];
    private static string SettingsFile => JsonFile.PathOf("files", "home-folders.json");
    private readonly Lock _gate = new();
    private HomeFolderSettings? _cache;

    private static PsCommand Ad(string name) => PsCommand.Of(name).FromModule(DomainService.AdModule);

    // ---------------- settings ----------------

    public HomeFolderSettings GetSettings()
    {
        lock (_gate) return _cache ??= JsonFile.Load<HomeFolderSettings>(SettingsFile) ?? new HomeFolderSettings(null);
    }

    public HomeFolderSettings SaveSettings(HomeFolderSettings s)
    {
        var letter = (s.DriveLetter ?? "").Trim().ToUpperInvariant();
        if (!DriveLetterRegex().IsMatch(letter)) throw new DirectoryValidationException("Drive letter must be one letter from D to Z.");
        var clean = new HomeFolderSettings(FileServerService.LocalPath(s.Root), FileServerService.ShareName(s.ShareName), letter, s.AutoCreate);
        lock (_gate)
        {
            JsonFile.Save(SettingsFile, clean);
            _cache = clean;
        }
        return clean;
    }

    private HomeFolderSettings Configured() =>
        GetSettings() is { Root: { Length: > 0 } } s ? s : throw new DirectoryValidationException("Set up user folders first (choose the root folder).");

    // ---------------- setup ----------------

    /// <summary>Creates or completes the root folder and the hidden share. Safe to run again; never removes access.</summary>
    public async Task<HomeSetupResult> SetupAsync(CancellationToken ct = default)
    {
        var s = Configured();
        var root = s.Root!;
        var warnings = FileErrors.Translate(() =>
        {
            var created = !System.IO.Directory.Exists(root);
            System.IO.Directory.CreateDirectory(root);
            return NtfsPermissions.EnsureHomeRoot(root, created);
        });

        var existing = await ps.InvokeAsync(PsCommand.Of("Get-SmbShare").With("Name", s.ShareName), ct);
        if (existing.Success && existing.Objects.Count > 0)
        {
            var path = existing.Objects[0].Str("Path") ?? "";
            if (!path.TrimEnd('\\').Equals(root, StringComparison.OrdinalIgnoreCase))
                throw new DirectoryValidationException($"Share '{s.ShareName}' already exists on {path}, not on {root}. Choose another share name or folder.");
            (await ps.InvokeAsync(PsCommand.Of("Set-SmbShare").With("Name", s.ShareName)
                .With("FolderEnumerationMode", "AccessBased").With("Force", true), ct)).EnsureSuccess();
        }
        else
        {
            (await ps.InvokeAsync(PsCommand.Of("New-SmbShare")
                .With("Name", s.ShareName).With("Path", root)
                .With("FullAccess", new[] { NtfsPermissions.Name(NtfsPermissions.Administrators) })
                .With("ChangeAccess", new[] { NtfsPermissions.Name(NtfsPermissions.AuthenticatedUsers) })
                .With("FolderEnumerationMode", "AccessBased")
                .With("Description", "Private user folders (ServerGuard)"), ct)).EnsureSuccess();
        }
        return new HomeSetupResult(root, s.ShareName, warnings);
    }

    // ---------------- users ----------------

    public async Task<IReadOnlyList<HomeFolderUser>> ListAsync(CancellationToken ct = default)
    {
        var s = GetSettings();
        var hosts = ServerHostNames();
        var r = await ps.InvokeAsync(Ad("Get-ADUser").With("Filter", "*").With("Properties", HomeProps), ct);
        r.EnsureSuccess();
        return r.Objects.Select(o =>
        {
            var sam = o.Req("SamAccountName");
            var home = o.Str("HomeDirectory");
            var (status, others) = Classify(s, hosts, sam, home, o.Str("SID"));
            return new HomeFolderUser(sam, o.Str("Name"), home, o.Str("HomeDrive"), status, others);
        }).OrderBy(u => u.Sam, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static (HomeStatus, IReadOnlyList<string>) Classify(HomeFolderSettings s, IReadOnlyList<string> hosts, string sam, string? home, string? sid)
    {
        if (string.IsNullOrWhiteSpace(home)) return (HomeStatus.None, []);
        if (s.Root is null || !IsOurs(home, s.ShareName, sam, hosts)) return (HomeStatus.ElsewhereConfigured, []);
        var path = Path.Combine(s.Root, sam);
        if (!System.IO.Directory.Exists(path)) return (HomeStatus.MissingFolder, []);
        try
        {
            var check = NtfsPermissions.CheckHomeAcl(path, UserSid(sam, sid));
            return (check.Ok ? HomeStatus.Ok : HomeStatus.NeedsRepair, check.AlsoHasAccess);
        }
        catch (Exception ex) when (ex is DirectoryValidationException or UnauthorizedAccessException or IOException)
        {
            return (HomeStatus.NeedsRepair, []);
        }
    }

    private static SecurityIdentifier UserSid(string sam, string? sid) =>
        sid is { Length: > 0 } ? new SecurityIdentifier(sid) : NtfsPermissions.Resolve(sam);

    /// <summary>
    /// Creates (or with <paramref name="repair"/> fixes) one user's private folder and points their AD home folder at it.
    /// A home folder on another server, or an existing folder that is not private, is left alone unless repairing.
    /// </summary>
    public async Task<HomeFolderResult> ProvisionAsync(string sam, bool repair, CancellationToken ct = default)
    {
        try
        {
            var s = Configured();
            var id = DirectoryValidation.Sam(sam);
            var r = await ps.InvokeAsync(Ad("Get-ADUser").With("Identity", id).With("Properties", HomeProps), ct);
            r.EnsureSuccess();
            var user = r.Objects.FirstOrDefault() ?? throw new DirectoryValidationException($"User '{id}' was not found.");
            id = user.Str("SamAccountName") ?? id;
            var sid = UserSid(id, user.Str("SID"));
            var hosts = ServerHostNames();
            var home = user.Str("HomeDirectory");
            if (!repair && !string.IsNullOrWhiteSpace(home) && !IsOurs(home, s.ShareName, id, hosts))
                return new(id, false, $"failed: home folder is already {home}. Use Repair to move it here.");

            var path = Path.Combine(s.Root!, id);
            if (System.IO.Directory.Exists(path) && new DirectoryInfo(path).Attributes.HasFlag(FileAttributes.ReparsePoint))
                return new(id, false, $"failed: {path} is a link to another folder, not a home folder. Remove the link first.");
            if (!System.IO.Directory.Exists(path))
            {
                System.IO.Directory.CreateDirectory(path);
                NtfsPermissions.ApplyHomeAcl(path, sid);
            }
            else if (!NtfsPermissions.CheckHomeAcl(path, sid).Ok)
            {
                if (!repair) return new(id, false, $"failed: {path} exists and is not private. Use Repair.");
                NtfsPermissions.RepairHomeAcl(path, sid);
            }

            var unc = $@"\\{hosts[0]}\{s.ShareName}\{id}";
            (await ps.InvokeAsync(Ad("Set-ADUser").With("Identity", id).With("HomeDirectory", unc).With("HomeDrive", s.DriveLetter + ":"), ct))
                .EnsureSuccess();
            return new(id, true, $"ok: {unc} as {s.DriveLetter}:");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new(sam, false, "failed: " + ex.Message);
        }
    }

    /// <summary>One user after another; a failure is logged and the rest still run.</summary>
    public async Task<IReadOnlyList<HomeFolderResult>> ProvisionManyAsync(IReadOnlyList<string> sams, Action<string> log, CancellationToken ct = default)
    {
        var results = new List<HomeFolderResult>();
        foreach (var sam in sams.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var r = await ProvisionAsync(sam, repair: false, ct);
            log($"{sam}: {r.Message}");
            results.Add(r);
        }
        return results;
    }

    /// <summary>The users named in the request plus every user in the group (nested groups included).</summary>
    public async Task<IReadOnlyList<string>> TargetsAsync(ProvisionRequest req, CancellationToken ct = default)
    {
        var sams = (req.Users ?? []).Where(u => !string.IsNullOrWhiteSpace(u)).Select(u => u.Trim()).ToList();
        if (!string.IsNullOrWhiteSpace(req.Group))
        {
            var r = await ps.InvokeAsync(Ad("Get-ADGroupMember").With("Identity", DirectoryValidation.Identity(req.Group)).Switch("Recursive"), ct);
            r.EnsureSuccess();
            sams.AddRange(r.Objects.Where(o => string.Equals(o.Str("objectClass"), "user", StringComparison.OrdinalIgnoreCase))
                .Select(o => o.Req("SamAccountName")).Where(x => x.Length > 0));
        }
        if (sams.Count == 0) throw new DirectoryValidationException("Choose users or a group.");
        return sams.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Clears the user's AD home folder setting. The folder and the files in it are kept.</summary>
    public async Task RemoveAsync(string sam, CancellationToken ct = default) =>
        (await ps.InvokeAsync(Ad("Set-ADUser").With("Identity", DirectoryValidation.Sam(sam))
            .With("Clear", new[] { "homeDirectory", "homeDrive" }), ct)).EnsureSuccess();

    public async Task<string?> ProvisionNewUserAsync(string sam, CancellationToken ct = default)
    {
        var s = GetSettings();
        if (!s.AutoCreate) return null;
        // The user already exists: finish (and get audited) even if the request that created it is cancelled.
        try { return (await ProvisionAsync(sam, repair: false, CancellationToken.None)).Message; }
        catch (OperationCanceledException) { return "failed: cancelled"; }
    }

    // ---------------- helpers ----------------

    /// <summary>True when <paramref name="homeDirectory"/> is \\this-server\share\sam (short or full server name, any case).</summary>
    public static bool IsOurs(string? homeDirectory, string shareName, string sam, IEnumerable<string> hostNames)
    {
        if (homeDirectory is null || !homeDirectory.StartsWith(@"\\", StringComparison.Ordinal)) return false;
        var parts = homeDirectory[2..].TrimEnd('\\').Split('\\');
        return parts.Length == 3 &&
            hostNames.Contains(parts[0], StringComparer.OrdinalIgnoreCase) &&
            parts[1].Equals(shareName, StringComparison.OrdinalIgnoreCase) &&
            parts[2].Equals(sam, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>This server's full DNS name first (used in new home paths), then its short name.</summary>
    public static IReadOnlyList<string> ServerHostNames()
    {
        var names = new List<string>();
        try { names.Add(Dns.GetHostEntry("").HostName); } catch (System.Net.Sockets.SocketException) { /* no DNS: short name only */ }
        names.Add(Environment.MachineName);
        return names.Where(n => n.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    [GeneratedRegex("^[D-Z]$")]
    private static partial Regex DriveLetterRegex();
}
