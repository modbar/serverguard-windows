using System.IO.Compression;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Operations.SelfService;

namespace ServerGuard.Operations.Lifecycle;

/// <summary>A job profile: where new employees go and which groups they join (software, shares and website policy follow the groups).</summary>
public sealed class RoleTemplate
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string? OuDn { get; set; }
    public List<string> Groups { get; set; } = [];
    public string? Department { get; set; }
    public string? Title { get; set; }
}

public sealed record NewRoleTemplate(string Name, string? OuDn, IReadOnlyList<string>? Groups, string? Department, string? Title);

public sealed record OnboardRequest(
    Guid? TemplateId, string GivenName, string? Surname, string SamAccountName, string? Email, string? Phone, string? Title, bool EnrollReset = false);

public sealed record OnboardResult(string SamAccountName, string DistinguishedName, string? Password, IReadOnlyList<string> Groups, EnrollStart? Reset);

public sealed record OffboardRequest(string SamAccountName, bool RemoveGroups = true, string? MoveToOuDn = null, bool ArchiveFolders = false, string? Note = null);

public sealed record LifecycleStep(string Step, bool Ok, string? Detail);

public sealed class LifecycleRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Kind { get; set; } = "";
    public string User { get; set; } = "";
    public string By { get; set; } = "";
    public DateTimeOffset At { get; set; }
    public List<LifecycleStep> Steps { get; set; } = [];
    public string? ArchivePath { get; set; }
    /// <summary>running / done / failed (folder archive runs in the background).</summary>
    public string? ArchiveState { get; set; }
}

public sealed class LifecycleSettings
{
    /// <summary>The Folder Redirection root on this server (e.g. D:\Shares\UserFolders): each user has a sub-folder named after the account.</summary>
    public string? RedirectedRoot { get; set; }
    /// <summary>Where leavers' folders are archived as zip files.</summary>
    public string? ArchiveRoot { get; set; }
    /// <summary>OU for leavers' disabled accounts (optional).</summary>
    public string? DisabledOuDn { get; set; }
}

/// <summary>
/// Joiners and leavers in one step. Joiner: account in the department's OU, groups (so assigned software, shares and the
/// website policy follow), a one-time password, optionally the phone for self-service reset. Leaver: disabled first (so
/// access stops even if a later step fails), new random password, group memberships removed (and recorded), moved to the
/// leavers' OU, redirected folders archived, phone registration removed. Every step is recorded.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class LifecycleService(DirectoryService directory, IPowerShellExecutor ps, PasswordResetService reset, TimeProvider clock, ILogger<LifecycleService> logger,
    IHomeFolderProvisioner? homes = null)
{
    private readonly string _templatesFile = JsonFile.PathOf("operations", "role-templates.json");
    private readonly string _historyFile = JsonFile.PathOf("operations", "lifecycle-history.json");
    private readonly string _settingsFile = JsonFile.PathOf("operations", "lifecycle-settings.json");
    private readonly Lock _gate = new();

    public IReadOnlyList<RoleTemplate> Templates() => JsonFile.Load<List<RoleTemplate>>(_templatesFile) ?? [];
    public IReadOnlyList<LifecycleRecord> History() => (JsonFile.Load<List<LifecycleRecord>>(_historyFile) ?? []).OrderByDescending(r => r.At).ToList();
    public LifecycleSettings Settings() => JsonFile.Load<LifecycleSettings>(_settingsFile) ?? new LifecycleSettings();

    public static string? CleanLocalPath(string? path, string what)
    {
        var p = path?.Trim();
        if (string.IsNullOrEmpty(p)) return null;
        if (!Path.IsPathFullyQualified(p) || p.StartsWith(@"\\", StringComparison.Ordinal)) throw new ArgumentException($"{what}: enter a local folder on this server, e.g. D:\\Shares\\UserFolders.");
        return p.TrimEnd('\\');
    }

    public LifecycleSettings SaveSettings(LifecycleSettings s)
    {
        var clean = new LifecycleSettings
        {
            RedirectedRoot = CleanLocalPath(s.RedirectedRoot, "User folders root"),
            ArchiveRoot = CleanLocalPath(s.ArchiveRoot, "Archive folder"),
            DisabledOuDn = string.IsNullOrWhiteSpace(s.DisabledOuDn) ? null : DirectoryValidation.DistinguishedName(s.DisabledOuDn),
        };
        JsonFile.Save(_settingsFile, clean);
        return clean;
    }

    public RoleTemplate SaveTemplate(Guid? id, NewRoleTemplate req)
    {
        var name = (req.Name ?? "").Trim();
        if (name.Length is < 2 or > 64) throw new ArgumentException("Enter a profile name (2-64 characters), e.g. Accounting.");
        var t = new RoleTemplate
        {
            Id = id ?? Guid.NewGuid(), Name = name,
            OuDn = string.IsNullOrWhiteSpace(req.OuDn) ? null : DirectoryValidation.DistinguishedName(req.OuDn),
            Groups = (req.Groups ?? []).Where(g => !string.IsNullOrWhiteSpace(g)).Select(DirectoryValidation.Identity).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            Department = string.IsNullOrWhiteSpace(req.Department) ? null : req.Department.Trim(),
            Title = string.IsNullOrWhiteSpace(req.Title) ? null : req.Title.Trim(),
        };
        lock (_gate)
        {
            var list = Templates().ToList();
            if (list.Any(x => x.Id != t.Id && x.Name.Equals(t.Name, StringComparison.OrdinalIgnoreCase))) throw new ArgumentException($"A profile named {t.Name} already exists.");
            var i = list.FindIndex(x => x.Id == t.Id);
            if (i >= 0) list[i] = t;
            else if (id is not null) throw new KeyNotFoundException("Profile not found.");
            else list.Add(t);
            JsonFile.Save(_templatesFile, list);
        }
        return t;
    }

    public bool DeleteTemplate(Guid id)
    {
        lock (_gate)
        {
            var list = Templates().ToList();
            if (list.RemoveAll(t => t.Id == id) == 0) return false;
            JsonFile.Save(_templatesFile, list);
            return true;
        }
    }

    private void Record(LifecycleRecord r)
    {
        lock (_gate)
        {
            var list = (JsonFile.Load<List<LifecycleRecord>>(_historyFile) ?? []).Where(x => x.Id != r.Id).ToList();
            list.Add(r);
            JsonFile.Save(_historyFile, list.OrderByDescending(x => x.At).Take(1000).ToList());
        }
    }

    public async Task<OnboardResult> OnboardAsync(OnboardRequest req, string by, CancellationToken ct)
    {
        RoleTemplate? t = null;
        if (req.TemplateId is { } tid) t = Templates().FirstOrDefault(x => x.Id == tid) ?? throw new KeyNotFoundException("Profile not found.");
        var created = await directory.CreateUserAsync(new NewUserRequest(
            req.GivenName, req.Surname, req.SamAccountName, null, t?.OuDn, null, req.Email, t?.Department, req.Title ?? t?.Title, req.Phone,
            $"Joined {clock.GetUtcNow():yyyy-MM-dd} (ServerGuard, {by})", ChangePasswordAtLogon: true, Enabled: true, Groups: t?.Groups), ct);

        var record = new LifecycleRecord { Kind = "onboard", User = created.SamAccountName, By = by, At = clock.GetUtcNow() };
        record.Steps.Add(new("account", true, created.DistinguishedName));
        if (t is not null) record.Steps.Add(new("groups", true, $"{t.Name}: {string.Join(", ", t.Groups)}"));
        if (homes is not null && await homes.ProvisionNewUserAsync(created.SamAccountName, ct) is { } home)
            record.Steps.Add(new("home-folder", home.StartsWith("ok", StringComparison.Ordinal), home));
        EnrollStart? enroll = null;
        if (req.EnrollReset)
        {
            try
            {
                enroll = await reset.EnrollAsync(created.SamAccountName, by, confirmed: true, ct);
                record.Steps.Add(new("reset-phone", true, null));
            }
            catch (Exception ex) when (ex is ArgumentException or PowerShellExecutionException) { record.Steps.Add(new("reset-phone", false, ex.Message)); }
        }
        Record(record);
        return new OnboardResult(created.SamAccountName, created.DistinguishedName, created.GeneratedPassword, t?.Groups ?? [], enroll);
    }

    public async Task<LifecycleRecord> OffboardAsync(OffboardRequest req, string by, CancellationToken ct)
    {
        var sam = DirectoryValidation.Sam(req.SamAccountName);
        var user = await directory.GetUserAsync(sam, ct);
        var record = new LifecycleRecord { Kind = "offboard", User = sam, By = by, At = clock.GetUtcNow() };

        // 1) Disable first: refuses built-in/critical accounts; if this fails nothing else is done.
        await directory.SetEnabledAsync(sam, false, ct);
        record.Steps.Add(new("disable", true, null));

        async Task Step(string name, Func<Task<string?>> work)
        {
            try { record.Steps.Add(new(name, true, await work())); }
            catch (Exception ex) when (ex is PowerShellExecutionException or DirectoryValidationException or ArgumentException or IOException or UnauthorizedAccessException)
            {
                record.Steps.Add(new(name, false, ex.Message));
            }
        }

        await Step("password", async () => { await directory.ResetPasswordAsync(sam, new ResetPasswordRequest(null, ChangePasswordAtLogon: false, Unlock: false), ct); return null; });
        if (req.RemoveGroups && user.MemberOf.Count > 0)
            await Step("groups", async () =>
            {
                (await ps.InvokeAsync(PsCommand.Of("Remove-ADPrincipalGroupMembership").FromModule("ActiveDirectory").With("Identity", sam)
                    .With("MemberOf", user.MemberOf.ToArray()).With("Confirm", false), ct)).EnsureSuccess();
                return "Removed from: " + string.Join("; ", user.MemberOf);
            });
        var note = $"Left {clock.GetUtcNow():yyyy-MM-dd} (ServerGuard, {by})" + (string.IsNullOrWhiteSpace(req.Note) ? "" : " - " + req.Note.Trim());
        await Step("description", async () => { await directory.UpdateUserAsync(sam, new UpdateUserRequest(null, null, null, null, null, null, null, note[..Math.Min(1024, note.Length)]), ct); return null; });
        var settings = Settings();
        var ou = string.IsNullOrWhiteSpace(req.MoveToOuDn) ? settings.DisabledOuDn : req.MoveToOuDn;
        if (ou is not null) await Step("move", async () => { await directory.MoveAsync(user.DistinguishedName, ou, ct); return ou; });
        await Step("reset-phone", () => Task.FromResult<string?>(reset.Remove(sam) ? "removed" : "none"));
        if (req.ArchiveFolders) await Step("archive", () => Task.FromResult<string?>(StartArchive(record, sam, settings)));
        Record(record);
        logger.LogInformation("Offboarded {User} by {By}: {Steps}", sam, by, string.Join(", ", record.Steps.Select(s => $"{s.Step}={(s.Ok ? "ok" : "failed")}")));
        return record;
    }

    /// <summary>Zips the user's redirected folders in the background (they can be large).</summary>
    private string StartArchive(LifecycleRecord record, string sam, LifecycleSettings s)
    {
        if (s.RedirectedRoot is null || s.ArchiveRoot is null) throw new ArgumentException("Set the user folders root and the archive folder first (Joiners & leavers settings).");
        var source = Path.Combine(s.RedirectedRoot, sam);
        if (!Directory.Exists(source)) throw new ArgumentException($"No folder {source}.");
        Directory.CreateDirectory(s.ArchiveRoot);
        var target = Path.Combine(s.ArchiveRoot, $"{sam}-{clock.GetUtcNow():yyyyMMdd-HHmm}.zip");
        record.ArchivePath = target;
        record.ArchiveState = "running";
        _ = Task.Run(() =>
        {
            try
            {
                ZipFile.CreateFromDirectory(source, target, CompressionLevel.Optimal, includeBaseDirectory: true);
                record.ArchiveState = "done";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                record.ArchiveState = "failed";
                record.Steps.Add(new("archive", false, ex.Message));
                logger.LogWarning("Archiving {Source} failed: {Error}", source, ex.Message);
            }
            Record(record);
        });
        return target;
    }
}
