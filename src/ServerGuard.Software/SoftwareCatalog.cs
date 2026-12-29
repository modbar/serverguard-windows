using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Core.Software;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Software;

public sealed class SoftwarePackage
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Version { get; set; } = "";
    public string Kind { get; set; } = PackageKinds.Msi;
    public string FileName { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public long Size { get; set; }
    public string InstallArgs { get; set; } = "";
    /// <summary>Silent switches added to the program's own uninstall command (EXE programs without a quiet uninstall).</summary>
    public string? UninstallArgs { get; set; }
    public string DetectName { get; set; } = "";
    public string? DetectMinVersion { get; set; }
    public string AddedBy { get; set; } = "";
    public DateTimeOffset AddedUtc { get; set; }
    /// <summary>Branch PCs download it from HQ at once instead of waiting for their distribution point's next sync.</summary>
    public bool Urgent { get; set; }
    public bool Ready => Sha256.Length == 64 && Size > 0;
}

public static class AssignmentTargets
{
    public const string All = "all";                 // every computer with the agent
    public const string Ou = "ou";                   // computers in this OU (and below)
    public const string ComputerGroup = "computerGroup";
    public const string UserGroup = "userGroup";     // any computer a member of this group signs in to
    public const string Computers = "computers";     // listed computer names
    public static readonly IReadOnlySet<string> AllKinds = new HashSet<string> { All, Ou, ComputerGroup, UserGroup, Computers };
}

public sealed class Assignment
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid PackageId { get; set; }
    public string Target { get; set; } = AssignmentTargets.All;
    /// <summary>install (default) or uninstall.</summary>
    public string Action { get; set; } = PackageActions.Install;
    public string? Value { get; set; }
    public string Label { get; set; } = "";
    public string AddedBy { get; set; } = "";
    public DateTimeOffset AddedUtc { get; set; }
}

public sealed class DeviceStatus
{
    public string Machine { get; set; } = "";
    public Guid PackageId { get; set; }
    public string State { get; set; } = "";
    public int? ExitCode { get; set; }
    public string? Message { get; set; }
    public DateTimeOffset At { get; set; }
}

public sealed record NewPackage(string Name, string Version, string Kind, string? InstallArgs, string DetectName, string? DetectMinVersion, string? ServerPath, string? UninstallArgs = null);

public sealed record NewAssignment(Guid PackageId, string Target, string? Value, string? Label, string? Action = null);

public sealed record PackageSummary(SoftwarePackage Package, int Installed, int Installing, int Failed, IReadOnlyList<Assignment> Assignments, int Removed = 0);

/// <summary>
/// Software Center: installers stored on this server (SHA-256 recorded), assigned to all computers, an OU, a computer
/// group, a user group (installed wherever its members sign in) or named computers. The agent installs what its computer
/// should have and reports back. Nothing but catalogue packages with a matching hash is ever run.
/// </summary>
public sealed class SoftwareCatalog(IPowerShellExecutor ps, DirectoryService directory, TimeProvider clock, ILogger<SoftwareCatalog> logger)
{
    private readonly string _packagesFile = JsonFile.PathOf("software", "packages.json");
    private readonly string _assignmentsFile = JsonFile.PathOf("software", "assignments.json");
    private readonly string _statusFile = JsonFile.PathOf("software", "status.json");
    private readonly Lock _gate = new();
    private readonly ConcurrentDictionary<string, (DateTimeOffset At, string? Dn, IReadOnlyList<string> Groups)> _ad = new(StringComparer.OrdinalIgnoreCase);

    public static string StoreDirectory => JsonFile.PathOf("software", "packages");
    public string FilePath(SoftwarePackage p) => Path.Combine(StoreDirectory, p.Id.ToString("N"), p.FileName);

    public IReadOnlyList<SoftwarePackage> Packages() => JsonFile.Load<List<SoftwarePackage>>(_packagesFile) ?? [];
    public IReadOnlyList<Assignment> Assignments() => JsonFile.Load<List<Assignment>>(_assignmentsFile) ?? [];
    public IReadOnlyList<DeviceStatus> Status() => JsonFile.Load<List<DeviceStatus>>(_statusFile) ?? [];

    public IReadOnlyList<PackageSummary> Summary()
    {
        var status = Status();
        var assignments = Assignments();
        return Packages().OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase).Select(p => new PackageSummary(p,
            status.Count(s => s.PackageId == p.Id && s.State == PackageStates.Installed),
            status.Count(s => s.PackageId == p.Id && s.State is PackageStates.Installing or PackageStates.Removing),
            status.Count(s => s.PackageId == p.Id && s.State == PackageStates.Failed),
            assignments.Where(a => a.PackageId == p.Id).ToList(),
            status.Count(s => s.PackageId == p.Id && s.State == PackageStates.Removed))).ToList();
    }

    // ---------------- catalogue ----------------

    public static string SafeFileName(string name)
    {
        var f = Path.GetFileName((name ?? "").Trim());
        if (f.Length is 0 or > 150 || f.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) throw new ArgumentException("Invalid installer file name.");
        var ext = Path.GetExtension(f).ToLowerInvariant();
        if (ext is not (".msi" or ".exe")) throw new ArgumentException("Only .msi and .exe installers are supported.");
        return f;
    }

    public async Task<SoftwarePackage> CreateAsync(NewPackage req, string by, CancellationToken ct)
    {
        if (!PackageRules.IsName(req.Name?.Trim())) throw new ArgumentException("Enter a package name (letters, digits, spaces, . _ ( ) + -).");
        if (string.IsNullOrWhiteSpace(req.Version) || req.Version.Trim().Length > 50) throw new ArgumentException("Enter the version (e.g. 2025.1).");
        if (!PackageKinds.IsValid(req.Kind)) throw new ArgumentException("Kind must be msi or exe.");
        if (string.IsNullOrWhiteSpace(req.DetectName) || req.DetectName.Trim().Length > 100)
            throw new ArgumentException("Enter the program name as shown in Apps & features (used to tell whether it is installed).");
        var p = new SoftwarePackage
        {
            Name = req.Name!.Trim(), Version = req.Version.Trim(), Kind = req.Kind, InstallArgs = PackageRules.CleanArgs(req.InstallArgs),
            UninstallArgs = PackageRules.CleanArgs(req.UninstallArgs) is { Length: > 0 } ua ? ua : null,
            DetectName = req.DetectName.Trim(), DetectMinVersion = string.IsNullOrWhiteSpace(req.DetectMinVersion) ? null : req.DetectMinVersion.Trim(),
            AddedBy = by, AddedUtc = clock.GetUtcNow(),
        };
        lock (_gate)
        {
            var list = Packages().ToList();
            if (list.Any(x => x.Name.Equals(p.Name, StringComparison.OrdinalIgnoreCase) && x.Version.Equals(p.Version, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException($"{p.Name} {p.Version} is already in the catalogue.");
            list.Add(p);
            JsonFile.Save(_packagesFile, list);
        }
        if (!string.IsNullOrWhiteSpace(req.ServerPath))
        {
            var source = req.ServerPath.Trim();
            if (!File.Exists(source)) { Delete(p.Id); throw new ArgumentException($"File not found on the server: {source}"); }
            await using var fs = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20, useAsync: true);
            return await StoreFileAsync(p.Id, Path.GetFileName(source), fs, ct);
        }
        return p;
    }

    /// <summary>Saves the installer (upload stream or server file), recording its size and SHA-256.</summary>
    public async Task<SoftwarePackage> StoreFileAsync(Guid id, string fileName, Stream content, CancellationToken ct)
    {
        var name = SafeFileName(fileName);
        var p = Packages().FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Package not found.");
        if (!name.EndsWith("." + p.Kind, StringComparison.OrdinalIgnoreCase)) throw new ArgumentException($"This package expects a .{p.Kind} file.");
        var dir = Path.Combine(StoreDirectory, id.ToString("N"));
        Directory.CreateDirectory(dir);
        var temp = Path.Combine(dir, name + ".partial");
        long size;
        string hash;
        using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            await using (var output = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20, useAsync: true))
            {
                var buffer = new byte[1 << 20];
                int read;
                size = 0;
                while ((read = await content.ReadAsync(buffer, ct)) > 0)
                {
                    sha.AppendData(buffer, 0, read);
                    await output.WriteAsync(buffer.AsMemory(0, read), ct);
                    size += read;
                }
            }
            hash = Convert.ToHexString(sha.GetHashAndReset());
        }
        if (size == 0) { File.Delete(temp); throw new ArgumentException("The file is empty."); }
        foreach (var old in Directory.GetFiles(dir).Where(f => !f.Equals(temp, StringComparison.OrdinalIgnoreCase))) File.Delete(old);
        File.Move(temp, Path.Combine(dir, name), overwrite: true);
        lock (_gate)
        {
            var list = Packages().ToList();
            var x = list.First(q => q.Id == id);
            x.FileName = name;
            x.Size = size;
            x.Sha256 = hash;
            JsonFile.Save(_packagesFile, list);
            logger.LogInformation("Package {Name} {Version}: stored {File} ({Size} bytes, SHA-256 {Hash})", x.Name, x.Version, name, size, hash);
            return x;
        }
    }

    public bool Delete(Guid id)
    {
        lock (_gate)
        {
            var list = Packages().ToList();
            if (list.RemoveAll(p => p.Id == id) == 0) return false;
            JsonFile.Save(_packagesFile, list);
            JsonFile.Save(_assignmentsFile, Assignments().Where(a => a.PackageId != id).ToList());
            JsonFile.Save(_statusFile, Status().Where(s => s.PackageId != id).ToList());
        }
        try { Directory.Delete(Path.Combine(StoreDirectory, id.ToString("N")), true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        return true;
    }

    public Task<SoftwarePackage> SetUrgentAsync(Guid id, bool urgent)
    {
        lock (_gate)
        {
            var list = Packages().ToList();
            var p = list.FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Package not found.");
            p.Urgent = urgent;
            JsonFile.Save(_packagesFile, list);
            return Task.FromResult(p);
        }
    }

    public Assignment Assign(NewAssignment req, string by)
    {
        if (Packages().All(p => p.Id != req.PackageId)) throw new KeyNotFoundException("Package not found.");
        if (!AssignmentTargets.AllKinds.Contains(req.Target)) throw new ArgumentException("Unknown target.");
        var action = req.Action ?? PackageActions.Install;
        if (!PackageActions.IsValid(action)) throw new ArgumentException("Action must be install or uninstall.");
        var value = req.Value?.Trim();
        if (req.Target != AssignmentTargets.All && string.IsNullOrEmpty(value)) throw new ArgumentException("Choose the OU, group or computers.");
        if (req.Target is AssignmentTargets.Ou or AssignmentTargets.ComputerGroup or AssignmentTargets.UserGroup && !value!.Contains('=')) throw new ArgumentException("Choose an OU or group from the list.");
        var a = new Assignment
        {
            PackageId = req.PackageId, Target = req.Target, Action = action, Value = req.Target == AssignmentTargets.All ? null : value,
            Label = string.IsNullOrWhiteSpace(req.Label) ? value ?? "All computers" : req.Label.Trim(), AddedBy = by, AddedUtc = clock.GetUtcNow(),
        };
        lock (_gate)
        {
            var list = Assignments().ToList();
            if (list.Any(x => x.PackageId == a.PackageId && x.Target == a.Target && x.Action == a.Action && string.Equals(x.Value, a.Value, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException("This package is already assigned to that target.");
            list.Add(a);
            JsonFile.Save(_assignmentsFile, list);
        }
        return a;
    }

    public bool Unassign(Guid id)
    {
        lock (_gate)
        {
            var list = Assignments().ToList();
            var removed = list.RemoveAll(a => a.Id == id) > 0;
            if (removed) JsonFile.Save(_assignmentsFile, list);
            return removed;
        }
    }

    // ---------------- what a computer must have ----------------

    private async Task<(string? Dn, IReadOnlyList<string> Groups)> ComputerAsync(string name, CancellationToken ct)
    {
        var key = "c:" + name;
        if (_ad.TryGetValue(key, out var hit) && clock.GetUtcNow() - hit.At < TimeSpan.FromMinutes(10)) return (hit.Dn, hit.Groups);
        string? dn = null;
        IReadOnlyList<string> groups = [];
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADComputer").FromModule("ActiveDirectory").With("Identity", name).With("Properties", new[] { "MemberOf" }), ct);
        if (r.Success && r.Objects.FirstOrDefault() is { } o)
        {
            dn = o.GetValueOrDefault("DistinguishedName")?.ToString();
            groups = o.GetValueOrDefault("MemberOf") is IEnumerable<object?> list ? list.OfType<string>().ToList() : [];
        }
        _ad[key] = (clock.GetUtcNow(), dn, groups);
        return (dn, groups);
    }

    private async Task<IReadOnlyList<string>> UserGroupsAsync(string user, CancellationToken ct)
    {
        var sam = user.Contains('\\') ? user[(user.LastIndexOf('\\') + 1)..] : user;
        var key = "u:" + sam;
        if (_ad.TryGetValue(key, out var hit) && clock.GetUtcNow() - hit.At < TimeSpan.FromMinutes(10)) return hit.Groups;
        IReadOnlyList<string> groups = [];
        try { groups = (await directory.GetUserAsync(sam, ct)).MemberOf; }
        catch (Exception ex) when (ex is DirectoryValidationException or PowerShellExecutionException) { }
        _ad[key] = (clock.GetUtcNow(), null, groups);
        return groups;
    }

    /// <summary>Pure matching (unit-tested): does an assignment apply to this computer / these signed-in users?</summary>
    public static bool Matches(Assignment a, string machine, string? computerDn, IReadOnlyList<string> computerGroups, IReadOnlyList<IReadOnlyList<string>> userGroups) => a.Target switch
    {
        AssignmentTargets.All => true,
        AssignmentTargets.Computers => (a.Value ?? "").Split([',', ';', ' ', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Contains(machine, StringComparer.OrdinalIgnoreCase),
        AssignmentTargets.Ou => computerDn is not null && a.Value is { } ou && computerDn.EndsWith("," + ou, StringComparison.OrdinalIgnoreCase),
        AssignmentTargets.ComputerGroup => computerGroups.Contains(a.Value, StringComparer.OrdinalIgnoreCase),
        AssignmentTargets.UserGroup => userGroups.Any(g => g.Contains(a.Value, StringComparer.OrdinalIgnoreCase)),
        _ => false,
    };

    /// <param name="supportsUninstall">Agents older than 1.8.0 do not know "uninstall" (they would install instead): never send them removals.</param>
    public async Task<IReadOnlyList<AgentPackage>> ForComputerAsync(string machine, IEnumerable<string> users, CancellationToken ct, bool supportsUninstall = true)
    {
        var assignments = Assignments();
        if (assignments.Count == 0) return [];
        var packages = Packages().ToDictionary(p => p.Id);
        var needAd = assignments.Any(a => a.Target is AssignmentTargets.Ou or AssignmentTargets.ComputerGroup);
        var (dn, groups) = needAd ? await ComputerAsync(machine, ct) : (null, []);
        var userGroups = new List<IReadOnlyList<string>>();
        if (assignments.Any(a => a.Target == AssignmentTargets.UserGroup))
            foreach (var u in users.Where(u => !string.IsNullOrWhiteSpace(u)).Distinct(StringComparer.OrdinalIgnoreCase).Take(20))
                userGroups.Add(await UserGroupsAsync(u, ct));
        var matched = assignments.Where(a => packages.ContainsKey(a.PackageId) && Matches(a, machine, dn, groups, userGroups)).ToList();
        return Resolve(matched, packages, supportsUninstall);
    }

    /// <summary>One entry per package; a removal wins over an installation (explicit "take it off" beats a broad "everyone gets it").
    /// Installations need the uploaded installer; removals do not (any program can be removed by name).</summary>
    public static IReadOnlyList<AgentPackage> Resolve(IEnumerable<Assignment> matched, IReadOnlyDictionary<Guid, SoftwarePackage> packages, bool supportsUninstall) =>
        matched.GroupBy(a => a.PackageId)
            .Select(g => (Package: packages[g.Key], Remove: g.Any(a => a.Action == PackageActions.Uninstall)))
            .Where(x => x.Remove ? supportsUninstall : x.Package.Ready)
            .Select(x => new AgentPackage(x.Package.Id, x.Package.Name, x.Package.Version, x.Package.Kind, x.Package.FileName, x.Package.Sha256, x.Package.Size,
                x.Package.InstallArgs, new PackageDetection(x.Package.DetectName, x.Package.DetectMinVersion),
                x.Remove ? PackageActions.Uninstall : PackageActions.Install, x.Package.UninstallArgs))
            .ToList();

    public void Report(string machine, IEnumerable<PackageStatusReport> reports)
    {
        lock (_gate)
        {
            var list = Status().ToList();
            foreach (var r in reports.Take(100))
            {
                if (!PackageStates.IsValid(r.State)) continue;
                list.RemoveAll(s => s.Machine.Equals(machine, StringComparison.OrdinalIgnoreCase) && s.PackageId == r.PackageId);
                list.Add(new DeviceStatus
                {
                    Machine = machine, PackageId = r.PackageId, State = r.State, ExitCode = r.ExitCode,
                    Message = r.Message is { Length: > 500 } m ? m[..500] : r.Message, At = r.At,
                });
            }
            JsonFile.Save(_statusFile, list);
        }
    }
}
