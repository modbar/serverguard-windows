using System.Runtime.Versioning;
using System.Security.Claims;
using System.Security.Principal;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Directory;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Join;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Platform.Branches;

/// <summary>
/// A branch admin assignment: an AD account or group (DOMAIN\name) that manages only the listed branches — their users (in
/// the branch OU) and their devices (in the branch networks or joined through the branch).
/// </summary>
public sealed record BranchAdmin(
    Guid Id, string Principal, IReadOnlyList<Guid> Branches, bool ResetPasswords = true, bool EnableDisable = false, bool DeviceCommands = true);

public sealed record BranchAdminRequest(string Principal, IReadOnlyList<Guid>? Branches, bool ResetPasswords = true, bool EnableDisable = false, bool DeviceCommands = true);

public sealed record ScopedUser(string SamAccountName, string? DisplayName, bool Enabled, bool LockedOut, bool PasswordExpired, DateTimeOffset? LastLogon, string? Title);

public sealed record ScopedDevice(Guid Id, string Machine, bool Online, DateTimeOffset? LastSeen, string? Ip, string? Os, IReadOnlyList<string> Users,
    double? WorstDiskPercent, bool? AntivirusOn, bool RebootPending);

public sealed record ScopedBranch(Guid Id, string Name, string? OuDn, string Connection, IReadOnlyList<ScopedUser> Users, IReadOnlyList<ScopedDevice> Devices, string? Error);

public sealed record MyBranches(IReadOnlyList<ScopedBranch> Branches, bool ResetPasswords, bool EnableDisable, bool DeviceCommands);

/// <summary>
/// Per-branch admins. Assignments are stored here (not in the global role mapping), so a branch admin gets only the
/// "My branch" page and every action is checked against the branch: the user must be inside the branch OU, the device
/// must belong to the branch. Do not also give branch admins a global role (Helpdesk, Directory operator...): global roles
/// see the whole domain.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class BranchAdminService(JoinService join, DirectoryService directory, AgentRegistry agents)
{
    private readonly string _file = JsonFile.PathOf("platform", "branch-admins.json");
    private readonly Lock _gate = new();

    public IReadOnlyList<BranchAdmin> List() => JsonFile.Load<List<BranchAdmin>>(_file) ?? [];

    public BranchAdmin Save(Guid? id, BranchAdminRequest req)
    {
        var principal = (req.Principal ?? "").Trim();
        if (principal.Length is 0 or > 256 || principal.Any(char.IsControl)) throw new ArgumentException("Enter an account or group, e.g. CONTOSO\\Branch-Alex-Admins.");
        var known = join.Branches().Select(b => b.Id).ToHashSet();
        var branches = (req.Branches ?? []).Distinct().ToList();
        if (branches.Count == 0) throw new ArgumentException("Choose at least one branch.");
        if (branches.Any(b => !known.Contains(b))) throw new ArgumentException("Unknown branch.");
        lock (_gate)
        {
            var list = List().ToList();
            var old = id is { } x ? list.FirstOrDefault(a => a.Id == x) ?? throw new KeyNotFoundException("Assignment not found.") : null;
            var a = new BranchAdmin(old?.Id ?? Guid.NewGuid(), principal, branches, req.ResetPasswords, req.EnableDisable, req.DeviceCommands);
            if (old is not null) list[list.IndexOf(old)] = a; else list.Add(a);
            JsonFile.Save(_file, list);
            return a;
        }
    }

    public bool Delete(Guid id)
    {
        lock (_gate)
        {
            var list = List().ToList();
            if (list.RemoveAll(a => a.Id == id) == 0) return false;
            JsonFile.Save(_file, list);
            return true;
        }
    }

    /// <summary>Assignments that apply to this signed-in user (own account or one of their groups).</summary>
    public IReadOnlyList<BranchAdmin> For(ClaimsPrincipal user) => List().Where(a => IsMember(user, a.Principal)).ToList();

    public static bool IsMember(ClaimsPrincipal principal, string accountOrGroup)
    {
        if (string.Equals(principal.Identity?.Name, accountOrGroup, StringComparison.OrdinalIgnoreCase)) return true;
        if (principal is WindowsPrincipal wp)
        {
            try { return wp.IsInRole(accountOrGroup); }
            catch (SystemException) { return false; }
        }
        return principal.IsInRole(accountOrGroup);
    }

    /// <summary>"CN=Ali,OU=Users,OU=Alex,DC=contoso,DC=local" is inside "OU=Alex,DC=contoso,DC=local".</summary>
    public static bool InOu(string? dn, string? ouDn) =>
        dn is { Length: > 0 } && ouDn is { Length: > 0 } && dn.Length > ouDn.Length
        && dn.EndsWith("," + ouDn, StringComparison.OrdinalIgnoreCase);

    /// <summary>Effective permissions: the union of all of the user's assignments.</summary>
    public static (HashSet<Guid> Branches, bool Reset, bool Enable, bool Devices) Merge(IReadOnlyList<BranchAdmin> assignments) =>
        (assignments.SelectMany(a => a.Branches).ToHashSet(), assignments.Any(a => a.ResetPasswords), assignments.Any(a => a.EnableDisable), assignments.Any(a => a.DeviceCommands));

    public async Task<MyBranches> MineAsync(ClaimsPrincipal user, CancellationToken ct)
    {
        var (ids, reset, enable, devices) = Merge(For(user));
        if (ids.Count == 0) throw new UnauthorizedAccessException("You are not a branch admin.");
        var health = join.Health().ToDictionary(h => h.BranchId);
        var summaries = agents.List().ToDictionary(a => a.MachineName, StringComparer.OrdinalIgnoreCase);
        var result = new List<ScopedBranch>();
        foreach (var b in join.Branches().Where(b => ids.Contains(b.Id)))
        {
            IReadOnlyList<ScopedUser> users = [];
            string? error = null;
            if (b.OuDn is { Length: > 0 })
            {
                try
                {
                    users = (await directory.GetUsersAsync(b.OuDn, ct))
                        .Select(u => new ScopedUser(u.SamAccountName, u.DisplayName, u.Enabled, u.LockedOut, u.PasswordExpired, u.LastLogon, u.Title)).ToList();
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { error = ex.Message; }
            }
            else error = "This branch has no OU; set one in Branches so its users can be managed here.";
            var machines = health.TryGetValue(b.Id, out var h) ? h.Machines : [];
            var devs = machines.Select(m => summaries.GetValueOrDefault(m)).OfType<AgentSummary>()
                .Select(a => new ScopedDevice(a.Id, a.MachineName, a.Online, a.LastSeenUtc, a.LastIp, a.Os, a.LoggedOnUsers, a.WorstDiskPercent,
                    a.Defender?.RealTimeProtection, a.RebootPending)).ToList();
            result.Add(new ScopedBranch(b.Id, b.Name, b.OuDn, b.Connection, users, devs, error));
        }
        return new MyBranches(result, reset, enable, devices);
    }

    /// <summary>Checks that <paramref name="sam"/> is inside one of the user's branch OUs; returns the branch name.</summary>
    public async Task<string> AuthorizeUserAsync(ClaimsPrincipal actor, string sam, string permission, CancellationToken ct)
    {
        var (ids, reset, enable, _) = Merge(For(actor));
        if (permission == "reset" && !reset || permission == "enable" && !enable)
            throw new UnauthorizedAccessException("Your branch role does not allow this action.");
        var target = await directory.GetUserAsync(sam, ct);
        var branch = join.Branches().FirstOrDefault(b => ids.Contains(b.Id) && InOu(target.DistinguishedName, b.OuDn))
                     ?? throw new UnauthorizedAccessException("This user is not in your branch.");
        if (target.MemberOf.Any(g => g.StartsWith("CN=Domain Admins,", StringComparison.OrdinalIgnoreCase) || g.StartsWith("CN=Enterprise Admins,", StringComparison.OrdinalIgnoreCase)
                                     || g.StartsWith("CN=Administrators,", StringComparison.OrdinalIgnoreCase)))
            throw new UnauthorizedAccessException("Administrator accounts cannot be managed by branch admins.");
        return branch.Name;
    }

    public string AuthorizeDevice(ClaimsPrincipal actor, Guid agentId)
    {
        var (ids, _, _, devices) = Merge(For(actor));
        if (!devices) throw new UnauthorizedAccessException("Your branch role does not allow device commands.");
        var agent = agents.List().FirstOrDefault(a => a.Id == agentId) ?? throw new KeyNotFoundException("Device not found.");
        var h = join.Health().FirstOrDefault(x => ids.Contains(x.BranchId) && x.Machines.Contains(agent.MachineName, StringComparer.OrdinalIgnoreCase))
                ?? throw new UnauthorizedAccessException("This device is not in your branch.");
        return h.Name;
    }

    /// <summary>Device commands a branch admin may send (no shutdown, no scans that slow down the whole branch).</summary>
    public static readonly IReadOnlySet<string> AllowedCommands = new HashSet<string>
        { AgentCommandTypes.Restart, AgentCommandTypes.Message, AgentCommandTypes.GpUpdate, AgentCommandTypes.DefenderQuickScan, AgentCommandTypes.DefenderUpdate, AgentCommandTypes.TimeResync };
}
