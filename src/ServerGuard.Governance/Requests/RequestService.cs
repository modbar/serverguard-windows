using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Governance.Approvals;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;
using ServerGuard.Software;

namespace ServerGuard.Governance.Requests;

public static class RequestKinds
{
    public const string Group = "group", Software = "software", Other = "other";
    public static readonly IReadOnlySet<string> All = new HashSet<string> { Group, Software, Other };
}

public static class RequestApprovals
{
    public const string Manager = "manager", It = "it", ManagerThenIt = "manager+it", None = "none";
    public static readonly IReadOnlySet<string> All = new HashSet<string> { Manager, It, ManagerThenIt, None };
}

public static class RequestStatus
{
    public const string PendingManager = "pending-manager", PendingIt = "pending-it", Done = "done", Approved = "approved",
        Rejected = "rejected", Failed = "failed", Cancelled = "cancelled";
}

/// <summary>Something employees can ask for in the portal: access to a folder or app (= an AD group), a program, or anything else.</summary>
public sealed record RequestItem(
    Guid Id, string Kind, string Name, string? Description, string? GroupDn, Guid? PackageId, string Approval, bool Enabled = true, string? Category = null);

public sealed record NewRequestItem(string Kind, string Name, string? Description, string? GroupDn, Guid? PackageId, string Approval, bool Enabled = true, string? Category = null);

public sealed record RequestStep(string By, DateTimeOffset At, string Action, string? Note);

public sealed record EmployeeRequest(
    Guid Id, int Number, string User, string? DisplayName, Guid? ItemId, string Kind, string Title, string? Details, string? Computer,
    string Status, string? Manager, DateTimeOffset CreatedUtc, IReadOnlyList<RequestStep> Steps, string? Result = null);

public sealed record NewEmployeeRequest(Guid? ItemId, string? Title, string? Details, string? Computer);

public sealed record RequestDecision(bool Approve, string? Note);

/// <summary>
/// Employee request portal: an employee asks for something from the catalog, their manager (from AD) and/or IT approve,
/// and ServerGuard carries it out: adds the AD group, or assigns the program to the employee's computer in the Software
/// Center. "Other" requests become a task for IT.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class RequestService(
    IPowerShellExecutor ps, DirectoryService directory, SoftwareCatalog software, AgentRegistry agents, AlertService alerts,
    TimeProvider clock, ILogger<RequestService> logger)
{
    private sealed class State
    {
        public List<RequestItem> Items { get; set; } = [];
        public List<EmployeeRequest> Requests { get; set; } = [];
        public int Next { get; set; } = 1;
    }

    private readonly string _file = JsonFile.PathOf("governance", "requests.json");
    private readonly SemaphoreSlim _gate = new(1, 1);
    private State Load() => JsonFile.Load<State>(_file) ?? new State();
    private void Save(State s)
    {
        s.Requests = [.. s.Requests.OrderByDescending(r => r.CreatedUtc).Take(5000)];
        JsonFile.Save(_file, s);
    }

    public IReadOnlyList<RequestItem> Items() => Load().Items;
    public IReadOnlyList<EmployeeRequest> All() => Load().Requests;

    public static RequestItem ValidateItem(Guid id, NewRequestItem n, IReadOnlyCollection<Guid> packageIds)
    {
        if (!RequestKinds.All.Contains(n.Kind)) throw new ArgumentException("Kind must be group, software or other.");
        if (!RequestApprovals.All.Contains(n.Approval)) throw new ArgumentException("Approval must be manager, it, manager+it or none.");
        var name = n.Name?.Trim() ?? "";
        if (name.Length is < 2 or > 120) throw new ArgumentException("Write a name (2 to 120 characters).");
        string? group = null;
        Guid? package = null;
        if (n.Kind == RequestKinds.Group)
        {
            group = DirectoryValidation.DistinguishedName(n.GroupDn);
            if (n.Approval == RequestApprovals.None) throw new ArgumentException("Access to a group needs at least one approval.");
        }
        if (n.Kind == RequestKinds.Software)
        {
            package = n.PackageId is { } p && packageIds.Contains(p) ? p : throw new ArgumentException("Choose a program from the Software Center.");
        }
        return new RequestItem(id, n.Kind, name, n.Description?.Trim() is { Length: > 0 } d ? d[..Math.Min(d.Length, 500)] : null, group, package, n.Approval, n.Enabled,
            n.Category?.Trim() is { Length: > 0 } c ? c[..Math.Min(c.Length, 60)] : null);
    }

    public async Task<RequestItem> SaveItemAsync(Guid? id, NewRequestItem n, CancellationToken ct)
    {
        var item = ValidateItem(id ?? Guid.NewGuid(), n, [.. software.Packages().Select(p => p.Id)]);
        await _gate.WaitAsync(ct);
        try
        {
            var st = Load();
            var i = st.Items.FindIndex(x => x.Id == item.Id);
            if (id is not null && i < 0) throw new KeyNotFoundException("Item not found.");
            if (i >= 0) st.Items[i] = item; else st.Items.Add(item);
            Save(st);
            return item;
        }
        finally { _gate.Release(); }
    }

    public async Task<bool> DeleteItemAsync(Guid id, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var st = Load();
            if (st.Items.RemoveAll(x => x.Id == id) == 0) return false;
            Save(st);
            return true;
        }
        finally { _gate.Release(); }
    }

    /// <summary>The user's manager (sAMAccountName) and display name from AD; nulls when unknown.</summary>
    private async Task<(string? Manager, string? Display)> PersonAsync(string sam, CancellationToken ct)
    {
        try
        {
            var r = await ps.InvokeAsync(PsCommand.Of("Get-ADUser").FromModule("ActiveDirectory").With("Identity", sam).With("Properties", new[] { "manager", "displayName" }), ct);
            var o = r.Success ? r.Objects.FirstOrDefault() : null;
            if (o is null) return (null, null);
            string? manager = null;
            if (o.Str("manager") is { Length: > 0 } dn)
            {
                var m = await ps.InvokeAsync(PsCommand.Of("Get-ADUser").FromModule("ActiveDirectory").With("Identity", dn), ct);
                manager = m.Success ? m.Objects.FirstOrDefault()?.Str("SamAccountName") : null;
            }
            return (manager, o.Str("displayName"));
        }
        catch (PowerShellExecutionException) { return (null, null); }
    }

    /// <summary>Computers the user is signed in to now (agent reports), for "install on my PC".</summary>
    public IReadOnlyList<string> ComputersOf(string user)
    {
        var bare = ApprovalService.Bare(user);
        return [.. agents.List().Where(a => agents.Get(a.Id)?.Last?.LoggedOnUsers.Any(u => ApprovalService.SameUser(u, bare)) == true)
            .Select(a => a.MachineName).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>The first status of a new request (pure, unit-tested).</summary>
    public static string FirstStatus(string approval, string? manager) => approval switch
    {
        RequestApprovals.None => RequestStatus.Approved,
        RequestApprovals.It => RequestStatus.PendingIt,
        // No manager in AD: IT decides instead.
        _ => manager is null ? RequestStatus.PendingIt : RequestStatus.PendingManager,
    };

    /// <summary>The status after an approval at the current step (pure, unit-tested).</summary>
    public static string NextStatus(string current, string approval) =>
        current == RequestStatus.PendingManager && approval == RequestApprovals.ManagerThenIt ? RequestStatus.PendingIt : RequestStatus.Approved;

    public async Task<EmployeeRequest> CreateAsync(NewEmployeeRequest n, string user, CancellationToken ct)
    {
        var sam = ApprovalService.Bare(user);
        var st = Load();
        RequestItem? item = null;
        if (n.ItemId is { } iid) item = st.Items.FirstOrDefault(x => x.Id == iid && x.Enabled) ?? throw new KeyNotFoundException("This item is no longer offered.");
        var kind = item?.Kind ?? RequestKinds.Other;
        var title = item?.Name ?? n.Title?.Trim() ?? "";
        if (title.Length is < 3 or > 150) throw new ArgumentException("Write what you need (a short title).");
        var details = n.Details?.Trim() is { Length: > 0 } d ? d[..Math.Min(d.Length, 2000)] : null;
        string? computer = null;
        if (kind == RequestKinds.Software)
        {
            computer = DirectoryValidation.ComputerName(n.Computer);
        }
        if (st.Requests.Any(r => r.ItemId is not null && r.ItemId == item?.Id && ApprovalService.SameUser(r.User, sam)
                                 && r.Status is RequestStatus.PendingIt or RequestStatus.PendingManager && r.Computer == computer))
            throw new InvalidOperationException("You already have the same request waiting for approval.");

        var (manager, display) = await PersonAsync(sam, ct);
        var approval = item?.Approval ?? RequestApprovals.It;
        if (manager is not null && ApprovalService.SameUser(manager, sam)) manager = null;
        var status = FirstStatus(approval, manager);

        await _gate.WaitAsync(ct);
        EmployeeRequest req;
        try
        {
            st = Load();
            req = new EmployeeRequest(Guid.NewGuid(), st.Next++, sam, display, item?.Id, kind, title, details, computer, status,
                approval is RequestApprovals.Manager or RequestApprovals.ManagerThenIt ? manager : null, clock.GetUtcNow(),
                [new RequestStep(sam, clock.GetUtcNow(), "created", details)]);
            st.Requests.Add(req);
            Save(st);
        }
        finally { _gate.Release(); }
        if (status == RequestStatus.Approved) req = await ExecuteAsync(req.Id, "auto", ct);
        else if (status == RequestStatus.PendingIt) alerts.Raise($"request:{req.Id}", Severity.Info, "requests", $"Request #{req.Number} from {sam}: {title}", details);
        return req;
    }

    /// <summary>Who may decide the request now: its manager at the manager step; IT (directory operators) at the IT step.</summary>
    public static bool CanDecide(EmployeeRequest r, string user, bool isIt) => r.Status switch
    {
        RequestStatus.PendingManager => r.Manager is not null && ApprovalService.SameUser(r.Manager, user) || isIt,
        RequestStatus.PendingIt => isIt && !ApprovalService.SameUser(r.User, user),
        _ => false,
    };

    public async Task<EmployeeRequest> DecideAsync(Guid id, RequestDecision d, string user, bool isIt, CancellationToken ct)
    {
        var r = All().FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Request not found.");
        if (!CanDecide(r, user, isIt)) throw new UnauthorizedAccessException("You cannot decide this request.");
        if (ApprovalService.SameUser(r.User, user) && !isIt) throw new UnauthorizedAccessException("You cannot approve your own request.");
        var item = r.ItemId is { } iid ? Items().FirstOrDefault(x => x.Id == iid) : null;
        var who = ApprovalService.Bare(user);
        if (!d.Approve)
        {
            alerts.Resolve($"request:{id}");
            return await UpdateAsync(id, x => x with { Status = RequestStatus.Rejected, Steps = [.. x.Steps, new RequestStep(who, clock.GetUtcNow(), "rejected", d.Note)] }, ct);
        }
        var next = NextStatus(r.Status, item?.Approval ?? RequestApprovals.It);
        var updated = await UpdateAsync(id, x => x with { Status = next, Steps = [.. x.Steps, new RequestStep(who, clock.GetUtcNow(), "approved", d.Note)] }, ct);
        if (next == RequestStatus.PendingIt)
        {
            alerts.Raise($"request:{id}", Severity.Info, "requests", $"Request #{r.Number} from {r.User}: {r.Title}", "Approved by the manager; waiting for IT.");
            return updated;
        }
        alerts.Resolve($"request:{id}");
        return await ExecuteAsync(id, who, ct);
    }

    /// <summary>Carries out an approved request. "Other" requests stay approved until IT marks them done.</summary>
    private async Task<EmployeeRequest> ExecuteAsync(Guid id, string by, CancellationToken ct)
    {
        var r = All().First(x => x.Id == id);
        var item = r.ItemId is { } iid ? Items().FirstOrDefault(x => x.Id == iid) : null;
        try
        {
            string? result = null;
            switch (r.Kind)
            {
                case RequestKinds.Group when item?.GroupDn is { } g:
                    await directory.AddGroupMembersAsync(g, [r.User], ct);
                    result = $"Added to {g}. Takes effect at the next sign-in.";
                    break;
                case RequestKinds.Software when item?.PackageId is { } p && r.Computer is { } pc:
                    try { software.Assign(new NewAssignment(p, AssignmentTargets.Computers, pc, $"Request #{r.Number} ({r.User})"), $"request #{r.Number}"); }
                    catch (ArgumentException ex) when (ex.Message.Contains("already assigned", StringComparison.OrdinalIgnoreCase)) { }
                    result = $"Assigned to {pc}: installs within a few minutes while the PC is on.";
                    break;
                default:
                    return r;
            }
            return await UpdateAsync(id, x => x with { Status = RequestStatus.Done, Result = result, Steps = [.. x.Steps, new RequestStep(by, clock.GetUtcNow(), "done", result)] }, ct);
        }
        catch (Exception ex) when (ex is PowerShellExecutionException or DirectoryValidationException or ArgumentException or KeyNotFoundException)
        {
            logger.LogWarning(ex, "Request #{Number} failed", r.Number);
            alerts.Raise($"request-failed:{id}", Severity.Warning, "requests", $"Request #{r.Number} could not be carried out", ex.Message);
            return await UpdateAsync(id, x => x with { Status = RequestStatus.Failed, Result = ex.Message, Steps = [.. x.Steps, new RequestStep(by, clock.GetUtcNow(), "failed", ex.Message)] }, ct);
        }
    }

    /// <summary>IT closes an approved "other" request, or retries a failed one.</summary>
    public async Task<EmployeeRequest> CompleteAsync(Guid id, string by, string? note, CancellationToken ct)
    {
        var r = All().FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Request not found.");
        if (r.Status == RequestStatus.Failed) return await ExecuteAsync(id, ApprovalService.Bare(by), ct);
        if (r.Status != RequestStatus.Approved) throw new InvalidOperationException($"This request is {r.Status}.");
        return await UpdateAsync(id, x => x with { Status = RequestStatus.Done, Result = note, Steps = [.. x.Steps, new RequestStep(ApprovalService.Bare(by), clock.GetUtcNow(), "done", note)] }, ct);
    }

    public async Task<EmployeeRequest> CancelAsync(Guid id, string user, CancellationToken ct)
    {
        var r = All().FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Request not found.");
        if (!ApprovalService.SameUser(r.User, user)) throw new UnauthorizedAccessException("Only the requester can cancel.");
        if (r.Status is not (RequestStatus.PendingIt or RequestStatus.PendingManager)) throw new InvalidOperationException($"This request is already {r.Status}.");
        alerts.Resolve($"request:{id}");
        return await UpdateAsync(id, x => x with { Status = RequestStatus.Cancelled, Steps = [.. x.Steps, new RequestStep(r.User, clock.GetUtcNow(), "cancelled", null)] }, ct);
    }

    private async Task<EmployeeRequest> UpdateAsync(Guid id, Func<EmployeeRequest, EmployeeRequest> change, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var st = Load();
            var i = st.Requests.FindIndex(x => x.Id == id);
            if (i < 0) throw new KeyNotFoundException("Request not found.");
            st.Requests[i] = change(st.Requests[i]);
            Save(st);
            return st.Requests[i];
        }
        finally { _gate.Release(); }
    }
}
