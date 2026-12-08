using System.Net;
using System.Text.RegularExpressions;
using ServerGuard.Core.Directory;
using ServerGuard.Governance.Approvals;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Governance.Requests;

public static class TicketStatus
{
    public const string Open = "open", InProgress = "in-progress", Waiting = "waiting", Resolved = "resolved", Closed = "closed";
    public static readonly IReadOnlySet<string> All = new HashSet<string> { Open, InProgress, Waiting, Resolved, Closed };
    public static bool IsOpen(string s) => s is Open or InProgress or Waiting;
}

public static class TicketPriority
{
    public const string Low = "low", Normal = "normal", High = "high", Urgent = "urgent";
    public static readonly IReadOnlySet<string> All = new HashSet<string> { Low, Normal, High, Urgent };
}

public sealed record TicketComment(string By, DateTimeOffset At, string Text, bool Internal);

/// <summary>A status the ticket entered, and when (the SLA clock pauses while it waits on the employee).</summary>
public sealed record TicketStatusChange(DateTimeOffset At, string Status, string By);

/// <summary>What the employee's PC looked like when the ticket was opened (from its agent).</summary>
public sealed record DeviceSnapshot(
    string Machine, string? Os, IReadOnlyList<string> Ips, double Cpu, double MemoryPercent, IReadOnlyList<string> Disks,
    bool RebootPending, string? Defender, DateTimeOffset? LastSeen, DateTimeOffset? Boot);

public sealed record Ticket(
    Guid Id, int Number, string User, string? Computer, string Subject, string Description, string Category, string Priority, string Status,
    DateTimeOffset CreatedUtc, DateTimeOffset UpdatedUtc, IReadOnlyList<TicketComment> Comments,
    string? AssignedTo = null, bool HasScreenshot = false, DeviceSnapshot? Device = null, DateTimeOffset? ResolvedUtc = null,
    DateTimeOffset? FirstResponseUtc = null, IReadOnlyList<TicketStatusChange>? History = null)
{
    /// <summary>Status changes, oldest first; tickets from before the history existed get one from their dates.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<TicketStatusChange> Timeline => History is { Count: > 0 } h ? h
        : ResolvedUtc is { } r && !TicketStatus.IsOpen(Status) ? [new(CreatedUtc, TicketStatus.Open, User), new(r, Status, AssignedTo ?? "?")]
        : [new(CreatedUtc, Status == TicketStatus.Waiting ? TicketStatus.Open : Status, User)];
}

public sealed record NewTicket(string Subject, string Description, string? Category, string? Priority, string? Computer, string? Screenshot);

public sealed record TicketUpdate(string? Status, string? Priority, string? AssignedTo, string? Comment, bool Internal = false);

/// <summary>
/// Helpdesk tickets tied to the user and their computer. The employee opens one from the portal ("Help me"), optionally
/// with a screenshot; the PC's current state is attached from its agent. IT answers, assigns, and can connect with RDP,
/// Remote Assistance or Quick Assist.
/// </summary>
public sealed partial class HelpdeskService(AgentRegistry agents, AlertService alerts, TimeProvider clock)
{
    public const int MaxScreenshotBytes = 3 * 1024 * 1024;
    public static readonly IReadOnlyList<string> Categories = ["hardware", "software", "network", "printer", "email", "account", "other"];

    private sealed class State
    {
        public List<Ticket> Tickets { get; set; } = [];
        public int Next { get; set; } = 1;
    }

    private readonly string _file = JsonFile.PathOf("governance", "tickets.json");
    private static string ShotPath(Guid id) => JsonFile.PathOf("governance", "screenshots", $"{id:N}.bin");
    private readonly Lock _gate = new();
    private State Load() => JsonFile.Load<State>(_file) ?? new State();

    public IReadOnlyList<Ticket> All() => Load().Tickets.OrderByDescending(t => t.UpdatedUtc).ToList();
    public Ticket Get(Guid id) => Load().Tickets.FirstOrDefault(t => t.Id == id) ?? throw new KeyNotFoundException("Ticket not found.");

    /// <summary>Data URL "data:image/png;base64,..." / jpeg → bytes + content type; anything else is refused.</summary>
    public static (byte[] Bytes, string Type)? ParseScreenshot(string? dataUrl)
    {
        if (string.IsNullOrEmpty(dataUrl)) return null;
        var m = DataUrl().Match(dataUrl);
        if (!m.Success) throw new ArgumentException("The screenshot must be a PNG or JPEG image.");
        byte[] bytes;
        try { bytes = Convert.FromBase64String(m.Groups[2].Value); }
        catch (FormatException) { throw new ArgumentException("The screenshot is damaged."); }
        if (bytes.Length > MaxScreenshotBytes) throw new ArgumentException("The screenshot is too large (3 MB max).");
        var png = bytes.Length > 8 && bytes[0] == 0x89 && bytes[1] == 0x50;
        var jpg = bytes.Length > 3 && bytes[0] == 0xFF && bytes[1] == 0xD8;
        if (!png && !jpg) throw new ArgumentException("The screenshot must be a PNG or JPEG image.");
        return (bytes, png ? "image/png" : "image/jpeg");
    }

    [GeneratedRegex(@"^data:image/(png|jpeg);base64,([A-Za-z0-9+/=]+)$")]
    private static partial Regex DataUrl();

    /// <summary>The computer the request came from: matched by its IP among the agents, else one the user is signed in to.</summary>
    public string? GuessComputer(string user, IPAddress? ip)
    {
        var list = agents.List();
        if (ip is not null)
        {
            var s = (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
            var byIp = list.Where(a => agents.Get(a.Id) is { } r && (r.LastIp == s || r.Last?.IpAddresses.Contains(s) == true)).ToList();
            if (byIp.Count == 1) return byIp[0].MachineName;
        }
        var byUser = list.Where(a => agents.Get(a.Id)?.Last?.LoggedOnUsers.Any(u => ApprovalService.SameUser(u, user)) == true).ToList();
        return byUser.Count == 1 ? byUser[0].MachineName : null;
    }

    public DeviceSnapshot? Snapshot(string? machine)
    {
        if (machine is null) return null;
        var s = agents.List().FirstOrDefault(a => a.MachineName.Equals(machine, StringComparison.OrdinalIgnoreCase));
        var r = s is null ? null : agents.Get(s.Id);
        if (r?.Last is not { } l) return null;
        var mem = l.MemoryTotalBytes > 0 ? Math.Round(100.0 * l.MemoryUsedBytes / l.MemoryTotalBytes, 1) : 0;
        var disks = l.Disks.Select(d => $"{d.Name} {(d.TotalBytes > 0 ? Math.Round(100.0 * d.FreeBytes / d.TotalBytes) : 0)}% free").ToList();
        var defender = l.Defender is { } d ? (d.RealTimeProtection ? "on" : "real-time protection OFF") : null;
        return new DeviceSnapshot(r.MachineName, l.Os, l.IpAddresses, Math.Round(l.CpuPercent, 1), mem, disks, l.RebootPending, defender, r.LastSeenUtc, l.BootTimeUtc);
    }

    public Ticket Create(NewTicket n, string user, IPAddress? ip)
    {
        var subject = n.Subject?.Trim() ?? "";
        if (subject.Length is < 3 or > 150) throw new ArgumentException("Write a short subject (3 to 150 characters).");
        var description = n.Description?.Trim() ?? "";
        if (description.Length is < 3 or > 4000) throw new ArgumentException("Describe the problem (up to 4000 characters).");
        var category = Categories.Contains(n.Category) ? n.Category! : "other";
        var priority = TicketPriority.All.Contains(n.Priority ?? "") ? n.Priority! : TicketPriority.Normal;
        var shot = ParseScreenshot(n.Screenshot);
        var sam = ApprovalService.Bare(user);
        var computer = !string.IsNullOrWhiteSpace(n.Computer) ? DirectoryValidation.ComputerName(n.Computer) : GuessComputer(sam, ip);
        var now = clock.GetUtcNow();
        Ticket t;
        lock (_gate)
        {
            var st = Load();
            t = new Ticket(Guid.NewGuid(), st.Next++, sam, computer, subject, description, category, priority, TicketStatus.Open, now, now, [],
                HasScreenshot: shot is not null, Device: Snapshot(computer), History: [new(now, TicketStatus.Open, sam)]);
            st.Tickets.Add(t);
            JsonFile.Save(_file, st);
        }
        if (shot is { } s)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(ShotPath(t.Id))!);
            File.WriteAllBytes(ShotPath(t.Id), [.. System.Text.Encoding.ASCII.GetBytes(s.Type.PadRight(16)), .. s.Bytes]);
        }
        alerts.Raise($"ticket:{t.Id}", priority is TicketPriority.High or TicketPriority.Urgent ? Severity.Warning : Severity.Info, "helpdesk",
            $"Ticket #{t.Number} from {sam}{(computer is null ? "" : $" ({computer})")}: {subject}", description.Length > 300 ? description[..300] + "…" : description);
        return t;
    }

    public (byte[] Bytes, string Type)? Screenshot(Guid id)
    {
        var p = ShotPath(id);
        if (!File.Exists(p)) return null;
        var all = File.ReadAllBytes(p);
        return (all[16..], System.Text.Encoding.ASCII.GetString(all, 0, 16).Trim());
    }

    /// <summary>IT side: status, priority, assignee, reply or internal note. Employees may only add comments and close their own ticket.</summary>
    public Ticket Update(Guid id, TicketUpdate u, string by, bool isIt)
    {
        lock (_gate)
        {
            var st = Load();
            var i = st.Tickets.FindIndex(t => t.Id == id);
            if (i < 0) throw new KeyNotFoundException("Ticket not found.");
            var t = st.Tickets[i];
            var who = ApprovalService.Bare(by);
            if (!isIt && !ApprovalService.SameUser(t.User, who)) throw new UnauthorizedAccessException("This is not your ticket.");
            if (!isIt && (u.Priority is not null || u.AssignedTo is not null || u.Internal || u.Status is not (null or TicketStatus.Closed)))
                throw new UnauthorizedAccessException("Only IT can change this.");
            if (u.Status is { } s && !TicketStatus.All.Contains(s)) throw new ArgumentException("Unknown status.");
            if (u.Priority is { } p && !TicketPriority.All.Contains(p)) throw new ArgumentException("Unknown priority.");
            var now = clock.GetUtcNow();
            var comments = t.Comments.ToList();
            if (u.Comment?.Trim() is { Length: > 0 } c) comments.Add(new TicketComment(who, now, c[..Math.Min(c.Length, 4000)], u.Internal && isIt));
            var status = u.Status ?? (!isIt && t.Status is TicketStatus.Waiting or TicketStatus.Resolved && u.Comment is { Length: > 0 } ? TicketStatus.Open : t.Status);
            var assigned = u.AssignedTo is null ? t.AssignedTo
                : u.AssignedTo.Trim() is "me" ? who
                : u.AssignedTo.Trim() is { Length: > 0 } a ? ApprovalService.Bare(a) : null;
            if (isIt && assigned is null && t.AssignedTo is null && status == TicketStatus.InProgress) assigned = who;
            // First response (SLA): IT answers the employee, or starts working on / settles the ticket. Internal notes do not count.
            var responded = isIt && ((u.Comment is { Length: > 0 } && !u.Internal) || (status != t.Status && status != TicketStatus.Open));
            var history = t.Timeline.ToList();
            if (status != t.Status) history.Add(new(now, status, who));
            t = t with
            {
                Status = status, Priority = u.Priority ?? t.Priority, AssignedTo = assigned, Comments = comments, UpdatedUtc = now,
                ResolvedUtc = TicketStatus.IsOpen(status) ? null : t.ResolvedUtc ?? now,
                FirstResponseUtc = t.FirstResponseUtc ?? (responded ? now : null), History = history,
            };
            st.Tickets[i] = t;
            JsonFile.Save(_file, st);
            if (!TicketStatus.IsOpen(status)) alerts.Resolve($"ticket:{id}");
            return t;
        }
    }

    /// <summary>For the employee: hides IT's internal notes.</summary>
    public static Ticket ForEmployee(Ticket t) => t with { Comments = [.. t.Comments.Where(c => !c.Internal)] };

    /// <summary>A .rdp file that opens a Remote Desktop session to the computer (pure, unit-tested).</summary>
    public static string RdpFile(string computer) =>
        $"full address:s:{DirectoryValidation.ComputerName(computer)}\r\nprompt for credentials:i:1\r\nadministrative session:i:0\r\nscreen mode id:i:2\r\nuse multimon:i:0\r\nredirectclipboard:i:1\r\n";
}
