namespace ServerGuard.Core.Activity;

/// <summary>Kinds of user activity collected (agent: web, download, file-open, file-change; server: share, dns).</summary>
public static class ActivityKinds
{
    public const string Web = "web";
    public const string Download = "download";
    public const string FileOpen = "file-open";
    public const string FileChange = "file-change";
    public const string Share = "share";
    public const string Dns = "dns";

    public static readonly IReadOnlySet<string> All = new HashSet<string> { Web, Download, FileOpen, FileChange, Share, Dns };
}

/// <summary>
/// One activity record. <see cref="Target"/> is the URL or file path; <see cref="Detail"/> holds the page title,
/// the download source URL, the change type ("created", "modified", ...) or the share access ("read", "write", "delete").
/// </summary>
public sealed record ActivityEvent(
    DateTimeOffset At, string Kind, string? User, string Target, string? Detail = null, string? Source = null, long? Size = null,
    string? Machine = null, string? Ip = null);

/// <summary>What the server tells each agent to collect (sent in every report response; all off = collect nothing).</summary>
public sealed record ActivityPolicy(bool Web, bool Downloads, bool RecentFiles, bool FolderChanges)
{
    public static readonly ActivityPolicy Off = new(false, false, false, false);
    public bool Any => Web || Downloads || RecentFiles || FolderChanges;
}

public sealed class ActivitySettings
{
    /// <summary>Master switch: nothing is collected until an administrator turns it on.</summary>
    public bool Enabled { get; set; }
    public bool Web { get; set; } = true;
    public bool Downloads { get; set; } = true;
    public bool RecentFiles { get; set; } = true;
    public bool FolderChanges { get; set; } = true;
    public bool Dns { get; set; } = true;
    public bool ShareAccess { get; set; } = true;
    public int RetentionDays { get; set; } = 30;

    public ActivityPolicy AgentPolicy() => Enabled ? new ActivityPolicy(Web, Downloads, RecentFiles, FolderChanges) : ActivityPolicy.Off;
}

public sealed record ActivityQuery(
    DateTimeOffset From, DateTimeOffset To, string? Kind = null, string? Machine = null, string? User = null, string? Text = null, int Limit = 500);
