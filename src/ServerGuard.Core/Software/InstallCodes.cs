using System.Security.Cryptography;
using System.Text;
using ServerGuard.Core.Security;

namespace ServerGuard.Core.Software;

/// <summary>What kind of computer a technician install code is for: it decides who may get one.</summary>
public enum InstallDeviceKind { Workstation, Server, DomainController }

/// <summary>
/// Technician install codes: a technician at a PC gets a one-time code (Telegram or the web), types it in the agent's
/// "Install with ServerGuard" window, and the agent runs that one file elevated. Pure rules, unit-tested.
/// </summary>
public static class InstallRules
{
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan PinLifetime = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan BlockTime = TimeSpan.FromMinutes(15);
    public const int MaxWrong = 5;

    /// <summary>Wrong override PINs before that PIN is void.</summary>
    public const int MaxWrongPin = 3;

    /// <summary>Override PINs one install code can ask for.</summary>
    public const int MaxPinsPerCode = 3;
    public const int MaxCodesPerHour = 10;

    private static readonly string[] WorkstationRoles = [Roles.SuperAdmin, Roles.Helpdesk, Roles.DirectoryOperator];
    private static readonly string[] ServerRoles = [Roles.SuperAdmin];

    /// <summary>
    /// Client Windows is a workstation; anything else (or an unknown OS) is a server; a server named in the DC list is a DC.
    /// When the DC list could not be read (null), every server counts as a DC.
    /// </summary>
    public static InstallDeviceKind Classify(string? os, string machineName, IReadOnlyList<string>? dcHostNames)
    {
        if (os is { Length: > 0 } && !os.Contains("Server", StringComparison.OrdinalIgnoreCase)) return InstallDeviceKind.Workstation;
        if (dcHostNames is null) return InstallDeviceKind.DomainController;
        var shortName = machineName.Split('.')[0];
        return dcHostNames.Any(h => h.Split('.')[0].Equals(shortName, StringComparison.OrdinalIgnoreCase))
            ? InstallDeviceKind.DomainController : InstallDeviceKind.Server;
    }

    public static bool MayIssue(IEnumerable<string> roles, InstallDeviceKind kind)
    {
        var allowed = kind switch
        {
            InstallDeviceKind.Workstation => WorkstationRoles,
            InstallDeviceKind.Server => ServerRoles,
            _ => [],
        };
        return roles.Any(r => allowed.Contains(r, StringComparer.OrdinalIgnoreCase));
    }

    public static bool MayOverride(IEnumerable<string> roles) => roles.Contains(Roles.SuperAdmin, StringComparer.OrdinalIgnoreCase);

    public static string NewCode() => RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");

    public static string Digits(string code) => new([.. code.Where(char.IsAsciiDigit)]);

    public static string Hash(Guid agentId, string code) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{agentId:N}:{Digits(code)}")));

    public static string Display(string code) => code.Length == 6 ? $"{code[..3]} {code[3..]}" : code;
}

public static class InstallReasons
{
    public const string Wrong = "wrong";
    public const string Expired = "expired";
    public const string Blocked = "blocked";
    public const string NotAllowed = "notAllowedOnThisDevice";
    public const string OverrideNeeded = "overrideNeeded";
    public const string OverrideNotAllowed = "overrideNotAllowed";
    public const string BadPin = "badPin";
    public const string Unreachable = "unreachable";
    public const string NoTelegram = "noTelegram";

    public static readonly IReadOnlyList<string> All = [Wrong, Expired, Blocked, NotAllowed, OverrideNeeded, OverrideNotAllowed, BadPin, Unreachable, NoTelegram];
}

public static class ScanOutcomes
{
    public const string Clean = "clean";
    public const string Unavailable = "unavailable";
    public const string Detected = "detected";
}

public sealed record InstallRedeemRequest(string Code, string FileName, string Sha256, string? Signer, long SizeBytes, string Scan, string? Threat, string? OverridePin);
public sealed record InstallRedeemResponse(bool Ok, string? Reason, string? IssuedTo);
public sealed record InstallRevokeRequest(string Code);
public sealed record InstallOverrideRequest(string Code, string FileName, string Sha256, string Threat);
public sealed record InstallOverrideResponse(bool Ok, string? Reason);
public sealed record InstallResultReport(string Code, string FileName, string Sha256, int? ExitCode, string Outcome);
public sealed record InstallCodeIssued(string Machine, string Code, DateTimeOffset ExpiresUtc);

/// <summary>The install-code side the Telegram bot calls for "/install device" (implemented by the install code service).</summary>
public interface IInstallCodeChat
{
    Task<string> ChatReplyAsync(string user, IReadOnlyList<string> roles, string deviceText, CancellationToken ct);
}

/// <summary>Messages to people through their linked chat account (implemented by the chat approvals service).</summary>
public interface IChatMessenger
{
    Task<bool> MessageUserAsync(string user, string text, CancellationToken ct);
    Task<int> MessageRoleAsync(string role, string text, string? exceptUser, CancellationToken ct);
}
