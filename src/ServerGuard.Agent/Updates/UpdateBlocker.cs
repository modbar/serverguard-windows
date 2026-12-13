using System.Runtime.Versioning;
using Microsoft.Win32;
using ServerGuard.Core.GroupPolicy;
using ServerGuard.Core.Operations;

namespace ServerGuard.Agent.Updates;

/// <summary>
/// "Stop Windows Update" on this computer: checks the policy settings the Group Policy template writes, writes them itself
/// when the server asks and the policy did not reach the computer (branch PCs off the domain network, a policy not linked),
/// and returns the confirmation the agent sends to the server. Takes back only what it wrote itself (marker value).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class UpdateBlocker(Func<RegistryKey>? hklm = null)
{
    public const string MarkerKey = @"SOFTWARE\ServerGuard\Agent";
    public const string MarkerValue = "UpdateBlockApplied";

    private readonly Func<RegistryKey> _hklm = hklm ?? (() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64));

    /// <summary>Applies the server's order and returns the state to confirm; <c>Wrote</c> is true when essential settings were written.</summary>
    public (UpdateBlockState State, bool Wrote) Enforce(bool? block, DateTimeOffset now)
    {
        string? error = null;
        var wrote = false;
        try
        {
            if (block == true && Missing() is { Count: > 0 } missing)
            {
                Write(missing);
                SetMarker(true);
                wrote = !UpdateBlock.IsBlocked(missing);
                AgentLog.Write($"Windows Update stop: wrote {string.Join(", ", missing)}");
            }
            else if (block == false && HasMarker())
            {
                Remove();
                SetMarker(false);
                AgentLog.Write("Windows Update stop: removed the settings the agent had written");
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            error = ex.Message;
            AgentLog.Write($"Windows Update stop failed: {ex.Message}");
        }
        return (Check(now, error), wrote);
    }

    public UpdateBlockState Check(DateTimeOffset now, string? error = null)
    {
        var missing = Missing();
        return new UpdateBlockState(UpdateBlock.IsBlocked(missing), HasMarker(), missing, now, error);
    }

    private List<string> Missing()
    {
        using var root = _hklm();
        return UpdateBlock.Missing((key, name) =>
        {
            using var k = root.OpenSubKey(Sub(key));
            return k?.GetValue(name);
        });
    }

    private void Write(IReadOnlyCollection<string> names)
    {
        using var root = _hklm();
        foreach (var s in UpdateBlock.Settings.Where(s => names.Contains(s.ValueName)))
        {
            using var k = root.CreateSubKey(Sub(s.Key), writable: true);
            k.SetValue(s.ValueName, s.Value, s.Type == RegType.DWord ? RegistryValueKind.DWord : RegistryValueKind.String);
        }
    }

    /// <summary>Deletes only values that still hold ServerGuard's setting (a value someone changed since is left alone).</summary>
    private void Remove()
    {
        using var root = _hklm();
        var ours = UpdateBlock.Settings.Select(s => s.ValueName).Except(UpdateBlock.Missing((key, name) =>
        {
            using var k = root.OpenSubKey(Sub(key));
            return k?.GetValue(name);
        })).ToHashSet();
        foreach (var s in UpdateBlock.Settings.Where(s => ours.Contains(s.ValueName)))
        {
            using var k = root.OpenSubKey(Sub(s.Key), writable: true);
            k?.DeleteValue(s.ValueName, throwOnMissingValue: false);
        }
    }

    private bool HasMarker()
    {
        using var root = _hklm();
        using var k = root.OpenSubKey(MarkerKey);
        return k?.GetValue(MarkerValue) is 1;
    }

    private void SetMarker(bool on)
    {
        using var root = _hklm();
        using var k = root.CreateSubKey(MarkerKey, writable: true);
        if (on) k.SetValue(MarkerValue, 1, RegistryValueKind.DWord);
        else k.DeleteValue(MarkerValue, throwOnMissingValue: false);
    }

    /// <summary>"HKLM\Software\..." → "Software\..." (the settings are all machine-wide).</summary>
    public static string Sub(string key) =>
        key.StartsWith(@"HKLM\", StringComparison.OrdinalIgnoreCase) ? key[5..] : throw new ArgumentException($"Not an HKLM key: {key}");

    /// <summary>Whether the confirmation must be sent now: it changed, or the last one is older than <paramref name="every"/>.</summary>
    public static bool ShouldSend(UpdateBlockState now, UpdateBlockState? sent, TimeSpan every) =>
        sent is null || now.Blocked != sent.Blocked || now.AppliedByAgent != sent.AppliedByAgent || now.Error != sent.Error
        || !now.Missing.SequenceEqual(sent.Missing) || now.CheckedUtc - sent.CheckedUtc >= every;
}
