using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace ServerGuard.Core.Directory;

/// <summary>Input validation for directory operations. Values are always bound as parameters (no injection),
/// these rules exist to give clear errors early and to keep AD data clean.</summary>
public static partial class DirectoryValidation
{
    public static string DomainName(string? value)
    {
        var v = (value ?? "").Trim().ToLowerInvariant();
        if (!DomainRegex().IsMatch(v))
            throw new DirectoryValidationException("Domain name must be a full DNS name such as corp.example.com (no single-label names).");
        return v;
    }

    public static string NetBios(string? value)
    {
        var v = (value ?? "").Trim().ToUpperInvariant();
        if (!NetBiosRegex().IsMatch(v))
            throw new DirectoryValidationException("NetBIOS name must be 1-15 letters, digits or hyphens.");
        return v;
    }

    public static string ComputerName(string? value)
    {
        var v = (value ?? "").Trim().ToUpperInvariant();
        if (!NetBiosRegex().IsMatch(v) || v.All(char.IsDigit))
            throw new DirectoryValidationException("Computer name must be 1-15 letters, digits or hyphens and not only digits.");
        return v;
    }

    public static string Sam(string? value)
    {
        var v = (value ?? "").Trim();
        if (!SamRegex().IsMatch(v) || v.EndsWith('.'))
            throw new DirectoryValidationException($"Invalid logon name '{value}'. Use 1-20 letters, digits, '.', '_' or '-'.");
        return v;
    }

    /// <summary>Name of an OU, group or display name (the AD cmdlets escape special characters themselves).</summary>
    public static string ObjectName(string? value, string what = "Name")
    {
        var v = (value ?? "").Trim();
        if (v.Length is 0 or > 64 || v.Any(char.IsControl))
            throw new DirectoryValidationException($"{what} must be 1-64 characters.");
        return v;
    }

    public static string DistinguishedName(string? value)
    {
        var v = (value ?? "").Trim();
        if (v.Length is 0 or > 2048 || v.Any(char.IsControl) || !v.Contains("DC=", StringComparison.OrdinalIgnoreCase))
            throw new DirectoryValidationException("Invalid distinguished name.");
        return v;
    }

    /// <summary>A user/group/computer identity: either a sAMAccountName or a distinguished name.</summary>
    private const string ForbiddenIdentityChars = @"""/\[]:;|=,+*?<>";

    public static string Identity(string? value)
    {
        var v = (value ?? "").Trim();
        if (v.Contains('=')) return DistinguishedName(v);
        // Existing accounts/groups may contain spaces (e.g. "Domain Admins"); reject only characters AD forbids.
        if (v.Length is 0 or > 64 || v.Any(c => char.IsControl(c) || ForbiddenIdentityChars.Contains(c)))
            throw new DirectoryValidationException($"Invalid account or group name '{value}'.");
        return v;
    }

    public static string Password(string? value, string what = "Password")
    {
        if (string.IsNullOrEmpty(value) || value.Length < 8)
            throw new DirectoryValidationException($"{what} must be at least 8 characters.");
        if (value.Length > 256) throw new DirectoryValidationException($"{what} is too long.");
        var classes = new[] { value.Any(char.IsUpper), value.Any(char.IsLower), value.Any(char.IsDigit), value.Any(c => !char.IsLetterOrDigit(c)) }.Count(b => b);
        if (classes < 3)
            throw new DirectoryValidationException($"{what} must contain at least 3 of: uppercase, lowercase, digits, symbols.");
        return value;
    }

    public static string? Optional(string? value, int max = 256)
    {
        var v = value?.Trim();
        if (string.IsNullOrEmpty(v)) return null;
        if (v.Length > max || v.Any(char.IsControl)) throw new DirectoryValidationException($"Value is too long or contains invalid characters (max {max}).");
        return v;
    }

    public static string OneOf(string value, string what, params string[] allowed) =>
        allowed.FirstOrDefault(a => a.Equals(value, StringComparison.OrdinalIgnoreCase))
        ?? throw new DirectoryValidationException($"{what} must be one of: {string.Join(", ", allowed)}.");

    /// <summary>A 16-character random password that satisfies the default AD complexity policy.</summary>
    public static string GeneratePassword()
    {
        const string upper = "ABCDEFGHJKLMNPQRSTUVWXYZ", lower = "abcdefghijkmnopqrstuvwxyz", digits = "23456789", symbols = "!@#$%*-_+?";
        const string all = upper + lower + digits + symbols;
        var chars = new List<char>
        {
            upper[RandomNumberGenerator.GetInt32(upper.Length)], lower[RandomNumberGenerator.GetInt32(lower.Length)],
            digits[RandomNumberGenerator.GetInt32(digits.Length)], symbols[RandomNumberGenerator.GetInt32(symbols.Length)],
        };
        while (chars.Count < 16) chars.Add(all[RandomNumberGenerator.GetInt32(all.Length)]);
        return new string([.. chars.OrderBy(_ => RandomNumberGenerator.GetInt32(int.MaxValue))]);
    }

    public static bool IsDefaultServerName(string name) => DefaultNameRegex().IsMatch(name);

    [GeneratedRegex(@"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")]
    private static partial Regex DomainRegex();

    [GeneratedRegex("^[A-Z0-9][A-Z0-9-]{0,14}$", RegexOptions.IgnoreCase)]
    private static partial Regex NetBiosRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")]
    private static partial Regex SamRegex();

    [GeneratedRegex("^WIN-[A-Z0-9]{11}$", RegexOptions.IgnoreCase)]
    private static partial Regex DefaultNameRegex();
}
