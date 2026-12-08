using System.Collections;
using System.Globalization;

namespace ServerGuard.Core.Execution;

/// <summary>Helpers to read normalized PowerShell output objects.</summary>
public static class PsMap
{
    public static string? Str(this IReadOnlyDictionary<string, object?> o, string key) =>
        o.TryGetValue(key, out var v) && v is not null ? (v as string ?? v.ToString()) is { Length: > 0 } s ? s : null : null;

    public static string Req(this IReadOnlyDictionary<string, object?> o, string key) => o.Str(key) ?? string.Empty;

    public static bool Bool(this IReadOnlyDictionary<string, object?> o, string key) =>
        o.TryGetValue(key, out var v) && v switch
        {
            bool b => b,
            string s => bool.TryParse(s, out var b) && b,
            _ => false,
        };

    public static int? Int(this IReadOnlyDictionary<string, object?> o, string key) =>
        o.TryGetValue(key, out var v) && v is not null && int.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), out var i) ? i : null;

    public static DateTimeOffset? Date(this IReadOnlyDictionary<string, object?> o, string key) =>
        o.TryGetValue(key, out var v) ? v switch
        {
            DateTime dt when dt.Year > 1601 => new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc)),
            DateTimeOffset dto => dto,
            string s when DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var p) => p,
            _ => null,
        } : null;

    public static IReadOnlyList<string> List(this IReadOnlyDictionary<string, object?> o, string key) =>
        o.TryGetValue(key, out var v) ? v switch
        {
            null => [],
            string s => [s],
            IEnumerable e => e.Cast<object?>().Select(x => x?.ToString()).OfType<string>().ToList(),
            _ => [v.ToString()!],
        } : [];
}
