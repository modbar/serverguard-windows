using System.Text.RegularExpressions;

namespace ServerGuard.Core.Execution;

/// <summary>
/// A single PowerShell cmdlet invocation. Arguments are ALWAYS passed as bound parameters,
/// never concatenated into a script string — this is the core defence against command injection.
/// </summary>
public sealed partial class PsCommand
{
    private readonly Dictionary<string, object?> _parameters = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _switches = [];

    public string Name { get; }
    public IReadOnlyDictionary<string, object?> Parameters => _parameters;
    public IReadOnlyList<string> Switches => _switches;
    public TimeSpan Timeout { get; private set; } = TimeSpan.FromMinutes(2);

    /// <summary>Optional module that must be imported before the command runs (e.g. ActiveDirectory).</summary>
    public string? Module { get; private set; }

    /// <summary>
    /// Run in an out-of-process Windows PowerShell 5.1 session instead of the in-process PowerShell 7 engine.
    /// Needed for modules that only work on Windows PowerShell (ServerManager, ADDSDeployment, GroupPolicy).
    /// </summary>
    public bool RequiresWindowsPowerShell { get; private set; }

    public PsCommand(string name)
    {
        if (!CmdletName().IsMatch(name))
            throw new ArgumentException($"Invalid cmdlet name '{name}'. Only Verb-Noun cmdlets are allowed.", nameof(name));
        Name = name;
    }

    public static PsCommand Of(string name) => new(name);

    public PsCommand With(string parameter, object? value)
    {
        ValidateParameterName(parameter);
        _parameters[parameter] = value;
        return this;
    }

    public PsCommand WithIf(bool condition, string parameter, object? value) =>
        condition ? With(parameter, value) : this;

    public PsCommand Switch(string parameter, bool enabled = true)
    {
        ValidateParameterName(parameter);
        if (enabled && !_switches.Contains(parameter, StringComparer.OrdinalIgnoreCase))
            _switches.Add(parameter);
        return this;
    }

    public PsCommand FromModule(string module)
    {
        if (!ModuleName().IsMatch(module))
            throw new ArgumentException($"Invalid module name '{module}'.", nameof(module));
        Module = module;
        return this;
    }

    public PsCommand InWindowsPowerShell()
    {
        RequiresWindowsPowerShell = true;
        return this;
    }

    public PsCommand WithTimeout(TimeSpan timeout)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);
        Timeout = timeout;
        return this;
    }

    /// <summary>Human-readable, secret-free description for audit logs.</summary>
    public string Describe()
    {
        var parts = _parameters.Select(p => $"-{p.Key} {Redact(p.Key, p.Value)}")
            .Concat(_switches.Select(s => $"-{s}"));
        return $"{Name} {string.Join(' ', parts)}".Trim();
    }

    private static string Redact(string key, object? value) =>
        SensitiveKeys.Any(k => key.Contains(k, StringComparison.OrdinalIgnoreCase))
            ? "***"
            : value switch
            {
                null => "$null",
                string s => $"'{s}'",
                System.Collections.IEnumerable e => $"@({string.Join(',', e.Cast<object?>())})",
                _ => value.ToString() ?? string.Empty,
            };

    private static readonly string[] SensitiveKeys = ["Password", "Secret", "Credential", "Key", "Token"];

    private static void ValidateParameterName(string parameter)
    {
        if (!ParamName().IsMatch(parameter))
            throw new ArgumentException($"Invalid parameter name '{parameter}'.", nameof(parameter));
    }

    [GeneratedRegex("^[A-Za-z]+-[A-Za-z0-9]+$")]
    private static partial Regex CmdletName();

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9]{0,63}$")]
    private static partial Regex ParamName();

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9.]{0,127}$")]
    private static partial Regex ModuleName();
}
