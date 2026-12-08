using System.Collections;
using System.Diagnostics;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Execution;
using SMA = System.Management.Automation;

namespace ServerGuard.Infrastructure.PowerShell;

public sealed class PowerShellOptions
{
    public int MinRunspaces { get; set; } = 1;
    public int MaxRunspaces { get; set; } = 8;
}

/// <summary>
/// Hosts PowerShell in-process via a runspace pool. Commands are built only from <see cref="PsCommand"/>
/// (cmdlet + bound parameters) — no script text is ever evaluated, so user input cannot inject code.
/// </summary>
public sealed class PowerShellExecutor : IPowerShellExecutor, IDisposable
{
    private readonly ILogger<PowerShellExecutor> _logger;
    private readonly Lazy<RunspacePool> _pool;

    public PowerShellExecutor(IOptions<PowerShellOptions> options, ILogger<PowerShellExecutor> logger)
    {
        _logger = logger;
        _pool = new Lazy<RunspacePool>(() =>
        {
            var iss = InitialSessionState.CreateDefault2();
            iss.ExecutionPolicy = Microsoft.PowerShell.ExecutionPolicy.RemoteSigned;
            iss.ThreadOptions = PSThreadOptions.UseNewThread;
            var pool = RunspaceFactory.CreateRunspacePool(iss);
            pool.SetMinRunspaces(options.Value.MinRunspaces);
            pool.SetMaxRunspaces(options.Value.MaxRunspaces);
            pool.Open();
            return pool;
        });
    }

    public Task<PsResult> InvokeAsync(PsCommand command, CancellationToken cancellationToken = default) =>
        InvokePipelineAsync([command], cancellationToken);

    public Task<PsResult> InvokePipelineAsync(IReadOnlyList<PsCommand> pipeline, CancellationToken cancellationToken = default) =>
        RunAsync(pipeline, sequence: false, cancellationToken);

    public Task<PsResult> InvokeSequenceAsync(IReadOnlyList<PsCommand> commands, CancellationToken cancellationToken = default) =>
        RunAsync(commands, sequence: true, cancellationToken);

    private async Task<PsResult> RunAsync(IReadOnlyList<PsCommand> pipeline, bool sequence, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfZero(pipeline.Count);
        var description = string.Join(sequence ? " ; " : " | ", pipeline.Select(c => c.Describe()));
        var timeout = sequence
            ? TimeSpan.FromTicks(Math.Min(pipeline.Sum(c => c.Timeout.Ticks), TimeSpan.FromHours(2).Ticks))
            : pipeline.Max(c => c.Timeout);
        var sw = Stopwatch.StartNew();

        using var ps = SMA.PowerShell.Create();
        // Windows-PowerShell-only modules run in a short-lived powershell.exe 5.1 child process
        // (same mechanism as PowerShell 7's WinCompat). Commands are still sent as bound parameters.
        using var winPs = pipeline.Any(c => c.RequiresWindowsPowerShell)
            ? await Task.Run(OpenWindowsPowerShell, cancellationToken).ConfigureAwait(false)
            : null;
        if (winPs is null) ps.RunspacePool = _pool.Value;
        else ps.Runspace = winPs.Runspace;

        foreach (var module in pipeline.Select(c => c.Module).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase))
        {
            ps.AddCommand("Import-Module").AddParameter("Name", module).AddParameter("ErrorAction", "Stop");
            ps.AddStatement();
        }

        foreach (var cmd in pipeline)
        {
            // In a sequence each command is its own statement and stops the batch on its first error.
            if (sequence && ps.Commands.Commands.Count > 0) ps.AddStatement();
            ps.AddCommand(cmd.Name);
            if (sequence && !cmd.Parameters.ContainsKey("ErrorAction")) ps.AddParameter("ErrorAction", "Stop");
            foreach (var (key, value) in cmd.Parameters)
                ps.AddParameter(key, value is PsCredentialValue c ? new PSCredential(c.UserName, c.Password) : value);
            foreach (var sw2 in cmd.Switches) ps.AddParameter(sw2);
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        await using var reg = cts.Token.Register(() => ps.BeginStop(null, null));

        var errors = new List<string>();
        // Explicit output collection: output written before a terminating error is kept.
        using var output = new PSDataCollection<PSObject>();
        try
        {
            // Synchronous Invoke on a worker thread, NOT ps.InvokeAsync: with several statements (module import + command)
            // PowerShell's async batch path runs them as thread-pool work items, and a terminating error there (e.g.
            // Get-ADUser before the domain exists) throws a NullReferenceException that kills the whole process.
            await Task.Run(() => ps.Invoke<PSObject, PSObject>(null, output, null), CancellationToken.None).ConfigureAwait(false);
        }
        catch (PipelineStoppedException) { } // reported below from the invocation state
        catch (RuntimeException ex)
        {
            errors.Add(ex.Message);
        }
        // A stopped synchronous Invoke may return without throwing, so check the state explicitly.
        if (ps.InvocationStateInfo.State == PSInvocationState.Stopped || cts.IsCancellationRequested)
        {
            errors.Insert(0, cancellationToken.IsCancellationRequested
                ? "Operation was cancelled."
                : $"Operation timed out after {timeout.TotalSeconds:0}s.");
        }

        errors.AddRange(ps.Streams.Error.Select(e => e.ToString()));
        var warnings = ps.Streams.Warning.Select(w => w.Message).ToList();
        var objects = output.Select(ToDictionary).ToList();
        sw.Stop();

        var success = errors.Count == 0;
        if (success)
            _logger.LogInformation("PS OK ({Ms} ms): {Command}", sw.ElapsedMilliseconds, description);
        else
            _logger.LogWarning("PS FAILED ({Ms} ms): {Command} => {Errors}", sw.ElapsedMilliseconds, description, string.Join("; ", errors));

        return new PsResult(success, objects, errors, warnings, sw.Elapsed);
    }

    private sealed class WindowsPowerShellSession(PowerShellProcessInstance process, Runspace runspace) : IDisposable
    {
        public Runspace Runspace => runspace;
        public void Dispose()
        {
            runspace.Dispose();
            process.Dispose();
        }
    }

    private static WindowsPowerShellSession OpenWindowsPowerShell()
    {
        var process = new PowerShellProcessInstance(new Version(5, 1), null, null, false);
        var runspace = RunspaceFactory.CreateOutOfProcessRunspace(new TypeTable([]), process);
        try
        {
            runspace.Open();
            return new WindowsPowerShellSession(process, runspace);
        }
        catch
        {
            runspace.Dispose();
            process.Dispose();
            throw;
        }
    }

    private static IReadOnlyDictionary<string, object?> ToDictionary(PSObject obj)
    {
        if (obj.BaseObject is string or ValueType)
            return new Dictionary<string, object?> { ["Value"] = Normalize(obj.BaseObject) };

        var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var prop in obj.Properties)
        {
            try { dict[prop.Name] = Normalize(prop.Value); }
            catch { dict[prop.Name] = null; } // some AD/WMI getters throw; skip them
        }
        return dict;
    }

    private static object? Normalize(object? value) => value switch
    {
        null => null,
        PSObject pso => Normalize(pso.BaseObject),
        string or bool or int or long or double or decimal or Guid => value,
        DateTime dt => dt.ToUniversalTime(),
        DateTimeOffset dto => dto.ToUniversalTime(),
        Enum e => e.ToString(),
        byte[] bytes => Convert.ToBase64String(bytes),
        IEnumerable list => list.Cast<object?>().Take(1000).Select(v => v is PSObject p ? p.BaseObject?.ToString() : v?.ToString()).ToList(),
        _ => value.ToString(),
    };

    public void Dispose()
    {
        if (_pool.IsValueCreated) _pool.Value.Dispose();
    }
}
