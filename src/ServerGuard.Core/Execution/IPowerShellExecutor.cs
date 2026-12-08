namespace ServerGuard.Core.Execution;

public sealed record PsResult(
    bool Success,
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Objects,
    IReadOnlyList<string> Errors,
    IReadOnlyList<string> Warnings,
    TimeSpan Duration)
{
    public void EnsureSuccess()
    {
        if (!Success)
            throw new PowerShellExecutionException(string.Join(Environment.NewLine, Errors));
    }
}

public sealed class PowerShellExecutionException(string message) : Exception(message);

/// <summary>
/// The single gateway through which every Windows management action passes
/// (AD, GPO, SMB, FSRM, Defender, Firewall, DNS, DHCP...).
/// </summary>
public interface IPowerShellExecutor
{
    Task<PsResult> InvokeAsync(PsCommand command, CancellationToken cancellationToken = default);

    /// <summary>Runs a pipeline: output of each command is piped into the next.</summary>
    Task<PsResult> InvokePipelineAsync(IReadOnlyList<PsCommand> pipeline, CancellationToken cancellationToken = default);

    /// <summary>
    /// Runs commands one after another in ONE session (one powershell.exe for Windows PowerShell commands);
    /// the first failing command stops the rest.
    /// </summary>
    Task<PsResult> InvokeSequenceAsync(IReadOnlyList<PsCommand> commands, CancellationToken cancellationToken = default);
}
