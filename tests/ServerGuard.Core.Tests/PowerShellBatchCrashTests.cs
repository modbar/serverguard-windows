using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.PowerShell;

namespace ServerGuard.Core.Tests;

/// <summary>
/// Regression: a module import (extra statement) followed by a command that throws a terminating error used to crash the
/// whole process with a NullReferenceException in PowerShell.BatchInvocationWorkItem (seen with Get-ADUser before the
/// domain exists).
/// </summary>
public class PowerShellBatchCrashTests : IDisposable
{
    private readonly PowerShellExecutor _ps = new(Options.Create(new PowerShellOptions()), NullLogger<PowerShellExecutor>.Instance);

    [Fact]
    public async Task Module_plus_terminating_error_does_not_crash_the_process()
    {
        for (var i = 0; i < 40; i++)
        {
            var r = await _ps.InvokeAsync(PsCommand.Of("Get-Date").FromModule("Microsoft.PowerShell.Utility").With("Date", "not-a-date"));
            Assert.False(r.Success);
            Assert.NotEmpty(r.Errors);
        }
        var ok = await _ps.InvokeAsync(PsCommand.Of("Get-Date").FromModule("Microsoft.PowerShell.Utility").With("Year", 2030));
        Assert.True(ok.Success, string.Join(';', ok.Errors));
        await Task.Delay(3000); // let any stray thread-pool work items run (they used to kill the process here)
    }

    public void Dispose() => _ps.Dispose();
}
