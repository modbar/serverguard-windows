using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.PowerShell;

namespace ServerGuard.Core.Tests;

/// <summary>Runs real in-process PowerShell (no AD required).</summary>
public class PowerShellExecutorTests : IDisposable
{
    private readonly PowerShellExecutor _ps = new(Options.Create(new PowerShellOptions()), NullLogger<PowerShellExecutor>.Instance);

    [Fact]
    public async Task Executes_cmdlet_and_returns_objects()
    {
        var r = await _ps.InvokeAsync(PsCommand.Of("Get-Date").With("Year", 2030).With("Month", 1).With("Day", 2));
        Assert.True(r.Success, string.Join(';', r.Errors));
        Assert.Single(r.Objects);
    }

    [Fact]
    public async Task Parameter_values_are_never_executed_as_code()
    {
        var marker = Path.Combine(Path.GetTempPath(), $"sg-injected-{Guid.NewGuid():N}");
        var payload = $"x'; New-Item -ItemType File -Path '{marker}'; '";

        var r = await _ps.InvokeAsync(PsCommand.Of("Write-Output").With("InputObject", payload));

        Assert.True(r.Success);
        Assert.Equal(payload, r.Objects[0]["Value"]);
        Assert.False(File.Exists(marker));
    }

    [Fact]
    public async Task Pipeline_and_errors_are_reported()
    {
        var ok = await _ps.InvokePipelineAsync([
            PsCommand.Of("Get-Process").With("Id", Environment.ProcessId),
            PsCommand.Of("Select-Object").With("Property", new[] { "Id", "ProcessName" }),
        ]);
        Assert.True(ok.Success);
        Assert.Equal(Environment.ProcessId, ok.Objects[0]["Id"]);

        var bad = await _ps.InvokeAsync(PsCommand.Of("Get-Item").With("Path", @"Z:\definitely\missing\path"));
        Assert.False(bad.Success);
        Assert.NotEmpty(bad.Errors);
    }

    [Fact]
    public async Task Sequence_runs_in_one_session_and_stops_at_first_error()
    {
        var marker = Path.Combine(Path.GetTempPath(), $"sg-seq-{Guid.NewGuid():N}");
        var r = await _ps.InvokeSequenceAsync([
            PsCommand.Of("Write-Output").With("InputObject", "first"),
            PsCommand.Of("Get-Item").With("Path", @"Z:\definitely\missing"),
            PsCommand.Of("New-Item").With("ItemType", "File").With("Path", marker),
        ]);
        Assert.False(r.Success);
        Assert.Equal("first", r.Objects[0]["Value"]);
        Assert.False(File.Exists(marker));

        var ok = await _ps.InvokeSequenceAsync([
            PsCommand.Of("Write-Output").With("InputObject", 1),
            PsCommand.Of("Write-Output").With("InputObject", 2),
        ]);
        Assert.True(ok.Success);
        Assert.Equal(2, ok.Objects.Count);
    }

    [Fact]
    public async Task Timeout_stops_long_running_commands()
    {
        var r = await _ps.InvokeAsync(PsCommand.Of("Start-Sleep").With("Seconds", 30).WithTimeout(TimeSpan.FromSeconds(1)));
        Assert.False(r.Success);
        Assert.Contains(r.Errors, e => e.Contains("timed out"));
        // Stopped well before the 30 s sleep ends (margin for a loaded build machine starting PowerShell).
        Assert.True(r.Duration < TimeSpan.FromSeconds(25), $"took {r.Duration}");
    }

    public void Dispose() => _ps.Dispose();
}

/// <summary>Host integration: Windows module path + out-of-process Windows PowerShell 5.1.</summary>
public class WindowsPowerShellHostTests : IDisposable
{
    private readonly PowerShellExecutor _ps = new(Options.Create(new PowerShellOptions()), NullLogger<PowerShellExecutor>.Instance);

    [Fact]
    public async Task InProcess_engine_sees_System32_modules()
    {
        var r = await _ps.InvokeAsync(PsCommand.Of("Get-Module").Switch("ListAvailable").With("Name", "NetTCPIP"));
        Assert.True(r.Success, string.Join(';', r.Errors));
        Assert.NotEmpty(r.Objects);
    }

    [Fact]
    public async Task WindowsPowerShell_commands_run_in_5_1()
    {
        var win = await _ps.InvokeAsync(PsCommand.Of("Get-Variable").With("Name", "PSEdition").Switch("ValueOnly").InWindowsPowerShell());
        Assert.True(win.Success, string.Join(';', win.Errors));
        Assert.Equal("Desktop", win.Objects[0]["Value"]);

        var core = await _ps.InvokeAsync(PsCommand.Of("Get-Variable").With("Name", "PSEdition").Switch("ValueOnly"));
        Assert.Equal("Core", core.Objects[0]["Value"]);
    }

    [Fact]
    public async Task SecureString_crosses_into_WindowsPowerShell()
    {
        var secret = new System.Security.SecureString();
        foreach (var c in "P@ssw0rd!") secret.AppendChar(c);
        secret.MakeReadOnly();
        var r = await _ps.InvokeAsync(PsCommand.Of("ConvertFrom-SecureString").With("SecureString", secret).InWindowsPowerShell());
        Assert.True(r.Success, string.Join(';', r.Errors));
        Assert.Single(r.Objects);
    }

    public void Dispose() => _ps.Dispose();
}
