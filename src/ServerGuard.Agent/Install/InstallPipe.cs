using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using ServerGuard.Core.Software;

namespace ServerGuard.Agent.Install;

public static class InstallPipeActions
{
    public const string Inspect = "inspect", Install = "install", Override = "override", Done = "done";
    public static readonly IReadOnlySet<string> All = new HashSet<string>([Inspect, Install, Override, Done]);
}

public static class InstallPipeStates
{
    public const string Inspected = "inspected", NeedsOverride = "needsOverride", PinSent = "pinSent", Started = "started",
        Finished = "finished", Refused = "refused", Error = "error";
}

public sealed record InstallPipeRequest(string Action, string? Path, Guid? StagedId, string? Code, string? Pin);
public sealed record InstallPipeReply(string State, StagedFile? File, string? Reason, string? IssuedTo, int? ExitCode);

/// <summary>One JSON object per line between the install window (user) and the agent service (SYSTEM).</summary>
public static class InstallPipeProtocol
{
    public const string PipeName = "ServerGuard.Install";
    public const int MaxLine = 16 * 1024;

    public static string Write<T>(T value) => JsonSerializer.Serialize(value);

    public static InstallPipeRequest? ReadRequest(string? line)
    {
        if (string.IsNullOrWhiteSpace(line) || line.Length > MaxLine) return null;
        try
        {
            var r = JsonSerializer.Deserialize<InstallPipeRequest>(line);
            return r is not null && InstallPipeActions.All.Contains(r.Action) ? r : null;
        }
        catch (JsonException) { return null; }
    }

    public static InstallPipeReply? ReadReply(string? line)
    {
        if (string.IsNullOrWhiteSpace(line)) return null;
        try { return JsonSerializer.Deserialize<InstallPipeReply>(line); }
        catch (JsonException) { return null; }
    }

    public static InstallPipeReply Refused(string reason) => new(InstallPipeStates.Refused, null, reason, null, null);
    public static InstallPipeReply Error(string message) => new(InstallPipeStates.Error, null, message, null, null);
}

/// <summary>
/// The agent's local pipe for technician installs. Only interactive users can connect; the file is opened as that user
/// (so SYSTEM never reads a file for someone who could not), and a program is only ever started in the caller's session.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class InstallPipe(InstallBroker broker, TimeSpan? firstLine = null)
{
    /// <summary>A client must send its request this soon, so idle connections cannot hold every slot.</summary>
    public static readonly TimeSpan FirstLineLimit = TimeSpan.FromSeconds(10);
    private readonly SemaphoreSlim _slots = new(4);

    private static PipeSecurity Security()
    {
        var sec = new PipeSecurity();
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return sec;
    }

    public async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await _slots.WaitAsync(ct);
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = NamedPipeServerStreamAcl.Create(InstallPipeProtocol.PipeName, PipeDirection.InOut, 4, PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous, 0, 0, Security());
                await pipe.WaitForConnectionAsync(ct);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OperationCanceledException)
            {
                pipe?.Dispose();
                _slots.Release();
                if (ct.IsCancellationRequested) return;
                AgentLog.Write($"Install pipe: {ex.Message}");
                await Task.Delay(TimeSpan.FromSeconds(5), ct);
                continue;
            }
            var connected = pipe;
            _ = Task.Run(async () =>
            {
                try { await HandleAsync(connected, ct); }
                catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or InvalidOperationException) { }
                finally
                {
                    connected.Dispose();
                    _slots.Release();
                }
            }, CancellationToken.None);
        }
    }

    private static async Task SendAsync(StreamWriter w, InstallPipeReply reply)
    {
        await w.WriteLineAsync(InstallPipeProtocol.Write(reply));
        await w.FlushAsync();
    }

    internal async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        using var reader = new StreamReader(pipe, Encoding.UTF8, false, 4096, leaveOpen: true);
        await using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true);
        string? line;
        using (var first = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            first.CancelAfter(firstLine ?? FirstLineLimit);
            try { line = await reader.ReadLineAsync(first.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return; }
        }
        var req = InstallPipeProtocol.ReadRequest(line);
        if (req is null) { await SendAsync(writer, InstallPipeProtocol.Refused("badRequest")); return; }
        var session = SessionLauncher.ClientSession(pipe.SafePipeHandle);
        if (session <= 0) { await SendAsync(writer, InstallPipeProtocol.Refused("badSession")); return; }

        switch (req.Action)
        {
            case InstallPipeActions.Inspect:
            {
                if (req.Path is not { Length: > 0 } path) { await SendAsync(writer, InstallPipeProtocol.Refused("badRequest")); return; }
                FileStream? src = null;
                try
                {
                    pipe.RunAsClient(() => src = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read));
                    await using (src)
                    {
                        var f = await broker.StageAsync(src!, path, session, ct);
                        await SendAsync(writer, new InstallPipeReply(InstallPipeStates.Inspected, f, null, null, null));
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                {
                    await SendAsync(writer, InstallPipeProtocol.Error(ex.Message));
                }
                return;
            }
            case InstallPipeActions.Install:
            {
                if (req.StagedId is not { } id || broker.Find(id, session) is not { } f || req.Code is not { Length: > 0 } code)
                {
                    await SendAsync(writer, InstallPipeProtocol.Refused("badRequest"));
                    return;
                }
                var r = await broker.RedeemAsync(f, code, req.Pin, ct);
                if (!r.Ok)
                {
                    await SendAsync(writer, r.Reason == InstallReasons.OverrideNeeded
                        ? new InstallPipeReply(InstallPipeStates.NeedsOverride, f, r.Reason, null, null)
                        : InstallPipeProtocol.Refused(r.Reason ?? InstallReasons.Wrong));
                    return;
                }
                await SendAsync(writer, new InstallPipeReply(InstallPipeStates.Started, f, null, r.IssuedTo, null));
                AgentLog.Write($"Technician install of {f.FileName} ({f.Sha256}) by {r.IssuedTo} in session {session}");
                var exit = await broker.RunAsync(f, session, code, excluded: f.Scan == ScanOutcomes.Detected, ct);
                try { await SendAsync(writer, new InstallPipeReply(InstallPipeStates.Finished, f, null, r.IssuedTo, exit)); }
                catch (IOException) { } // the window was closed while installing
                return;
            }
            case InstallPipeActions.Override:
            {
                if (req.StagedId is not { } id || broker.Find(id, session) is not { } f || req.Code is not { Length: > 0 } code)
                {
                    await SendAsync(writer, InstallPipeProtocol.Refused("badRequest"));
                    return;
                }
                var r = await broker.OverrideAsync(f, code, ct);
                await SendAsync(writer, r.Ok ? new InstallPipeReply(InstallPipeStates.PinSent, f, null, null, null) : InstallPipeProtocol.Refused(r.Reason ?? InstallReasons.Wrong));
                return;
            }
            default: // done
                if (req.Code is { Length: > 0 } done) await broker.DoneAsync(done, ct);
                await SendAsync(writer, new InstallPipeReply(InstallPipeStates.Finished, null, null, null, null));
                return;
        }
    }
}
