using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace ServerGuard.Agent.Install;

/// <summary>A process this agent started in a user's session; wait for it and read its exit code.</summary>
[SupportedOSPlatform("windows")]
public sealed class LaunchedProcess(IntPtr process) : IDisposable
{
    private IntPtr _h = process;

    public async Task<int> WaitAsync(CancellationToken ct)
    {
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var r = await Task.Run(() => SessionLauncher.WaitForSingleObject(_h, 1000), CancellationToken.None);
            if (r == 0) return SessionLauncher.GetExitCodeProcess(_h, out var code) ? (int)code : -1;
            if (r != 0x102) throw new Win32Exception(Marshal.GetLastWin32Error()); // not WAIT_TIMEOUT
        }
    }

    /// <summary>Ends the program (an installer still running after the time limit).</summary>
    public void Kill()
    {
        if (_h != IntPtr.Zero) SessionLauncher.TerminateProcess(_h, 1);
    }

    public void Dispose()
    {
        if (_h != IntPtr.Zero) SessionLauncher.CloseHandle(_h);
        _h = IntPtr.Zero;
    }
}

/// <summary>
/// Starts a program as SYSTEM with its window on a user's desktop: this service's own token, copied and moved into that
/// session (needs SeTcbPrivilege, which SYSTEM has). Used only for a technician install the server has approved.
/// </summary>
[SupportedOSPlatform("windows")]
public static class SessionLauncher
{
    public static LaunchedProcess Start(string exe, string arguments, int sessionId)
    {
        if (sessionId <= 0) throw new ArgumentException("Programs are never started in session 0.");
        if (!OpenProcessToken(GetCurrentProcess(), TokenDuplicate | TokenQuery | TokenAssignPrimary | TokenAdjustDefault | TokenAdjustSessionId, out var own))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            if (!DuplicateTokenEx(own, MaximumAllowed, IntPtr.Zero, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, out var dup))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var sid = sessionId;
                if (!SetTokenInformation(dup, 12 /* TokenSessionId */, ref sid, sizeof(int))) throw new Win32Exception(Marshal.GetLastWin32Error());
                var si = new StartupInfo { cb = Marshal.SizeOf<StartupInfo>(), lpDesktop = @"winsta0\default" };
                var cmd = $"\"{exe}\"" + (arguments.Length > 0 ? " " + arguments : "");
                if (!CreateProcessAsUser(dup, null, cmd, IntPtr.Zero, IntPtr.Zero, false, CreateNewConsole | CreateUnicodeEnvironment,
                        IntPtr.Zero, Path.GetDirectoryName(exe), ref si, out var pi))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                CloseHandle(pi.hThread);
                return new LaunchedProcess(pi.hProcess);
            }
            finally { CloseHandle(dup); }
        }
        finally { CloseHandle(own); }
    }

    /// <summary>The session of the process on the other end of a named pipe (0 when it cannot be read).</summary>
    public static int ClientSession(Microsoft.Win32.SafeHandles.SafePipeHandle pipe) =>
        GetNamedPipeClientProcessId(pipe, out var pid) && ProcessIdToSessionId(pid, out var session) ? (int)session : 0;

    /// <summary>
    /// The session of the process that serves a named pipe. The real agent service runs in session 0, where a standard
    /// user cannot start anything: a pipe served from a user session is someone squatting on the name to collect codes.
    /// </summary>
    public static int ServerSession(Microsoft.Win32.SafeHandles.SafePipeHandle pipe) =>
        GetNamedPipeServerProcessId(pipe, out var pid) && ProcessIdToSessionId(pid, out var session) ? (int)session : -1;

    private const uint TokenAssignPrimary = 0x0001, TokenDuplicate = 0x0002, TokenQuery = 0x0008, TokenAdjustDefault = 0x0080, TokenAdjustSessionId = 0x0100;
    private const uint MaximumAllowed = 0x02000000;
    private const uint CreateNewConsole = 0x00000010, CreateUnicodeEnvironment = 0x00000400;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int cb;
        public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr newToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetTokenInformation(IntPtr token, int infoClass, ref int info, int length);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessAsUser(IntPtr token, string? application, string commandLine, IntPtr processAttributes, IntPtr threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint flags, IntPtr environment, string? currentDirectory, ref StartupInfo startup, out ProcessInformation info);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool TerminateProcess(IntPtr process, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);
}
