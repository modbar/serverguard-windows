using System.Text;

namespace ServerGuard.Api.Hosting;

/// <summary>
/// Last-chance logging for exceptions that kill the process (thread/timer/event handler crashes). The normal file logger
/// writes from a background queue, which is lost when the process dies, so this writes synchronously to the same file.
/// </summary>
public static class CrashLog
{
    public static void Install(string directory)
    {
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            Write(directory, $"Unhandled exception, process terminating: {e.IsTerminating}", e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) =>
            Write(directory, "Unobserved task exception", e.Exception);
    }

    public static void Write(string directory, string message, Exception? ex)
    {
        try
        {
            Directory.CreateDirectory(directory);
            var now = DateTimeOffset.Now;
            var path = Path.Combine(directory, $"serverguard-{now:yyyyMMdd}.log");
            var text = $"{now:yyyy-MM-dd HH:mm:ss.fff zzz} [CRT] ServerGuard.Crash: {message}{Environment.NewLine}{ex}{Environment.NewLine}";
            using var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            var bytes = Encoding.UTF8.GetBytes(text);
            fs.Write(bytes);
            fs.Flush(flushToDisk: true);
        }
        catch
        {
            // Nothing else can be done while the process is going down.
        }
    }
}
