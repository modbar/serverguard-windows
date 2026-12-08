using System.Collections.Concurrent;
using System.Text;
using Microsoft.Extensions.Logging;

namespace ServerGuard.Infrastructure.Logging;

/// <summary>
/// Minimal daily rolling file logger: serverguard-yyyyMMdd.log, oldest files beyond the retention are deleted.
/// A service has no console, so this is the first place to look when something goes wrong.
/// Writes go through a background queue so logging never blocks request threads.
/// </summary>
public sealed class FileLoggerProvider : ILoggerProvider
{
    private readonly string _directory;
    private readonly int _retentionDays;
    private readonly BlockingCollection<string> _queue = new(boundedCapacity: 10_000);
    private readonly Thread _writer;
    private readonly TimeProvider _clock;

    public FileLoggerProvider(string directory, int retentionDays = 30, TimeProvider? clock = null)
    {
        _directory = directory;
        _retentionDays = retentionDays;
        _clock = clock ?? TimeProvider.System;
        _writer = new Thread(WriteLoop) { IsBackground = true, Name = "ServerGuard.FileLogger" };
        _writer.Start();
    }

    public ILogger CreateLogger(string categoryName) => new FileLogger(this, categoryName);

    internal void Enqueue(string line) => _queue.TryAdd(line); // drop when overwhelmed rather than block

    internal DateTimeOffset Now => _clock.GetLocalNow();

    private void WriteLoop()
    {
        StreamWriter? writer = null;
        var currentDay = DateOnly.MinValue;
        try
        {
            foreach (var line in _queue.GetConsumingEnumerable())
            {
                try
                {
                    var today = DateOnly.FromDateTime(Now.DateTime);
                    if (writer is null || today != currentDay)
                    {
                        writer?.Dispose();
                        Directory.CreateDirectory(_directory);
                        var path = Path.Combine(_directory, $"serverguard-{today:yyyyMMdd}.log");
                        writer = new StreamWriter(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite), Encoding.UTF8);
                        currentDay = today;
                        DeleteOldFiles(today);
                    }
                    writer.WriteLine(line);
                    if (_queue.Count == 0) writer.Flush();
                }
                catch (IOException)
                {
                    writer?.Dispose();
                    writer = null; // retry on next line (disk full / file locked)
                }
            }
        }
        finally
        {
            writer?.Dispose();
        }
    }

    private void DeleteOldFiles(DateOnly today)
    {
        var cutoff = today.AddDays(-_retentionDays);
        foreach (var file in Directory.EnumerateFiles(_directory, "serverguard-*.log"))
        {
            var stamp = Path.GetFileNameWithoutExtension(file)["serverguard-".Length..];
            if (DateOnly.TryParseExact(stamp, "yyyyMMdd", out var day) && day < cutoff)
            {
                try { File.Delete(file); } catch (IOException) { }
            }
        }
    }

    public void Dispose()
    {
        _queue.CompleteAdding();
        _writer.Join(TimeSpan.FromSeconds(5));
        _queue.Dispose();
    }

    private sealed class FileLogger(FileLoggerProvider provider, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel)) return;
            var sb = new StringBuilder(256)
                .Append(provider.Now.ToString("yyyy-MM-dd HH:mm:ss.fff zzz"))
                .Append(" [").Append(Level(logLevel)).Append("] ")
                .Append(category).Append(": ")
                .Append(formatter(state, exception));
            if (exception is not null) sb.AppendLine().Append(exception);
            provider.Enqueue(sb.ToString());
        }

        private static string Level(LogLevel l) => l switch
        {
            LogLevel.Trace => "TRC", LogLevel.Debug => "DBG", LogLevel.Information => "INF",
            LogLevel.Warning => "WRN", LogLevel.Error => "ERR", LogLevel.Critical => "CRT", _ => "???",
        };
    }
}
