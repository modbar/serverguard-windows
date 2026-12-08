using ServerGuard.Infrastructure.Logging;

namespace ServerGuard.Api.Hosting;

public static class LoggingExtensions
{
    public static ILoggingBuilder AddServerGuardFile(this ILoggingBuilder builder, string directory, int retentionDays = 30)
    {
        builder.Services.AddSingleton<ILoggerProvider>(_ => new FileLoggerProvider(directory, retentionDays));
        return builder;
    }
}
