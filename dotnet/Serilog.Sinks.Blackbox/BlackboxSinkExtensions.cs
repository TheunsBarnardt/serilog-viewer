using System.Text;
using Microsoft.Extensions.Configuration;
using Serilog.Configuration;
using Serilog.Events;
using Serilog.Sinks.Blackbox;

namespace Serilog;

public static class BlackboxSinkExtensions
{
    /// <summary>
    /// Write events to daily Blackbox files. For apps without a web host; web apps call <c>builder.AddBlackbox()</c>.
    /// Settings come from environment variables such as <c>Blackbox__Encryption__Key</c>.
    /// </summary>
    public static LoggerConfiguration Blackbox(
        this LoggerSinkConfiguration writeTo,
        string? application = null,
        Action<BlackboxOptions>? configure = null,
        LogEventLevel restrictedToMinimumLevel = LogEventLevel.Verbose)
    {
        var configuration = new ConfigurationBuilder().AddEnvironmentVariables().Build();
        var options = BlackboxOptions.Load(
            configuration, application, configuration["DOTNET_ENVIRONMENT"] ?? configuration["ASPNETCORE_ENVIRONMENT"]);
        configure?.Invoke(options);
        return writeTo.Blackbox(options, restrictedToMinimumLevel);
    }

    internal static LoggerConfiguration Blackbox(
        this LoggerSinkConfiguration writeTo,
        BlackboxOptions options,
        LogEventLevel restrictedToMinimumLevel = LogEventLevel.Verbose)
    {
        var path = options.FilePath();
        return writeTo.Fallible(
            sink => sink.File(
                new BlackboxFormatter(options),
                path,
                restrictedToMinimumLevel,
                fileSizeLimitBytes: options.MaxFileBytes,
                rollingInterval: RollingInterval.Day,
                rollOnFileSizeLimit: true,
                retainedFileCountLimit: null,
                retainedFileTimeLimit: TimeSpan.FromDays(Math.Max(1, options.RetentionDays)),
                encoding: new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)),
            new BlackboxFailures(path));
    }
}
