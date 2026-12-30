using Serilog.Configuration;
using Serilog.Events;

namespace Serilog.Sinks.Blackbox;

public static class BlackboxSinkExtensions
{
    public static LoggerConfiguration Blackbox(
        this LoggerSinkConfiguration sinkConfiguration,
        string collectorUrl = "http://127.0.0.1:4319",
        string? application = null,
        string? writeToken = null,
        LogEventLevel restrictedToMinimumLevel = LogEventLevel.Verbose)
    {
        var options = new BlackboxSinkOptions
        {
            CollectorUrl = collectorUrl,
            Application = application ?? "",
            WriteToken = writeToken
        };
        return sinkConfiguration.Sink(new BlackboxSink(options), restrictedToMinimumLevel);
    }
}
