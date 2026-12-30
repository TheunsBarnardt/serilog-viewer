using Serilog.Core;
using Serilog.Events;

namespace Serilog.Sinks.Blackbox;

/// <summary>Says on the error output when events cannot be written. Serilog itself stays silent about that.</summary>
internal sealed class BlackboxFailures(string path) : ILoggingFailureListener
{
    private long _nextReport;

    public void OnLoggingFailed(object sender, LoggingFailureKind kind, string message, IReadOnlyCollection<LogEvent>? events, Exception? exception)
    {
        // At most once a minute, so a full disk does not flood the output.
        var now = Environment.TickCount64;
        var next = Interlocked.Read(ref _nextReport);
        if (now < next || Interlocked.CompareExchange(ref _nextReport, now + 60_000, next) != next)
            return;
        Report($"cannot write to {path}: {exception?.Message ?? message}");
    }

    public static void Report(string message) => Console.Error.WriteLine("Blackbox: " + message);
}
