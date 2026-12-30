using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Serilog.Configuration;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting;

namespace Serilog.Sinks.Blackbox;

/// <summary>
/// The daily Blackbox files, for apps that build their own documents. Other apps use <c>WriteTo.Blackbox()</c> or
/// <c>builder.AddBlackbox()</c>.
/// </summary>
public sealed class BlackboxFile : IDisposable
{
    // Base64 is full of '+', which the default encoder writes as six characters.
    internal static readonly JsonSerializerOptions Json = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly BlackboxEncryption _encryption;
    private readonly FailureListener _failures = new();
    private readonly Logger _file;

    /// <summary>The file is opened at the first <see cref="Write"/>.</summary>
    public BlackboxFile(BlackboxOptions options)
    {
        FilePath = options.FilePath();
        _encryption = new BlackboxEncryption(options.Encryption.Key);
        _file = new LoggerConfiguration()
            .MinimumLevel.Verbose()
            .WriteTo.Fallible(sink => Open(sink, new LineFormatter(), options, LogEventLevel.Verbose), _failures)
            .CreateLogger();
    }

    public string FilePath { get; }

    /// <summary>False when the key is missing or invalid. Payload fields are then left out of the file.</summary>
    public bool HasKey => _encryption.HasKey;

    /// <summary>
    /// Encrypt the payload fields of <paramref name="document"/> and add it as one line. Returns the error when it was
    /// not written. Not for use from several threads at once.
    /// </summary>
    public string? Write(JsonObject document)
    {
        try
        {
            _encryption.Encrypt(document);
            _failures.Error = null;
            _file.Write(LineFormatter.Event(document.ToJsonString(Json)));
            return _failures.Error;
        }
        catch (Exception ex)
        {
            return ex.Message;
        }
    }

    public void Dispose() => _file.Dispose();

    internal static LoggerConfiguration Open(LoggerSinkConfiguration sink, ITextFormatter formatter, BlackboxOptions options, LogEventLevel minimum) =>
        sink.File(
            formatter,
            options.FilePath(),
            minimum,
            fileSizeLimitBytes: options.MaxFileBytes,
            rollingInterval: RollingInterval.Day,
            rollOnFileSizeLimit: true,
            retainedFileCountLimit: null,
            retainedFileTimeLimit: TimeSpan.FromDays(Math.Max(1, options.RetentionDays)),
            encoding: new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

    /// <summary>The file sink is used for its daily files, size limit and clean-up; the line itself is already complete.</summary>
    private sealed class LineFormatter : ITextFormatter
    {
        private static readonly MessageTemplate Empty = new([]);

        public static LogEvent Event(string line) =>
            new(DateTimeOffset.Now, LogEventLevel.Information, null, Empty, [new LogEventProperty("Line", new ScalarValue(line))]);

        public void Format(LogEvent logEvent, TextWriter output) =>
            output.WriteLine(((ScalarValue)logEvent.Properties["Line"]).Value);
    }

    private sealed class FailureListener : ILoggingFailureListener
    {
        public string? Error { get; set; }

        public void OnLoggingFailed(object sender, LoggingFailureKind kind, string message, IReadOnlyCollection<LogEvent>? events, Exception? exception) =>
            Error = exception?.Message ?? message;
    }
}
