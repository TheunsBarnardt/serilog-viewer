using System.Text.Json.Nodes;
using Serilog.Events;
using Serilog.Formatting;
using Serilog.Formatting.Json;

namespace Serilog.Sinks.Blackbox;

/// <summary>
/// Writes one Blackbox document per line. Fields used to find an event stay readable; everything that can hold
/// client data goes into <c>Enc</c>. The format is described in BLACKBOX-ENCRYPTION.md.
/// </summary>
internal sealed class BlackboxFormatter : ITextFormatter
{
    private static readonly string[] Readable =
    [
        "TraceId", "RequestId", "UserId", "TenantId", "ClientIp", "ForwardedFor", "UserAgent", "Host", "Method",
        "Path", "StatusCode", "DurationMs", "Operation", "Success"
    ];

    private static readonly string[] Payload =
        ["Query", "Url", "RequestBody", "ResponseBody", "RequestHeaders", "ResponseHeaders", "Exception"];

    private static readonly JsonValueFormatter Values = new(typeTagName: null);

    private readonly BlackboxOptions _options;
    private readonly BlackboxEncryption _encryption;

    public BlackboxFormatter(BlackboxOptions options)
    {
        _options = options;
        _encryption = new BlackboxEncryption(options.Encryption.Key);
        if (!_encryption.HasKey)
            BlackboxFailures.Report("Blackbox:Encryption:Key is missing or is not Base64 of 32 bytes. Messages, bodies and errors are left out of the log file.");
    }

    public void Format(LogEvent logEvent, TextWriter output) =>
        output.WriteLine(ToDocument(logEvent).ToJsonString(BlackboxFile.Json));

    internal JsonObject ToDocument(LogEvent logEvent)
    {
        var properties = logEvent.Properties.ToDictionary(p => p.Key, p => ToJson(p.Value));
        var category = Take(properties, "EventCategory")?.ToString()
            ?? (logEvent.Exception is null ? "application" : "exception");

        var document = new JsonObject
        {
            ["EventId"] = Guid.NewGuid().ToString("N"),
            ["TimestampUtc"] = logEvent.Timestamp.UtcDateTime.ToString("O"),
            ["Severity"] = logEvent.Level.ToString(),
            ["Application"] = Take(properties, "Application") ?? _options.Application,
            ["Environment"] = _options.Environment,
            ["Server"] = Environment.MachineName,
            ["EventCategory"] = category,
            ["Collection"] = CollectionFor(category)
        };

        // ASP.NET Core names, set on every log event of a request.
        Rename(properties, "RequestPath", "Path");
        Rename(properties, "RequestMethod", "Method");
        Rename(properties, "SourceContext", "Operation");
        if (logEvent.TraceId is { } traceId)
            properties.TryAdd("TraceId", traceId.ToString());

        foreach (var name in Readable)
        {
            if (Take(properties, name) is { } value)
                document[name] = value;
        }

        document["Message"] = logEvent.RenderMessage();
        document["MessageTemplate"] = logEvent.MessageTemplate.Text;
        foreach (var name in Payload)
        {
            if (Take(properties, name) is { } value)
                document[name] = value;
        }
        if (logEvent.Exception is { } exception)
        {
            document["Exception"] = new JsonObject
            {
                ["Type"] = exception.GetType().FullName,
                ["Message"] = exception.Message,
                ["StackTrace"] = exception.ToString()
            };
        }
        if (properties.Count > 0)
            document["Properties"] = new JsonObject(properties);

        _encryption.Encrypt(document);
        return document;
    }

    private static string CollectionFor(string category) => category switch
    {
        "exception" => "api_exceptions",
        "database" => "database_operations",
        "security" => "security_events",
        "performance" => "performance_metrics",
        _ => "api_requests"
    };

    private static JsonNode? ToJson(LogEventPropertyValue value)
    {
        using var text = new StringWriter();
        Values.Format(value, text);
        return JsonNode.Parse(text.ToString());
    }

    private static JsonNode? Take(Dictionary<string, JsonNode?> properties, string name) =>
        properties.Remove(name, out var value) ? value : null;

    private static void Rename(Dictionary<string, JsonNode?> properties, string from, string to)
    {
        if (properties.Remove(from, out var value))
            properties.TryAdd(to, value);
    }
}
