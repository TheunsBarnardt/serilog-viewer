using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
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

    // Base64 is full of '+', which the default encoder writes as six characters.
    private static readonly JsonSerializerOptions Json = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static readonly JsonValueFormatter Values = new(typeTagName: null);

    private readonly BlackboxOptions _options;
    private readonly byte[]? _key;

    public BlackboxFormatter(BlackboxOptions options)
    {
        _options = options;
        _key = ParseKey(options.Encryption.Key);
        if (_key is null)
            BlackboxFailures.Report("Blackbox:Encryption:Key is missing or is not Base64 of 32 bytes. Messages, bodies and errors are left out of the log file.");
    }

    public void Format(LogEvent logEvent, TextWriter output) =>
        output.WriteLine(ToDocument(logEvent).ToJsonString(Json));

    internal JsonObject ToDocument(LogEvent logEvent)
    {
        var properties = logEvent.Properties.ToDictionary(p => p.Key, p => ToJson(p.Value));
        var category = Take(properties, "EventCategory")?.ToString()
            ?? (logEvent.Exception is null ? "application" : "exception");
        var eventId = Guid.NewGuid().ToString("N");

        var document = new JsonObject
        {
            ["EventId"] = eventId,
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

        var secret = new JsonObject
        {
            ["Message"] = logEvent.RenderMessage(),
            ["MessageTemplate"] = logEvent.MessageTemplate.Text
        };
        foreach (var name in Payload)
        {
            if (Take(properties, name) is { } value)
                secret[name] = value;
        }
        if (logEvent.Exception is { } exception)
        {
            secret["Exception"] = new JsonObject
            {
                ["Type"] = exception.GetType().FullName,
                ["Message"] = exception.Message,
                ["StackTrace"] = exception.ToString()
            };
        }
        if (properties.Count > 0)
            secret["Properties"] = new JsonObject(properties);

        if (_key is null)
            document["PayloadOmitted"] = true;
        else
            document["Enc"] = Encrypt(_key, eventId, secret.ToJsonString(), RandomNumberGenerator.GetBytes(12));
        return document;
    }

    internal static JsonObject Encrypt(byte[] key, string eventId, string payload, byte[] nonce)
    {
        var plaintext = Encoding.UTF8.GetBytes(payload);
        var data = new byte[plaintext.Length + 16];
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, plaintext, data.AsSpan(0, plaintext.Length), data.AsSpan(plaintext.Length), Encoding.UTF8.GetBytes(eventId));
        return new JsonObject
        {
            ["v"] = 1,
            ["alg"] = "A256GCM",
            ["nonce"] = Convert.ToBase64String(nonce),
            ["data"] = Convert.ToBase64String(data)
        };
    }

    internal static byte[]? ParseKey(string? text)
    {
        var key = new byte[32];
        return Convert.TryFromBase64String(text?.Trim() ?? "", key, out var length) && length == 32 ? key : null;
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
