using System.Diagnostics;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Serilog.Core;
using Serilog.Events;
using Serilog.Parsing;

namespace Serilog.Sinks.Blackbox;

/// <summary>
/// Writes events posted by the serilog-blackbox npm package. Anyone can post here, so the size is limited, the caller's
/// address comes from the request, and the event cannot claim to be a security event or to come from a known user.
/// </summary>
internal static class BrowserEvents
{
    private const int MaxBytes = 256 * 1024;
    private const int MaxEvents = 50;

    private static readonly string[] Copied =
        ["Application", "Url", "Path", "RequestPath", "Method", "RequestMethod", "StatusCode", "DurationMs", "RequestBody", "ResponseBody", "Exception"];

    private static readonly string[] Ignored =
        ["@t", "@l", "@mt", "@m", "@x", "TraceId", "EventCategory", "ClientIp", "UserId", "Properties"];

    public static async Task HandleAsync(HttpContext context, Logger logger)
    {
        if (context.Request.ContentLength is not { } length)
        {
            context.Response.StatusCode = StatusCodes.Status411LengthRequired;
            return;
        }
        if (length > MaxBytes)
        {
            context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            return;
        }

        try
        {
            using var body = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: context.RequestAborted);
            if (body.RootElement.ValueKind != JsonValueKind.Object
                || !body.RootElement.TryGetProperty("events", out var events)
                || events.ValueKind != JsonValueKind.Array
                || events.GetArrayLength() > MaxEvents)
            {
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }

            var clientIp = ClientAddress.Resolve(context);
            foreach (var item in events.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object)
                    logger.Write(ToLogEvent(item, clientIp));
            }
            context.Response.StatusCode = StatusCodes.Status202Accepted;
        }
        catch (JsonException)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
        }
    }

    internal static LogEvent ToLogEvent(JsonElement item, string? clientIp)
    {
        var now = DateTimeOffset.UtcNow;
        var timestamp = DateTimeOffset.TryParse(Text(item, "@t"), out var sent) && (now - sent).Duration() < TimeSpan.FromDays(1)
            ? sent
            : now;
        var level = Enum.TryParse<LogEventLevel>(Text(item, "@l"), ignoreCase: true, out var parsed) && Enum.IsDefined(parsed)
            ? parsed
            : LogEventLevel.Information;
        var category = Text(item, "EventCategory");
        if (category is not ("exception" or "api_request"))
            category = "application";

        var properties = new List<LogEventProperty>
        {
            Property("EventCategory", category),
            Property("Source", "client"),
            Property("ClientIp", clientIp)
        };
        if (Text(item, "@x") is { } error)
            properties.Add(Property("Exception", error));

        var traceId = Text(item, "TraceId") is { Length: 32 } id && id.All(char.IsAsciiHexDigit)
            ? ActivityTraceId.CreateFromString(id.ToLowerInvariant().AsSpan())
            : default;

        var other = new List<LogEventProperty>();
        foreach (var field in item.EnumerateObject())
        {
            if (Copied.Contains(field.Name) && properties.All(p => p.Name != field.Name))
                properties.Add(new LogEventProperty(field.Name, Value(field.Value)));
            else if (!Ignored.Contains(field.Name) && !Copied.Contains(field.Name) && LogEventProperty.IsValidName(field.Name))
                other.Add(new LogEventProperty(field.Name, Value(field.Value)));
        }
        if (other.Count > 0)
            properties.Add(new LogEventProperty("Client", new StructureValue(other)));
        // Kept apart from the fields the server knows to be true.
        foreach (var name in (string[])["ClientIp", "UserId"])
        {
            if (Text(item, name) is { } reported)
                properties.Add(Property("Reported" + name, reported));
        }

        // The text is not a template: braces in it must stay as they are.
        var message = Text(item, "@m") ?? Text(item, "@mt") ?? "Client event";
        var template = new MessageTemplate(message, [new TextToken(message)]);
        return traceId == default
            ? new LogEvent(timestamp, level, null, template, properties)
            : new LogEvent(timestamp, level, null, template, properties, traceId, default);
    }

    private static LogEventProperty Property(string name, string? value) => new(name, new ScalarValue(value));

    private static string? Text(JsonElement item, string name) =>
        item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static LogEventPropertyValue Value(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => new ScalarValue(value.GetString()),
        JsonValueKind.Number => new ScalarValue(value.TryGetInt64(out var whole) ? whole : value.GetDouble()),
        JsonValueKind.True => new ScalarValue(true),
        JsonValueKind.False => new ScalarValue(false),
        JsonValueKind.Null or JsonValueKind.Undefined => new ScalarValue(null),
        _ => new ScalarValue(value.GetRawText())
    };
}
