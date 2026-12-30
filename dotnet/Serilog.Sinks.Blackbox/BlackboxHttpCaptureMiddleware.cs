using System.Diagnostics;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Http;
using Serilog.Events;

namespace Serilog.Sinks.Blackbox;

internal sealed class BlackboxHttpCaptureMiddleware(RequestDelegate next, BlackboxWriter writer)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value ?? "";
        if (path.EndsWith("/v1/events", StringComparison.OrdinalIgnoreCase) || HttpMethods.IsOptions(context.Request.Method))
        {
            await next(context);
            return;
        }

        context.Response.OnStarting(() =>
        {
            context.Response.Headers["X-Request-Id"] = context.TraceIdentifier;
            return Task.CompletedTask;
        });

        var requestBody = await ReadBodyAsync(context.Request, writer.Options.MaxBodyBytes, context.RequestAborted);
        var started = Stopwatch.GetTimestamp();
        Exception? error = null;
        try
        {
            await next(context);
        }
        catch (Exception ex)
        {
            error = ex;
            throw;
        }
        finally
        {
            Record(context, path, requestBody, Stopwatch.GetElapsedTime(started), error);
        }
    }

    private void Record(HttpContext context, string path, string? requestBody, TimeSpan elapsed, Exception? error)
    {
        var request = context.Request;
        var aborted = error is OperationCanceledException && context.RequestAborted.IsCancellationRequested;
        // The server sets the status of an unhandled error only after this middleware has finished.
        var status = error switch
        {
            null => context.Response.StatusCode,
            _ when aborted => StatusCodes.Status499ClientClosedRequest,
            _ when context.Response.HasStarted => context.Response.StatusCode,
            BadHttpRequestException bad => bad.StatusCode,
            _ => StatusCodes.Status500InternalServerError
        };
        var failed = status >= 500 || error is not null && !aborted;

        writer.Logger
            .ForContext("EventCategory", error is null || aborted ? "api_request" : "exception")
            .ForContext("RequestId", context.TraceIdentifier)
            .ForContext("UserId", context.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? context.User.FindFirstValue("sub") ?? context.User.Identity?.Name)
            .ForContext("ClientIp", ClientAddress.Resolve(context))
            .ForContext("ForwardedFor", Header(request, "X-Forwarded-For"))
            .ForContext("UserAgent", Header(request, "User-Agent"))
            .ForContext("Host", request.Host.Value)
            .ForContext("Query", request.QueryString.HasValue ? request.QueryString.Value : null)
            .ForContext("DurationMs", elapsed.TotalMilliseconds)
            .ForContext("Success", !failed)
            .ForContext("RequestBody", requestBody)
            .Write(
                failed ? LogEventLevel.Error : LogEventLevel.Information,
                aborted ? null : error,
                "HTTP {Method} {Path} responded {StatusCode}",
                request.Method, path, status);
    }

    private static string? Header(HttpRequest request, string name) =>
        request.Headers.TryGetValue(name, out var value) ? value.ToString() : null;

    private static async Task<string?> ReadBodyAsync(HttpRequest request, int limit, CancellationToken cancellationToken)
    {
        // Reading the body fixes the server's size limit, so uploads must be left alone for the app to raise it.
        if (request.ContentLength == 0 || !IsText(request.ContentType))
            return null;
        if (request.ContentLength > limit)
            return $"[not recorded: {request.ContentLength} bytes]";

        request.EnableBuffering();
        var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while (buffer.Length <= limit && (read = await request.Body.ReadAsync(chunk, cancellationToken)) > 0)
            buffer.Write(chunk, 0, read);
        request.Body.Position = 0;

        if (buffer.Length == 0)
            return null;
        return buffer.Length > limit
            ? $"[not recorded: more than {limit} bytes]"
            : Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    private static bool IsText(string? contentType) =>
        contentType is not null
        && (contentType.StartsWith("text/", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("json", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("xml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase));
}
