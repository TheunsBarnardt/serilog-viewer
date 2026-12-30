using System.Diagnostics;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Serilog.Sinks.Blackbox;

public sealed class BlackboxHttpCaptureMiddleware
{
    private readonly RequestDelegate _next;
    private readonly BlackboxSinkOptions _options;

    public BlackboxHttpCaptureMiddleware(RequestDelegate next, BlackboxSinkOptions options)
    {
        _next = next;
        _options = options;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value ?? "";
        if (CollectorClient.IsCollectorUrl(path, _options.CollectorUrl)
            || path.Equals("/health/blackbox", StringComparison.OrdinalIgnoreCase)
            || path.Equals("/health", StringComparison.OrdinalIgnoreCase) && context.Request.Host.Port == 4319)
        {
            await _next(context);
            return;
        }

        var incoming = context.Request.Headers["traceparent"].ToString();
        var traceId = ParseTraceId(incoming) ?? Activity.Current?.TraceId.ToString() ?? Guid.NewGuid().ToString("N");
        context.Response.OnStarting(() =>
        {
            context.Response.Headers["X-Request-Id"] = context.TraceIdentifier;
            context.Response.Headers["traceparent"] = $"00-{traceId}-0000000000000000-01";
            return Task.CompletedTask;
        });

        context.Request.EnableBuffering();
        string? requestBody = null;
        if (context.Request.ContentLength is > 0)
        {
            using var reader = new StreamReader(context.Request.Body, leaveOpen: true);
            requestBody = await reader.ReadToEndAsync();
            context.Request.Body.Position = 0;
        }

        var started = Stopwatch.GetTimestamp();
        Exception? error = null;
        try
        {
            await _next(context);
        }
        catch (Exception ex)
        {
            error = ex;
            throw;
        }
        finally
        {
            try
            {
                var logger = context.RequestServices.GetService<Serilog.ILogger>() ?? Serilog.Log.Logger;
                logger = logger
                    .ForContext("TraceId", traceId)
                    .ForContext("RequestId", context.TraceIdentifier)
                    .ForContext("RequestMethod", context.Request.Method)
                    .ForContext("RequestPath", path)
                    .ForContext("Path", path)
                    .ForContext("Method", context.Request.Method)
                    .ForContext("Query", context.Request.QueryString.Value)
                    .ForContext("StatusCode", context.Response.StatusCode)
                    .ForContext("DurationMs", Stopwatch.GetElapsedTime(started).TotalMilliseconds)
                    .ForContext("ClientIp", ClientAddress.Resolve(context))
                    .ForContext("ForwardedFor", context.Request.Headers["X-Forwarded-For"].ToString())
                    .ForContext("RequestBody", requestBody)
                    .ForContext("EventCategory", error is null ? "api_request" : "exception");

                if (error is not null)
                    logger.Error(error, "HTTP {RequestMethod} {RequestPath} failed", context.Request.Method, path);
                else
                    logger.Information("HTTP {RequestMethod} {RequestPath} responded {StatusCode}", context.Request.Method, path, context.Response.StatusCode);
            }
            catch
            {
                // Never fail the request because logging failed.
            }
        }
    }

    private static string? ParseTraceId(string traceparent)
    {
        var parts = traceparent.Split('-');
        return parts.Length >= 2 && parts[1].Length == 32 ? parts[1] : null;
    }
}

public static class BlackboxApplicationBuilderExtensions
{
    public static IApplicationBuilder UseBlackboxHttpCapture(this IApplicationBuilder app, string collectorUrl = "http://127.0.0.1:4319")
    {
        return app.UseMiddleware<BlackboxHttpCaptureMiddleware>(new BlackboxSinkOptions { CollectorUrl = collectorUrl });
    }
}
