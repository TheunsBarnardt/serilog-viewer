using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Serilog.Core;
using Serilog.Events;
using Serilog.Sinks.Blackbox;

namespace Serilog;

/// <summary>
/// The Blackbox file only. Request bodies and browser events go here and not through the app's logger,
/// so they never reach the console or another sink in readable form.
/// </summary>
internal sealed class BlackboxWriter(BlackboxOptions options) : IDisposable
{
    public BlackboxOptions Options { get; } = options;

    public Logger Logger { get; } = new LoggerConfiguration()
        .MinimumLevel.Verbose()
        .WriteTo.Blackbox(options)
        .CreateLogger();

    public void Dispose() => Logger.Dispose();
}

public static class BlackboxHostExtensions
{
    /// <summary>
    /// Log to the console and to daily Blackbox files. Levels and extra sinks can be set in the <c>Serilog</c> section
    /// or with <paramref name="configure"/>.
    /// </summary>
    public static T AddBlackbox<T>(this T builder, string? application = null, Action<LoggerConfiguration>? configure = null)
        where T : IHostApplicationBuilder
    {
        var options = BlackboxOptions.Load(
            builder.Configuration,
            application ?? builder.Configuration["Blackbox:Application"] ?? builder.Environment.ApplicationName,
            builder.Environment.EnvironmentName);
        builder.Services.AddSingleton(_ => new BlackboxWriter(options));
        builder.Services.AddSerilog((services, logging) =>
        {
            logging
                .MinimumLevel.Information()
                .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
                .MinimumLevel.Override("System", LogEventLevel.Warning)
                .Enrich.FromLogContext()
                .WriteTo.Console()
                .WriteTo.Logger(services.GetRequiredService<BlackboxWriter>().Logger);
            logging.ReadFrom.Configuration(builder.Configuration);
            configure?.Invoke(logging);
        });
        return builder;
    }

    /// <summary>Record every request. Call it before the other middleware.</summary>
    public static IApplicationBuilder UseBlackbox(this IApplicationBuilder app) =>
        app.UseMiddleware<BlackboxHttpCaptureMiddleware>(Writer(app.ApplicationServices));

    /// <summary>Accept events from a browser app at <c>{pattern}/v1/events</c>, without sign-in.</summary>
    public static IEndpointConventionBuilder MapBlackboxEvents(this IEndpointRouteBuilder endpoints, string pattern = "/blackbox")
    {
        var writer = Writer(endpoints.ServiceProvider);
        return endpoints
            .MapPost(pattern.TrimEnd('/') + "/v1/events", context => BrowserEvents.HandleAsync(context, writer.Logger))
            .AllowAnonymous();
    }

    private static BlackboxWriter Writer(IServiceProvider services) =>
        services.GetService<BlackboxWriter>()
        ?? throw new InvalidOperationException("Call builder.AddBlackbox() before the app is built.");
}
