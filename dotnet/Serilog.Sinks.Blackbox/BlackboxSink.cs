using System.Threading.Channels;
using Serilog.Core;
using Serilog.Events;

namespace Serilog.Sinks.Blackbox;

public sealed class BlackboxSink : ILogEventSink, IDisposable
{
    private readonly BlackboxSinkOptions _options;
    private readonly Channel<LogEvent> _channel;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _pump;

    public BlackboxSink(BlackboxSinkOptions options)
    {
        _options = options;
        _channel = Channel.CreateBounded<LogEvent>(new BoundedChannelOptions(10_000)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
            SingleReader = true
        });
        _pump = Task.Run(PumpAsync);
    }

    public void Emit(LogEvent logEvent)
    {
        if (ShouldSkip(logEvent))
            return;
        _channel.Writer.TryWrite(logEvent);
    }

    public void Dispose()
    {
        _channel.Writer.TryComplete();
        _cts.Cancel();
        try { _pump.Wait(TimeSpan.FromSeconds(2)); } catch { /* ignore */ }
        _cts.Dispose();
    }

    private bool ShouldSkip(LogEvent logEvent)
    {
        var rendered = logEvent.RenderMessage();
        if (CollectorClient.IsCollectorUrl(rendered, _options.CollectorUrl))
            return true;
        if (logEvent.Properties.TryGetValue("RequestPath", out var path)
            && CollectorClient.IsCollectorUrl(path.ToString().Trim('"'), _options.CollectorUrl))
            return true;
        if (logEvent.Properties.TryGetValue("Path", out var blackboxPath)
            && CollectorClient.IsCollectorUrl(blackboxPath.ToString().Trim('"'), _options.CollectorUrl))
            return true;
        return false;
    }

    private async Task PumpAsync()
    {
        var batch = new List<Dictionary<string, object?>>(_options.BatchSize);
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                timeout.CancelAfter(_options.FlushInterval);
                try
                {
                    while (batch.Count < _options.BatchSize && await _channel.Reader.WaitToReadAsync(timeout.Token).ConfigureAwait(false))
                    {
                        while (batch.Count < _options.BatchSize && _channel.Reader.TryRead(out var item))
                            batch.Add(ToClef(item));
                    }
                }
                catch (OperationCanceledException) when (!_cts.IsCancellationRequested)
                {
                }

                if (batch.Count > 0)
                {
                    await CollectorClient.PostEventsAsync(_options, batch, CancellationToken.None).ConfigureAwait(false);
                    batch.Clear();
                }
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Blackbox sink pump failed: " + ex.Message);
            }
        }
    }

    private Dictionary<string, object?> ToClef(LogEvent logEvent)
    {
        var evt = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
        {
            ["@t"] = logEvent.Timestamp.UtcDateTime.ToString("O"),
            ["@l"] = logEvent.Level.ToString(),
            ["@mt"] = logEvent.MessageTemplate.Text,
            ["@m"] = logEvent.RenderMessage(),
            ["Application"] = string.IsNullOrWhiteSpace(_options.Application) ? null : _options.Application
        };
        if (logEvent.Exception is not null)
        {
            evt["@x"] = logEvent.Exception.ToString();
            evt["EventCategory"] = "exception";
        }
        if (logEvent.TraceId is not null)
            evt["@tr"] = logEvent.TraceId.ToString();
        if (logEvent.SpanId is not null)
            evt["@sp"] = logEvent.SpanId.ToString();

        foreach (var property in logEvent.Properties)
            evt[property.Key] = property.Value.ToString().Trim('"');

        return evt;
    }
}
