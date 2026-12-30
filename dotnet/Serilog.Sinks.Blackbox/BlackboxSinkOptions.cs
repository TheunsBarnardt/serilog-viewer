namespace Serilog.Sinks.Blackbox;

public sealed class BlackboxSinkOptions
{
    public string CollectorUrl { get; set; } = "http://127.0.0.1:4319";
    public string? WriteToken { get; set; }
    public string Application { get; set; } = "";
    public int BatchSize { get; set; } = 50;
    public TimeSpan FlushInterval { get; set; } = TimeSpan.FromMilliseconds(400);
}
