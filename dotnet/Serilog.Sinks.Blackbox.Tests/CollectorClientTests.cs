using Serilog.Sinks.Blackbox;
using Xunit;

namespace Serilog.Sinks.Blackbox.Tests;

public class CollectorClientTests
{
    [Fact]
    public void Collector_urls_are_skipped()
    {
        Assert.True(CollectorClient.IsCollectorUrl("http://127.0.0.1:4319/v1/events", "http://127.0.0.1:4319"));
        Assert.True(CollectorClient.IsCollectorUrl("/v1/clef", "http://127.0.0.1:4319"));
        Assert.False(CollectorClient.IsCollectorUrl("/Auth/Account/Login", "http://127.0.0.1:4319"));
    }
}
