using System.Net;
using Microsoft.AspNetCore.Http;
using Serilog.Sinks.Blackbox;
using Xunit;

namespace Serilog.Sinks.Blackbox.Tests;

public class ClientAddressTests
{
    [Theory]
    [InlineData("CF-Connecting-IP", "203.0.113.5", "203.0.113.5")]
    [InlineData("X-Forwarded-For", "203.0.113.5:51000, 172.68.0.1", "203.0.113.5")]
    [InlineData("X-Forwarded-For", "[2001:db8::1]:443", "2001:db8::1")]
    [InlineData("X-Forwarded-For", "2001:db8::1", "2001:db8::1")]
    [InlineData("X-Forwarded-For", "unknown", "10.0.0.4")]
    [InlineData("X-Other", "203.0.113.5", "10.0.0.4")]
    public void Prefers_the_visitor_over_the_proxy(string header, string value, string expected)
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("::ffff:10.0.0.4");
        context.Request.Headers[header] = value;

        Assert.Equal(expected, ClientAddress.Resolve(context));
    }
}
