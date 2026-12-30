using System.Net;
using Microsoft.AspNetCore.Http;

namespace Serilog.Sinks.Blackbox;

/// <summary>
/// The caller's address for logging. Behind a proxy the connection address is the proxy, so its headers come first.
/// A caller that bypasses the proxy can fake these headers: do not use this for access control.
/// </summary>
public static class ClientAddress
{
    private static readonly string[] Headers = ["CF-Connecting-IP", "True-Client-IP", "X-Forwarded-For"];

    public static string? Resolve(HttpContext? context)
    {
        if (context is null)
            return null;

        foreach (var header in Headers)
        {
            var first = context.Request.Headers[header].ToString().Split(',')[0].Trim();
            // IPEndPoint also accepts "address:port", which IIS writes.
            if (first.IndexOfAny(['.', ':']) >= 0 && IPEndPoint.TryParse(first, out var endpoint))
                return Format(endpoint.Address);
        }

        return context.Connection.RemoteIpAddress is { } remote ? Format(remote) : null;
    }

    private static string Format(IPAddress address) =>
        (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
}
