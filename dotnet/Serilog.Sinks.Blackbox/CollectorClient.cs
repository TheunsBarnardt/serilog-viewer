using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace Serilog.Sinks.Blackbox;

public static class CollectorClient
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(5) };

    public static bool IsCollectorUrl(string? url, string collectorUrl)
    {
        if (string.IsNullOrWhiteSpace(url) || string.IsNullOrWhiteSpace(collectorUrl))
            return false;
        return url.StartsWith(collectorUrl.TrimEnd('/'), StringComparison.OrdinalIgnoreCase)
               || url.Contains("/v1/events", StringComparison.OrdinalIgnoreCase)
               || url.Contains("/v1/clef", StringComparison.OrdinalIgnoreCase);
    }

    public static async Task PostEventsAsync(BlackboxSinkOptions options, IReadOnlyList<Dictionary<string, object?>> events, CancellationToken cancellationToken)
    {
        if (events.Count == 0)
            return;

        try
        {
            var url = options.CollectorUrl.TrimEnd('/') + "/v1/events";
            using var request = new HttpRequestMessage(HttpMethod.Post, url);
            request.Content = new StringContent(JsonSerializer.Serialize(new { events }), Encoding.UTF8, "application/json");
            if (!string.IsNullOrWhiteSpace(options.WriteToken))
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", options.WriteToken);
            using var response = await Http.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                Console.Error.WriteLine($"Blackbox collector returned {(int)response.StatusCode}.");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Blackbox collector unavailable: " + ex.Message);
        }
    }
}
