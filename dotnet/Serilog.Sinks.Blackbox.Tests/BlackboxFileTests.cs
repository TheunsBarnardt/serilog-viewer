using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Serilog;
using Serilog.Sinks.Blackbox;
using Xunit;

namespace Serilog.Sinks.Blackbox.Tests;

using File = System.IO.File;

public sealed class BlackboxFileTests : IDisposable
{
    // Public test key, shared with the viewer and Wealth.Online.Api.
    private const string Key = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "blackbox-" + Guid.NewGuid().ToString("N"));

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Fact]
    public void Encrypts_like_the_other_writers()
    {
        const string data = "Y70PYO2paajpADN2MjqpgfYZIyi7WsJIm+gUMicpqMunmT+26jjr1H65vZBAZISf99QQBsLkTvboCfHiXYaw2Q91MC5NVIgZk8vNkFqL69Y55V9A4DyoXHqGrqyE4/Qw6/2NscmYM8hs1cTgwDPMcRnun6rAqi0li1PAmAl9qegUkbjm2cUka+Hl5hMxXPo8X6VB1JkcqX+WenPjW9GiR3bK6Ok8+NciQLko6gSL1qlaL8W3L5huX0hqmiEZ6WXmc4OZowpUhsKx/bw45+b7oHgBiJy+HgpN8n/J/LfY91y26+ZMaa3ucPM6P4fgiSuFeA==";
        const string eventId = "a1b2c3d4e5f64789a1b2c3d4e5f64789";
        var envelope = new JsonObject { ["nonce"] = "ERERERERERERERER", ["data"] = data };
        Directory.CreateDirectory(_folder);

        var payload = Decrypt(eventId, envelope);
        var again = BlackboxEncryption.Encrypt(Convert.FromBase64String(Key), eventId, payload, Convert.FromBase64String("ERERERERERERERER"));

        Assert.Equal(data, again["data"]!.GetValue<string>());
    }

    [Fact]
    public void An_app_without_a_web_host_writes_encrypted_daily_files()
    {
        using (var log = new LoggerConfiguration()
                   .WriteTo.Blackbox("Nightly.Job", o => { o.LogPath = _folder; o.Encryption.Key = Key; })
                   .CreateLogger())
        {
            log.Error(new InvalidOperationException("client 12345"), "Failed for {Client}", "12345");
        }

        var file = Assert.Single(Directory.GetFiles(_folder));
        Assert.Equal($"blackbox-{DateTime.Now:yyyyMMdd}.json", Path.GetFileName(file));
        Assert.DoesNotContain("12345", File.ReadAllText(file));

        var line = Assert.Single(Lines());
        Assert.Equal("Nightly.Job", line["Application"]!.GetValue<string>());
        Assert.Equal("api_exceptions", line["Collection"]!.GetValue<string>());
        var payload = JsonNode.Parse(Decrypt(line["EventId"]!.GetValue<string>(), line["Enc"]!.AsObject()))!;
        Assert.Equal("client 12345", payload["Exception"]!["Message"]!.GetValue<string>());
        Assert.Equal("12345", payload["Properties"]!["Client"]!.GetValue<string>());
    }

    [Fact]
    public void Changed_data_cannot_be_decrypted()
    {
        Directory.CreateDirectory(_folder);
        var document = new JsonObject { ["EventId"] = "e1", ["Path"] = "/login", ["RequestBody"] = "secret" };
        var encryption = new BlackboxEncryption(Key);
        encryption.Encrypt(document);
        Assert.Null(document["RequestBody"]);

        var restored = document.DeepClone().AsObject();
        encryption.Decrypt(restored);
        Assert.Equal("secret", (string?)restored["RequestBody"]);

        document["EventId"] = "e2";
        Assert.ThrowsAny<CryptographicException>(() => encryption.Decrypt(document));
    }

    [Fact]
    public void An_app_can_write_its_own_documents()
    {
        using (var file = new BlackboxFile(new BlackboxOptions { LogPath = _folder, MaxFileBytes = 2000, Encryption = { Key = Key } }))
        {
            for (var i = 0; i < 10; i++)
                Assert.Null(file.Write(new JsonObject { ["EventId"] = $"e{i}", ["RequestBody"] = new string('x', 400) }));
            Assert.NotNull(file.Write(new JsonObject { ["RequestBody"] = "no id" }));
        }

        Assert.Equal(10, Lines().Count);
        Assert.True(Directory.GetFiles(_folder).Length > 1);
        Assert.All(Lines(), line => Assert.Null(line["RequestBody"]));
    }

    [Theory]
    [InlineData("")]
    [InlineData("c2hvcnQ=")]
    public void Without_a_valid_key_the_payload_is_left_out(string key)
    {
        using (var log = new LoggerConfiguration()
                   .WriteTo.Blackbox("Job", o => { o.LogPath = _folder; o.Encryption.Key = key; })
                   .CreateLogger())
        {
            log.Information("Secret {Client}", "12345");
        }

        var line = Assert.Single(Lines());
        Assert.True(line["PayloadOmitted"]!.GetValue<bool>());
        Assert.DoesNotContain("12345", line.ToJsonString());
    }

    [Fact]
    public async Task A_web_app_needs_three_lines()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Blackbox:LogPath"] = Path.Combine(_folder, "blackbox-.json"),
            ["Blackbox:Encryption:Key"] = Key
        });
        builder.AddBlackbox("Checkout.Api");
        await using (var app = builder.Build())
        {
            app.UseBlackbox();
            app.MapBlackboxEvents();
            app.MapPost("/orders", async (HttpRequest request, ILogger<BlackboxFileTests> log) =>
            {
                log.LogInformation("Order received");
                return Results.Text(await new StreamReader(request.Body).ReadToEndAsync());
            });
            app.MapGet("/boom", void () => throw new InvalidOperationException("boom"));
            await app.StartAsync();

            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            client.DefaultRequestHeaders.Add("CF-Connecting-IP", "203.0.113.5");
            // JsonContent is sent without a Content-Length.
            var echo = await client.PostAsJsonAsync("/orders?ref=9", new { card = "4111" });
            Assert.Equal("""{"card":"4111"}""", await echo.Content.ReadAsStringAsync());
            Assert.Equal(HttpStatusCode.InternalServerError, (await client.GetAsync("/boom")).StatusCode);

            var posted = await client.PostAsync("/blackbox/v1/events", new StringContent(
                """
                {"events":[{"@t":"2001-01-01T00:00:00Z","@l":"Error","@m":"HTTP GET /{x}","@x":"Error: offline","Application":"Checkout.Ui",
                "EventCategory":"security","UserId":"admin","ClientIp":"1.1.1.1","TraceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Screen":"cart"}]}
                """, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.Accepted, posted.StatusCode);
            var tooLarge = await client.PostAsync("/blackbox/v1/events", new StringContent(new string(' ', 300_000)));
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, tooLarge.StatusCode);
            await app.StopAsync();
        }

        Assert.DoesNotContain("4111", string.Concat(Directory.GetFiles(_folder).Select(File.ReadAllText)));
        var lines = Lines();

        var order = lines.Single(l => (string?)l["Path"] == "/orders" && l["StatusCode"] is not null);
        Assert.Equal(200, (int)order["StatusCode"]!);
        Assert.Equal("203.0.113.5", (string?)order["ClientIp"]);
        Assert.Equal("Checkout.Api", (string?)order["Application"]);
        var payload = Payload(order);
        Assert.Equal("""{"card":"4111"}""", (string?)payload["RequestBody"]);
        Assert.Equal("?ref=9", (string?)payload["Query"]);
        // The app's own log lines belong to the same trace.
        Assert.Contains(lines, l => l["StatusCode"] is null && (string?)l["TraceId"] == (string?)order["TraceId"]
                                    && (string?)Payload(l)["Message"] == "Order received");

        var boom = lines.Single(l => (string?)l["Path"] == "/boom" && l["StatusCode"] is not null);
        Assert.Equal(500, (int)boom["StatusCode"]!);
        Assert.Equal("api_exceptions", (string?)boom["Collection"]);

        var browser = lines.Single(l => (string?)l["Application"] == "Checkout.Ui");
        Assert.Equal("api_requests", (string?)browser["Collection"]);
        Assert.Equal("203.0.113.5", (string?)browser["ClientIp"]);
        Assert.Null(browser["UserId"]);
        Assert.Equal(new string('a', 32), (string?)browser["TraceId"]);
        Assert.True(DateTime.Parse((string)browser["TimestampUtc"]!).Year > 2001);
        Assert.Equal("Error: offline", (string?)Payload(browser)["Exception"]);
        Assert.Equal("HTTP GET /{x}", (string?)Payload(browser)["Message"]);
    }

    private List<JsonObject> Lines() =>
        Directory.GetFiles(_folder).SelectMany(File.ReadAllLines).Select(l => JsonNode.Parse(l)!.AsObject()).ToList();

    private static JsonNode Payload(JsonObject line) =>
        JsonNode.Parse(Decrypt((string)line["EventId"]!, line["Enc"]!.AsObject()))!;

    private static string Decrypt(string eventId, JsonObject envelope)
    {
        var data = Convert.FromBase64String((string)envelope["data"]!);
        var plaintext = new byte[data.Length - 16];
        using var aes = new AesGcm(Convert.FromBase64String(Key), 16);
        aes.Decrypt(Convert.FromBase64String((string)envelope["nonce"]!), data.AsSpan(0, plaintext.Length), data.AsSpan(plaintext.Length), plaintext, Encoding.UTF8.GetBytes(eventId));
        return Encoding.UTF8.GetString(plaintext);
    }
}
