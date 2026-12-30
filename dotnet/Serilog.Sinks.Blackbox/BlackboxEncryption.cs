using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Serilog.Sinks.Blackbox;

/// <summary>Encrypts the fields that can hold client data. The format is described in BLACKBOX-ENCRYPTION.md.</summary>
public sealed class BlackboxEncryption(string? base64Key)
{
    private static readonly string[] PayloadFields =
    [
        "Query", "Url", "Message", "MessageTemplate", "RequestBody", "ResponseBody", "RequestHeaders", "ResponseHeaders",
        "SqlCommandText", "SqlParameters", "Exception", "Properties"
    ];

    private const int TagBytes = 16;

    private readonly byte[]? _key = ParseKey(base64Key);

    /// <summary>False when the key is missing or is not Base64 of 32 bytes.</summary>
    public bool HasKey => _key is not null;

    /// <summary>
    /// Move the payload fields into <c>Enc</c>. Without a key they are left out, because they must never be written in readable form.
    /// </summary>
    public void Encrypt(JsonObject document)
    {
        var payload = new JsonObject();
        foreach (var name in PayloadFields)
        {
            if (document.Remove(name, out var value) && value is not null)
                payload[name] = value;
        }
        if (payload.Count == 0)
            return;

        if (_key is null)
        {
            document["PayloadOmitted"] = true;
            return;
        }

        var eventId = (string?)document["EventId"] ?? throw new ArgumentException("The document needs an EventId.", nameof(document));
        document["Enc"] = Encrypt(_key, eventId, payload.ToJsonString(), RandomNumberGenerator.GetBytes(12));
    }

    /// <summary>Put the fields in <c>Enc</c> back. Throws <see cref="CryptographicException"/> for the wrong key or changed data.</summary>
    public void Decrypt(JsonObject document)
    {
        if (_key is null || document["Enc"] is not JsonObject envelope)
            return;

        var data = Convert.FromBase64String((string)envelope["data"]!);
        if (data.Length < TagBytes)
            throw new CryptographicException("The encrypted data is too short.");
        var plaintext = new byte[data.Length - TagBytes];
        using (var aes = new AesGcm(_key, TagBytes))
        {
            aes.Decrypt(
                Convert.FromBase64String((string)envelope["nonce"]!),
                data.AsSpan(0, plaintext.Length),
                data.AsSpan(plaintext.Length),
                plaintext,
                Encoding.UTF8.GetBytes((string)document["EventId"]!));
        }

        document.Remove("Enc");
        foreach (var (name, value) in JsonNode.Parse(plaintext)!.AsObject())
            document[name] = value?.DeepClone();
    }

    internal static JsonObject Encrypt(byte[] key, string eventId, string payload, byte[] nonce)
    {
        var plaintext = Encoding.UTF8.GetBytes(payload);
        var data = new byte[plaintext.Length + TagBytes];
        using var aes = new AesGcm(key, TagBytes);
        aes.Encrypt(nonce, plaintext, data.AsSpan(0, plaintext.Length), data.AsSpan(plaintext.Length), Encoding.UTF8.GetBytes(eventId));
        return new JsonObject
        {
            ["v"] = 1,
            ["alg"] = "A256GCM",
            ["nonce"] = Convert.ToBase64String(nonce),
            ["data"] = Convert.ToBase64String(data)
        };
    }

    private static byte[]? ParseKey(string? text)
    {
        var key = new byte[32];
        return Convert.TryFromBase64String(text?.Trim() ?? "", key, out var length) && length == 32 ? key : null;
    }
}
