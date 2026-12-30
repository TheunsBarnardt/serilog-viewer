# Blackbox log format and encryption

Shared contract. `Serilog.Sinks.Blackbox` (.NET) and `serilog-blackbox` (Node) write it; this viewer reads it.

A file holds one JSON object per line. `EventId`, `TimestampUtc`, `Severity`, `Application`, `Collection`, `TraceId`, `Path`, `StatusCode` and similar fields are readable, so events can be found without the key. These fields are encrypted together in `Enc`: `Query`, `Url`, `Message`, `MessageTemplate`, `RequestBody`, `ResponseBody`, `RequestHeaders`, `ResponseHeaders`, `SqlCommandText`, `SqlParameters`, `Exception`, `Properties`.

- AES-256-GCM, 32-byte Base64 key, 12-byte nonce, 16-byte tag
- AAD is UTF-8 `EventId`
- `Enc.data` is Base64 of `ciphertext || tag`
- Decrypt key is entered in Setup and stored in `%LOCALAPPDATA%\serilog-viewer\ui-prefs.json`
- If `Enc` is absent, read the event as it is. `PayloadOmitted: true` means the app had no valid key and left those fields out
- If decrypt fails, keep `TraceId` / path / status and set `DecryptError`

Fixture key: `AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=`
