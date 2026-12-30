# Blackbox payload encryption

Shared contract for the Blackbox collector and this viewer. The collector encrypts payloads; the viewer decrypts them.

- AES-256-GCM, 32-byte Base64 key, 12-byte nonce, 16-byte tag
- AAD is UTF-8 `EventId`
- `Enc.data` is Base64 of `ciphertext || tag`
- Decrypt key is entered in Setup and stored in `%LOCALAPPDATA%\serilog-viewer\ui-prefs.json`
- If `Enc` is absent, treat the document as legacy plaintext
- If decrypt fails, keep `TraceId` / path / status and set `DecryptError`

Fixture key: `AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=`
