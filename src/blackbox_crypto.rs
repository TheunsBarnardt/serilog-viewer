//! AES-256-GCM decrypt for Blackbox `Enc` envelopes. See BLACKBOX-ENCRYPTION.md.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{Map, Value};
use std::sync::RwLock;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Key from Setup, and how often it changed. Loaded files remember that number, so a new key
/// reads them again.
static CURRENT: RwLock<(String, u64)> = RwLock::new((String::new(), 0));

pub fn set_decrypt_key(key: &str) {
    let mut current = CURRENT.write().unwrap_or_else(|e| e.into_inner());
    if current.0 != key.trim() {
        *current = (key.trim().to_string(), current.1 + 1);
    }
}

pub fn decrypt_key() -> String {
    CURRENT.read().unwrap_or_else(|e| e.into_inner()).0.clone()
}

pub fn key_version() -> u64 {
    CURRENT.read().unwrap_or_else(|e| e.into_inner()).1
}

pub fn decrypt_object(obj: &mut Map<String, Value>, decrypt_key: &str) -> Result<(), String> {
    let Some(enc) = obj.get("Enc").cloned() else {
        return Ok(());
    };
    if enc.is_null() {
        obj.remove("Enc");
        return Ok(());
    }

    if decrypt_key.trim().is_empty() {
        obj.remove("Enc");
        obj.insert(
            "DecryptError".into(),
            Value::String("Blackbox decrypt key is missing.".into()),
        );
        return Err("Blackbox decrypt key is missing.".into());
    }

    match decrypt_envelope(obj, &enc, decrypt_key) {
        Ok(payload) => {
            obj.remove("Enc");
            if let Some(map) = payload.as_object() {
                for (key, value) in map {
                    obj.insert(key.clone(), value.clone());
                }
            }
            Ok(())
        }
        Err(err) => {
            obj.remove("Enc");
            obj.insert("DecryptError".into(), Value::String(err.clone()));
            Err(err)
        }
    }
}

fn decrypt_envelope(
    obj: &Map<String, Value>,
    enc: &Value,
    decrypt_key: &str,
) -> Result<Value, String> {
    let enc = enc
        .as_object()
        .ok_or_else(|| "Blackbox Enc envelope is malformed.".to_string())?;
    let version = enc.get("v").and_then(|v| v.as_i64()).unwrap_or(0);
    let alg = enc.get("alg").and_then(|v| v.as_str()).unwrap_or("");
    if version != 1 || alg != "A256GCM" {
        return Err("Unsupported Blackbox encryption envelope.".into());
    }

    let event_id = obj
        .get("EventId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Blackbox EventId is required to decrypt a payload.".to_string())?;
    let nonce = decode_b64(enc.get("nonce").and_then(|v| v.as_str()).unwrap_or(""))?;
    let data = decode_b64(enc.get("data").and_then(|v| v.as_str()).unwrap_or(""))?;
    if nonce.len() != NONCE_LEN || data.len() < TAG_LEN {
        return Err("Blackbox encryption envelope is malformed.".into());
    }

    let key = decode_key(decrypt_key)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| "Blackbox decrypt key is invalid.".to_string())?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &data,
                aad: event_id.as_bytes(),
            },
        )
        .map_err(|_| "Blackbox payload decrypt failed.".to_string())?;

    serde_json::from_slice(&plaintext).map_err(|_| "Blackbox payload JSON is invalid.".to_string())
}

fn decode_key(decrypt_key: &str) -> Result<Vec<u8>, String> {
    let key = STANDARD
        .decode(decrypt_key.trim())
        .map_err(|_| "Blackbox decrypt key must be Base64.".to_string())?;
    if key.len() != KEY_LEN {
        return Err("Blackbox decrypt key must decode to 32 bytes.".into());
    }
    Ok(key)
}

fn decode_b64(value: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(value.trim())
        .map_err(|_| "Blackbox encryption envelope is malformed.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn decrypt_document(doc: &mut Value, key: &str) -> Result<(), String> {
        decrypt_object(doc.as_object_mut().unwrap(), key)
    }

    const KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
    const EVENT_ID: &str = "a1b2c3d4e5f64789a1b2c3d4e5f64789";
    const NONCE: &str = "ERERERERERERERER";
    // Filled from the API fixture after the C# encryptor emits ciphertext.
    const DATA: &str = "Y70PYO2paajpADN2MjqpgfYZIyi7WsJIm+gUMicpqMunmT+26jjr1H65vZBAZISf99QQBsLkTvboCfHiXYaw2Q91MC5NVIgZk8vNkFqL69Y55V9A4DyoXHqGrqyE4/Qw6/2NscmYM8hs1cTgwDPMcRnun6rAqi0li1PAmAl9qegUkbjm2cUka+Hl5hMxXPo8X6VB1JkcqX+WenPjW9GiR3bK6Ok8+NciQLko6gSL1qlaL8W3L5huX0hqmiEZ6WXmc4OZowpUhsKx/bw45+b7oHgBiJy+HgpN8n/J/LfY91y26+ZMaa3ucPM6P4fgiSuFeA==";

    fn encrypted_doc(data: &str) -> Value {
        json!({
            "EventId": EVENT_ID,
            "TraceId": "00-abc",
            "Path": "/Auth/Account/Login",
            "Method": "POST",
            "StatusCode": 200,
            "Enc": {
                "v": 1,
                "alg": "A256GCM",
                "nonce": NONCE,
                "data": data
            }
        })
    }

    #[test]
    fn decrypts_api_fixture() {
        if DATA.is_empty() {
            return;
        }
        let mut doc = encrypted_doc(DATA);
        decrypt_document(&mut doc, KEY).unwrap();
        assert_eq!(doc["Query"], "password=secret");
        assert_eq!(doc["RequestBody"], "{\"password\":\"secret\"}");
        assert_eq!(doc["RequestHeaders"]["Authorization"], "Bearer raw-token");
        assert!(doc.get("Enc").is_none());
    }

    #[test]
    fn missing_key_keeps_investigation_fields() {
        let mut doc = encrypted_doc("AAAA");
        let err = decrypt_document(&mut doc, "").unwrap_err();
        assert!(err.contains("missing"));
        assert_eq!(doc["TraceId"], "00-abc");
        assert_eq!(doc["Path"], "/Auth/Account/Login");
        assert!(doc.get("RequestBody").is_none());
        assert_eq!(doc["DecryptError"], "Blackbox decrypt key is missing.");
    }

    #[test]
    fn legacy_plaintext_document_is_unchanged() {
        let mut doc = json!({
            "EventId": EVENT_ID,
            "TraceId": "00-abc",
            "RequestBody": "{\"password\":\"secret\"}"
        });
        decrypt_document(&mut doc, KEY).unwrap();
        assert_eq!(doc["RequestBody"], "{\"password\":\"secret\"}");
    }

    #[test]
    fn tampered_ciphertext_fails() {
        if DATA.is_empty() {
            return;
        }
        let mut bytes = STANDARD.decode(DATA).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let mut doc = encrypted_doc(&STANDARD.encode(bytes));
        assert!(decrypt_document(&mut doc, KEY).is_err());
        assert!(doc.get("RequestBody").is_none());
        assert_eq!(doc["TraceId"], "00-abc");
    }
}
