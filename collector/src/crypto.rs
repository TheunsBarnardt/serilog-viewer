//! AES-256-GCM payload encryption matching BLACKBOX-ENCRYPTION.md.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use serde_json::{Map, Value};

pub const PAYLOAD_FIELDS: &[&str] = &[
    "Query",
    "Url",
    "Message",
    "RequestBody",
    "ResponseBody",
    "RequestHeaders",
    "ResponseHeaders",
    "SqlCommandText",
    "SqlParameters",
    "Exception",
    "Properties",
];

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

pub fn parse_key(base64_key: &str) -> Result<Vec<u8>, String> {
    let key = STANDARD
        .decode(base64_key.trim())
        .map_err(|_| "Blackbox encryption key must be Base64.".to_string())?;
    if key.len() != KEY_LEN {
        return Err("Blackbox encryption key must decode to 32 bytes.".into());
    }
    Ok(key)
}

pub fn encrypt_document(doc: &mut Map<String, Value>, key: &[u8]) -> Result<(), String> {
    encrypt_document_with_nonce(doc, key, None)
}

pub fn encrypt_document_with_nonce(
    doc: &mut Map<String, Value>,
    key: &[u8],
    nonce: Option<&[u8]>,
) -> Result<(), String> {
    if doc.contains_key("Enc") {
        return Ok(());
    }

    let mut bag = Map::new();
    for field in PAYLOAD_FIELDS {
        if let Some(value) = doc.remove(*field) {
            if !value.is_null() {
                bag.insert((*field).to_string(), value);
            }
        }
    }
    if bag.is_empty() {
        return Ok(());
    }

    let event_id = doc
        .get("EventId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Blackbox EventId is required to encrypt a payload.".to_string())?
        .to_string();

    let plaintext = serde_json::to_vec(&Value::Object(bag))
        .map_err(|e| format!("Blackbox payload JSON failed: {e}"))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    if let Some(fixed) = nonce {
        if fixed.len() != NONCE_LEN {
            return Err("Blackbox nonce must be 12 bytes.".into());
        }
        nonce_bytes.copy_from_slice(fixed);
    } else {
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
    }

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Blackbox encryption key is invalid.")?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: event_id.as_bytes(),
            },
        )
        .map_err(|_| "Blackbox payload encrypt failed.".to_string())?;

    let mut enc = Map::new();
    enc.insert("v".into(), Value::from(1));
    enc.insert("alg".into(), Value::String("A256GCM".into()));
    enc.insert("nonce".into(), Value::String(STANDARD.encode(nonce_bytes)));
    enc.insert("data".into(), Value::String(STANDARD.encode(ciphertext)));
    doc.insert("Enc".into(), Value::Object(enc));
    Ok(())
}

pub fn decrypt_document(doc: &mut Map<String, Value>, key: &[u8]) -> Result<(), String> {
    let Some(enc) = doc.get("Enc").cloned() else {
        return Ok(());
    };
    let enc = enc
        .as_object()
        .ok_or_else(|| "Blackbox Enc envelope is malformed.".to_string())?;
    let event_id = doc
        .get("EventId")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Blackbox EventId is required to decrypt a payload.".to_string())?;
    let nonce = STANDARD
        .decode(enc.get("nonce").and_then(|v| v.as_str()).unwrap_or(""))
        .map_err(|_| "Blackbox encryption envelope is malformed.".to_string())?;
    let data = STANDARD
        .decode(enc.get("data").and_then(|v| v.as_str()).unwrap_or(""))
        .map_err(|_| "Blackbox encryption envelope is malformed.".to_string())?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Blackbox encryption key is invalid.")?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &data,
                aad: event_id.as_bytes(),
            },
        )
        .map_err(|_| "Blackbox payload decrypt failed.".to_string())?;
    let payload: Value = serde_json::from_slice(&plaintext)
        .map_err(|_| "Blackbox payload JSON is invalid.".to_string())?;
    if let Some(map) = payload.as_object() {
        for (k, v) in map {
            doc.insert(k.clone(), v.clone());
        }
    }
    doc.remove("Enc");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
    const EVENT_ID: &str = "a1b2c3d4e5f64789a1b2c3d4e5f64789";

    #[test]
    fn encrypts_fixture_payload_and_decrypts() {
        let key = parse_key(KEY).unwrap();
        let mut doc = json!({
            "EventId": EVENT_ID,
            "TraceId": "00-abc",
            "Path": "/Auth/Account/Login",
            "Method": "POST",
            "StatusCode": 200,
            "Query": "password=secret",
            "RequestBody": "{\"password\":\"secret\"}",
            "ResponseBody": "response-body",
            "RequestHeaders": {"Authorization": "Bearer raw-token"},
            "ResponseHeaders": {"X-Test": "yes"},
            "Message": "HTTP request completed."
        })
        .as_object()
        .unwrap()
        .clone();

        encrypt_document(&mut doc, &key).unwrap();
        assert!(doc.contains_key("Enc"));
        assert!(!doc.contains_key("RequestBody"));
        assert_eq!(doc["TraceId"], "00-abc");

        decrypt_document(&mut doc, &key).unwrap();
        assert_eq!(doc["RequestBody"], "{\"password\":\"secret\"}");
        assert_eq!(doc["RequestHeaders"]["Authorization"], "Bearer raw-token");
        assert!(!doc.contains_key("Enc"));
    }
}
