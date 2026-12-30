use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct DiskSpool {
    directory: PathBuf,
    max_bytes: u64,
    gate: Mutex<()>,
}

impl DiskSpool {
    pub fn new(directory: PathBuf, max_bytes: u64) -> Self {
        let _ = fs::create_dir_all(&directory);
        Self {
            directory,
            max_bytes,
            gate: Mutex::new(()),
        }
    }

    pub fn try_append(&self, collection: &str, documents: &[Value]) -> bool {
        if documents.is_empty() {
            return true;
        }
        let payload = json!({ "collection": collection, "documents": documents }).to_string();
        let _guard = self.gate.lock().unwrap();
        if self.size_bytes() + payload.len() as u64 > self.max_bytes {
            return false;
        }
        let path = self.directory.join(format!(
            "{}-{}.bbs",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            uuid::Uuid::new_v4().simple()
        ));
        fs::write(path, payload).is_ok()
    }

    pub fn list_files(&self) -> Vec<PathBuf> {
        let mut files: Vec<_> = fs::read_dir(&self.directory)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bbs"))
            .collect();
        files.sort();
        files
    }

    pub fn read(path: &Path) -> Result<(String, Vec<Value>), String> {
        let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let value: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let collection = value
            .get("collection")
            .and_then(|v| v.as_str())
            .unwrap_or("api_requests")
            .to_string();
        let documents = value
            .get("documents")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok((collection, documents))
    }

    pub fn delete(path: &Path) {
        let _ = fs::remove_file(path);
    }

    fn size_bytes(&self) -> u64 {
        fs::read_dir(&self.directory)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.metadata().ok())
            .map(|m| m.len())
            .sum()
    }
}
