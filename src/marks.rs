//! The analyst's review: a verdict and a note per source, finding or record, saved on this PC.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Confirmed,
    RuledOut,
    Legitimate,
}

impl Verdict {
    pub const ALL: [Verdict; 3] = [Self::Confirmed, Self::RuledOut, Self::Legitimate];

    pub fn label(self) -> &'static str {
        match self {
            Self::Confirmed => "Confirmed",
            Self::RuledOut => "Ruled out",
            Self::Legitimate => "Legitimate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Mark {
    #[serde(default)]
    pub verdict: Option<Verdict>,
    #[serde(default)]
    pub note: String,
}

/// Marks by hashed key, so the file does not list client numbers or email addresses.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Marks(BTreeMap<String, Mark>);

impl Marks {
    pub fn get(&self, key: &str) -> Mark {
        self.0.get(&hash_key(key)).cloned().unwrap_or_default()
    }

    pub fn verdict(&self, key: &str) -> Option<Verdict> {
        self.0.get(&hash_key(key)).and_then(|m| m.verdict)
    }

    /// Ruled out or legitimate, so it does not count towards the incident.
    pub fn is_excluded(&self, key: &str) -> bool {
        matches!(
            self.verdict(key),
            Some(Verdict::RuledOut | Verdict::Legitimate)
        )
    }

    pub fn set_verdict(&mut self, key: &str, verdict: Option<Verdict>) {
        self.update(key, |m| m.verdict = verdict);
    }

    pub fn set_note(&mut self, key: &str, note: &str) {
        self.update(key, |m| m.note = note.trim().to_string());
    }

    fn update(&mut self, key: &str, change: impl FnOnce(&mut Mark)) {
        let key = hash_key(key);
        let mark = self.0.entry(key.clone()).or_default();
        change(mark);
        if *mark == Mark::default() {
            self.0.remove(&key);
        }
    }
}

/// FNV-1a. The standard hasher may change between Rust versions, which would lose saved marks.
pub(crate) fn hash_key(key: &str) -> String {
    let hash = key.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    format!("{hash:016x}")
}

fn marks_path() -> Option<PathBuf> {
    Some(crate::prefs::data_dir()?.join("investigation-marks.json"))
}

pub fn load_marks() -> Marks {
    marks_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

pub fn save_marks(marks: &Marks) -> Result<(), String> {
    let path = marks_path().ok_or("No folder to save marks in.")?;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let text = serde_json::to_string_pretty(marks).map_err(|e| e.to_string())?;
    std::fs::write(&path, text).map_err(|e| format!("Could not save the mark: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_round_trip_without_raw_keys() {
        let mut marks = Marks::default();
        marks.set_verdict("record:Email:jane@example.com", Some(Verdict::Legitimate));
        marks.set_note("record:Email:jane@example.com", " staff ");
        let text = serde_json::to_string(&marks).unwrap();
        assert!(!text.contains("jane"));
        let back: Marks = serde_json::from_str(&text).unwrap();
        assert_eq!(back.get("record:Email:jane@example.com").note, "staff");
        assert!(back.is_excluded("record:Email:jane@example.com"));
    }

    #[test]
    fn clearing_a_mark_removes_it() {
        let mut marks = Marks::default();
        marks.set_verdict("ip:203.0.113.5", Some(Verdict::Confirmed));
        assert!(!marks.is_excluded("ip:203.0.113.5"));
        marks.set_verdict("ip:203.0.113.5", None);
        assert_eq!(marks, Marks::default());
    }
}
