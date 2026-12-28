//! Remembers which error groups were seen before, so a new or returning one stands out.
//! Only a hash of each group is saved, never its text.

use crate::clusters::ErrorCluster;
use crate::format::day_of;
use crate::marks::hash_key;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const DAY: i64 = 24 * 3_600_000;
/// Days with logs but without the error, before it counts as gone.
const QUIET_DAYS: usize = 7;
/// Groups and days not seen for this long are forgotten.
const KEEP: i64 = 400 * DAY;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Known {
    NeverSeen,
    Returned,
}

impl Known {
    pub fn label(self) -> &'static str {
        match self {
            Self::NeverSeen => "Never seen before",
            Self::Returned => "Returned",
        }
    }

    pub fn css(self) -> &'static str {
        match self {
            Self::NeverSeen => "never-seen",
            Self::Returned => "returned",
        }
    }

    pub fn meaning(self) -> &'static str {
        match self {
            Self::NeverSeen => {
                "First recorded in the last 24 hours of the logs. No earlier log you loaded has it"
            }
            Self::Returned => {
                "Seen again after you marked it as fixed, or after 7 loaded days without it"
            }
        }
    }
}

/// What the Errors page and the alerts know about one group.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Status {
    pub known: Option<Known>,
    pub fixed_ms: Option<i64>,
}

/// By fingerprint. A group without an entry has nothing special about it.
pub type Statuses = HashMap<String, Status>;

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
struct Seen {
    first_ms: i64,
    last_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fixed_ms: Option<i64>,
    /// First time it came back after a quiet period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    returned_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
struct Store {
    /// End of the first load. Everything up to here was only learned.
    #[serde(default)]
    learned_ms: Option<i64>,
    /// Days that were loaded, counted from 1970. Days without logs say nothing about an error.
    #[serde(default)]
    days: BTreeSet<i64>,
    #[serde(default)]
    errors: BTreeMap<String, Seen>,
}

impl Store {
    /// Record the loaded groups. `days` are the days that have log events.
    fn learn(&mut self, clusters: &[ErrorCluster], days: &BTreeSet<i64>, end_ms: i64) {
        self.days.extend(days);
        for c in clusters.iter().filter(|c| !c.times.is_empty()) {
            match self.errors.get_mut(&hash_key(&c.fingerprint)) {
                Some(seen) => {
                    // The quiet period can lie before this load or inside it.
                    let mut last = seen.last_ms;
                    for &t in c.times.iter().filter(|t| **t > seen.last_ms) {
                        if quiet_days(&self.days, last, t) >= QUIET_DAYS {
                            seen.returned_ms = Some(t);
                        }
                        last = t;
                    }
                    seen.first_ms = seen.first_ms.min(c.first_ms);
                    // Older logs never move this back.
                    seen.last_ms = seen.last_ms.max(c.last_ms);
                }
                None => {
                    let seen = Seen {
                        first_ms: c.first_ms,
                        last_ms: c.last_ms,
                        ..Seen::default()
                    };
                    self.errors.insert(hash_key(&c.fingerprint), seen);
                }
            }
        }
        self.learned_ms.get_or_insert(end_ms);
        let newest = self.days.last().copied().unwrap_or(0) * DAY;
        self.days.retain(|d| d * DAY >= newest - KEEP);
        self.errors.retain(|_, s| s.last_ms >= newest - KEEP);
    }

    fn status(&self, cluster: &ErrorCluster, end_ms: i64) -> Status {
        let Some(seen) = self.errors.get(&hash_key(&cluster.fingerprint)) else {
            return Status::default();
        };
        let recent = |ms: i64| ms >= end_ms - DAY && ms <= end_ms;
        let after_fix = seen.fixed_ms.is_some_and(|fixed| cluster.last_ms > fixed);
        let known = if after_fix || seen.returned_ms.is_some_and(recent) {
            Some(Known::Returned)
        } else if recent(seen.first_ms) && self.learned_ms.is_some_and(|l| seen.first_ms > l) {
            Some(Known::NeverSeen)
        } else {
            None
        };
        Status {
            known,
            fixed_ms: seen.fixed_ms,
        }
    }
}

/// Loaded days strictly between two times.
fn quiet_days(days: &BTreeSet<i64>, from_ms: i64, to_ms: i64) -> usize {
    let (from, to) = (day_of(from_ms) + 1, day_of(to_ms));
    if from >= to {
        0
    } else {
        days.range(from..to).count()
    }
}

// ---- File ----

/// The analysis thread and the Fixed button both change the file.
static LOCK: Mutex<()> = Mutex::new(());

fn store_path() -> Option<PathBuf> {
    Some(crate::prefs::data_dir()?.join("known-errors.json"))
}

fn read(path: &Path) -> Result<Store, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .map_err(|e| format!("Could not read the error history: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Store::default()),
        Err(e) => Err(format!("Could not read the error history: {e}")),
    }
}

fn change<T>(path: &Path, edit: impl FnOnce(&mut Store) -> T) -> Result<T, String> {
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut store = read(path)?;
    let before = store.clone();
    let out = edit(&mut store);
    if store != before {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let text = serde_json::to_string(&store).map_err(|e| e.to_string())?;
        // Written next to the file first, so a crash never leaves half a history.
        let temp = path.with_extension(format!("{}.tmp", std::process::id()));
        std::fs::write(&temp, text)
            .and_then(|_| std::fs::rename(&temp, path))
            .map_err(|e| format!("Could not save the error history: {e}"))?;
    }
    Ok(out)
}

/// Add the loaded groups to the history and return what is special about them.
pub fn learn(
    clusters: &[ErrorCluster],
    days: &BTreeSet<i64>,
    end_ms: i64,
) -> Result<Statuses, String> {
    let path = store_path().ok_or("No folder to save the error history in.")?;
    learn_at(&path, clusters, days, end_ms)
}

fn learn_at(
    path: &Path,
    clusters: &[ErrorCluster],
    days: &BTreeSet<i64>,
    end_ms: i64,
) -> Result<Statuses, String> {
    if days.is_empty() {
        return Ok(Statuses::default());
    }
    change(path, |store| {
        store.learn(clusters, days, end_ms);
        clusters
            .iter()
            .map(|c| (c.fingerprint.clone(), store.status(c, end_ms)))
            .filter(|(_, s)| *s != Status::default())
            .collect()
    })
}

/// Mark a group as fixed at `fixed_ms`, or undo it with `None`.
pub fn set_fixed(fingerprint: &str, fixed_ms: Option<i64>) -> Result<(), String> {
    let path = store_path().ok_or("No folder to save the error history in.")?;
    set_fixed_at(&path, fingerprint, fixed_ms)
}

fn set_fixed_at(path: &Path, fingerprint: &str, fixed_ms: Option<i64>) -> Result<(), String> {
    change(path, |store| {
        let seen = store.errors.entry(hash_key(fingerprint)).or_default();
        seen.fixed_ms = fixed_ms;
        if fixed_ms.is_some() {
            seen.returned_ms = None;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clusters::cluster_errors;
    use crate::parse::parse_ndjson;

    const START: i64 = 20_000 * DAY;

    /// One failed request per time, given in days after the start.
    fn group(name: &str, at: &[f64]) -> ErrorCluster {
        let lines: Vec<String> = at
            .iter()
            .enumerate()
            .map(|(n, day)| {
                let time = chrono::DateTime::from_timestamp_millis(START + (day * DAY as f64) as i64).unwrap();
                format!("{{\"Timestamp\":\"{}\",\"Level\":\"Error\",\"MessageTemplate\":\"x\",\"Exception\":\"Shop.{name}: jane@example.com\",\"Properties\":{{\"RequestId\":\"{name}{n}\"}}}}", time.to_rfc3339())
            })
            .collect();
        let entries = parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries;
        cluster_errors(&entries, &[]).remove(0)
    }

    struct File(PathBuf);

    impl File {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("known-{name}-{}.json", std::process::id()));
            let _ = std::fs::remove_file(&path);
            Self(path)
        }

        /// Load `days` and return what is known about the last group.
        fn load(&self, groups: &[ErrorCluster], days: std::ops::Range<i64>) -> Option<Known> {
            let end = START + days.end * DAY - 1;
            let days = days.map(|d| START / DAY + d).collect();
            let found = learn_at(&self.0, groups, &days, end).unwrap();
            found.get(&groups.last()?.fingerprint).and_then(|s| s.known)
        }
    }

    impl Drop for File {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn the_first_load_only_learns_and_saves_no_text() {
        let file = File::new("first");
        assert_eq!(file.load(&[group("Old", &[0.5])], 0..1), None);
        assert_eq!(
            file.load(&[group("Old", &[1.5])], 1..2),
            None,
            "seen before"
        );
        assert_eq!(
            file.load(&[group("Fresh", &[1.6])], 1..2),
            Some(Known::NeverSeen)
        );
        assert_eq!(
            file.load(&[group("Fresh", &[1.6, 1.7])], 1..2),
            Some(Known::NeverSeen),
            "still new on a refresh"
        );
        assert_eq!(
            file.load(&[group("Fresh", &[1.6, 2.9])], 1..3),
            None,
            "a day later it is known"
        );
        let text = std::fs::read_to_string(&file.0).unwrap();
        assert!(!text.contains("Fresh") && !text.contains("jane") && !text.contains("Shop"));
    }

    #[test]
    fn older_logs_are_not_news_and_do_not_move_last_seen_back() {
        let file = File::new("older");
        file.load(&[group("A", &[20.5])], 20..21);
        assert_eq!(file.load(&[group("A", &[3.5])], 3..4), None);
        assert_eq!(
            file.load(&[group("B", &[3.5])], 3..4),
            None,
            "older than what was learned"
        );
        let store = read(&file.0).unwrap();
        let seen = &store.errors[&hash_key(&group("A", &[0.0]).fingerprint)];
        assert_eq!(
            (day_of(seen.first_ms), day_of(seen.last_ms)),
            (START / DAY + 3, START / DAY + 20)
        );
    }

    #[test]
    fn returned_needs_quiet_days_that_were_loaded() {
        let file = File::new("quiet");
        file.load(&[group("A", &[0.5])], 0..1);
        assert_eq!(
            file.load(&[group("A", &[10.5])], 10..11),
            None,
            "nobody looked at the days between"
        );

        let file = File::new("quiet2");
        file.load(&[group("A", &[0.5])], 0..1);
        file.load(&[], 1..9);
        assert_eq!(
            file.load(&[group("A", &[9.5])], 9..10),
            Some(Known::Returned)
        );
        assert_eq!(
            file.load(&[group("A", &[9.5, 10.9])], 9..11),
            None,
            "not news a day later"
        );
        assert_eq!(
            file.load(&[group("A", &[9.5, 10.9, 25.5])], 9..26),
            Some(Known::Returned),
            "the gap can be inside one load"
        );
    }

    #[test]
    fn fixed_errors_return_when_they_happen_again() {
        let file = File::new("fixed");
        let a = group("A", &[0.5]);
        file.load(std::slice::from_ref(&a), 0..1);
        set_fixed_at(&file.0, &a.fingerprint, Some(START + DAY)).unwrap();
        assert_eq!(
            file.load(&[group("A", &[0.5])], 0..1),
            None,
            "before the fix"
        );
        assert_eq!(
            file.load(&[group("A", &[1.2])], 1..2),
            Some(Known::Returned)
        );
        set_fixed_at(&file.0, &a.fingerprint, None).unwrap();
        assert_eq!(file.load(&[group("A", &[1.2])], 1..2), None);
    }

    #[test]
    fn a_damaged_file_is_reported_and_kept() {
        let file = File::new("damaged");
        std::fs::write(&file.0, "{ not json").unwrap();
        let days = BTreeSet::from([START / DAY]);
        assert!(learn_at(&file.0, &[group("A", &[0.5])], &days, START + DAY).is_err());
        assert_eq!(std::fs::read_to_string(&file.0).unwrap(), "{ not json");
    }
}
