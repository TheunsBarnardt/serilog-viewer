use crate::blackbox_crypto::key_version;
use crate::model::LogEntry;
use crate::parse::{parse_ndjson_bytes, parse_ndjson_reader, ParseResult};
use crate::sources::date_from_filename;
use rayon::prelude::*;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

const PARALLEL_PARSE_MIN_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStamp {
    pub path: PathBuf,
    pub len: u64,
    pub modified: Option<SystemTime>,
    /// Events left out because another loaded file holds the same line.
    pub duplicates: usize,
    /// Decrypt key the file was read with.
    pub key_version: u64,
}

#[derive(Debug, Default)]
pub struct LoadResult {
    pub entries: Vec<LogEntry>,
    pub files: Vec<PathBuf>,
    pub skipped_lines: usize,
    pub skipped_samples: Vec<crate::parse::SkippedLine>,
    pub errors: Vec<String>,
    pub stamps: Vec<FileStamp>,
    /// Exact copies of an event in another file, counted once.
    pub duplicates: usize,
}

#[derive(Clone)]
pub struct IncrementalPrev {
    pub entries: Arc<Vec<LogEntry>>,
    pub stamps: Vec<FileStamp>,
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn load_paths(paths: &[PathBuf]) -> LoadResult {
    load_paths_incremental(paths, None)
}

fn resolve_load_files(paths: &[PathBuf]) -> (Vec<PathBuf>, Vec<String>) {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    for path in paths {
        if path.is_dir() {
            match collect_json_files(path) {
                Ok(mut found) => files.append(&mut found),
                Err(e) => {
                    errors.push(format!("Failed to read folder {}: {e}", path.display()));
                }
            }
        } else {
            files.push(path.clone());
        }
    }
    files.sort();
    files.dedup();
    (files, errors)
}

/// True when every resolved file is already loaded with the same size and timestamp.
pub fn loaded_sources_unchanged(paths: &[PathBuf], stamps: &[FileStamp]) -> bool {
    let (files, errors) = resolve_load_files(paths);
    if !errors.is_empty() || files.len() != stamps.len() {
        return false;
    }
    files.iter().all(|file| {
        let stamp = file_stamp(file);
        stamps.iter().any(|prev| {
            prev.path == stamp.path
                && prev.len == stamp.len
                && prev.modified == stamp.modified
                && prev.key_version == stamp.key_version
        })
    })
}

/// Reuse unchanged files from `previous` and parse only new or grown files.
pub fn load_paths_incremental(paths: &[PathBuf], previous: Option<&IncrementalPrev>) -> LoadResult {
    let (files, mut errors) = resolve_load_files(paths);

    let parsed: Vec<(PathBuf, FileStamp, Result<ParseSlice, String>)> = files
        .par_iter()
        .map(|file| {
            let stamp = file_stamp(file);
            let reused = previous.and_then(|prev| reuse_unchanged(prev, file, &stamp));
            let result = match reused {
                Some(slice) => Ok(slice),
                None => load_file(file, previous),
            };
            (file.clone(), stamp, result)
        })
        .collect();

    let estimated: usize = parsed
        .iter()
        .filter_map(|(_, _, result)| result.as_ref().ok().map(|part| part.entries.len()))
        .sum();
    let mut entries = Vec::with_capacity(estimated);
    let mut skipped = 0usize;
    let mut skipped_samples = Vec::new();
    let mut loaded_files = Vec::new();
    let mut stamps = Vec::new();
    let mut duplicates = 0usize;
    let mut copies = (files.len() > 1).then(CopyFinder::default);

    for (file, mut stamp, result) in parsed {
        match result {
            Ok(mut part) => {
                if let Some(copies) = copies.as_mut() {
                    stamp.duplicates =
                        part.duplicates + copies.drop_copies(&entries, &mut part.entries);
                    duplicates += stamp.duplicates;
                }
                skipped += part.skipped_lines;
                for sample in part.skipped_samples {
                    if skipped_samples.len() < 80 {
                        skipped_samples.push(sample);
                    }
                }
                entries.extend(part.entries);
                loaded_files.push(file);
                stamps.push(stamp);
            }
            Err(e) => errors.push(format!("{}: {e}", file.display())),
        }
    }

    entries.sort_by(|a, b| {
        let left = a.timestamp.map(|ts| ts.timestamp_millis());
        let right = b.timestamp.map(|ts| ts.timestamp_millis());
        match (left, right) {
            (Some(ta), Some(tb)) => ta.cmp(&tb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a
                .source_file
                .cmp(&b.source_file)
                .then_with(|| a.id.cmp(&b.id)),
        }
    });

    for (i, entry) in entries.iter_mut().enumerate() {
        entry.id = i;
    }

    LoadResult {
        entries,
        files: loaded_files,
        skipped_lines: skipped,
        skipped_samples,
        errors,
        stamps,
        duplicates,
    }
}

/// Finds events that were already read from an earlier file, such as a copied log.
/// Repeated lines inside one file are kept: they are separate events.
#[derive(Default)]
struct CopyFinder {
    /// Hash of the raw line → position in the merged entries.
    seen: HashMap<u64, usize>,
}

impl CopyFinder {
    fn drop_copies(&mut self, merged: &[LogEntry], part: &mut Vec<LogEntry>) -> usize {
        let before = part.len();
        let mut hashes = Vec::with_capacity(before);
        part.retain(|entry| {
            let mut hasher = DefaultHasher::new();
            entry.raw_line.hash(&mut hasher);
            let hash = hasher.finish();
            let copy = entry.timestamp.is_some()
                && self
                    .seen
                    .get(&hash)
                    .is_some_and(|&i| merged[i].raw_line == entry.raw_line);
            if !copy {
                hashes.push(hash);
            }
            !copy
        });
        for (offset, hash) in hashes.into_iter().enumerate() {
            self.seen.entry(hash).or_insert(merged.len() + offset);
        }
        before - part.len()
    }
}

struct ParseSlice {
    entries: Vec<LogEntry>,
    /// Copies already dropped from the part that was reused.
    duplicates: usize,
    skipped_lines: usize,
    skipped_samples: Vec<crate::parse::SkippedLine>,
}

fn reuse_unchanged(
    previous: &IncrementalPrev,
    file: &Path,
    stamp: &FileStamp,
) -> Option<ParseSlice> {
    let prev = previous.stamps.iter().find(|s| s.path == file)?;
    if prev.len != stamp.len
        || prev.modified != stamp.modified
        || prev.key_version != stamp.key_version
    {
        return None;
    }
    let entries: Vec<LogEntry> = previous
        .entries
        .iter()
        .filter(|e| e.source_path() == file)
        .cloned()
        .collect();
    Some(ParseSlice {
        entries,
        duplicates: prev.duplicates,
        skipped_lines: 0,
        skipped_samples: Vec::new(),
    })
}

fn load_file(path: &Path, previous: Option<&IncrementalPrev>) -> Result<ParseSlice, String> {
    let mut file = open_shared(path)?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);

    if let Some(prev) = previous {
        if let Some(stamp) = prev.stamps.iter().find(|s| s.path == path) {
            if len > stamp.len && stamp.len > 0 && stamp.key_version == key_version() {
                file.seek(SeekFrom::Start(stamp.len - 1))
                    .map_err(|e| e.to_string())?;
                let mut last = [0u8; 1];
                file.read_exact(&mut last).map_err(|e| e.to_string())?;
                if last[0] == b'\n' {
                    let existing: Vec<LogEntry> = prev
                        .entries
                        .iter()
                        .filter(|e| e.source_path() == path)
                        .cloned()
                        .collect();
                    if !existing.is_empty() {
                        let appended_len = len - stamp.len;
                        let source = Arc::new(path.to_path_buf());
                        let parsed = if appended_len >= PARALLEL_PARSE_MIN_BYTES {
                            let mut appended = Vec::with_capacity(appended_len as usize);
                            file.read_to_end(&mut appended).map_err(|e| e.to_string())?;
                            if std::str::from_utf8(&appended).is_err() {
                                return Err("file is not valid UTF-8".into());
                            }
                            parse_ndjson_bytes(&appended, source, existing.len())
                        } else {
                            parse_ndjson_reader(BufReader::new(file), source, existing.len())?
                        };
                        let mut entries = existing;
                        entries.extend(parsed.entries);
                        return Ok(ParseSlice {
                            entries,
                            duplicates: stamp.duplicates,
                            skipped_lines: parsed.skipped_lines,
                            skipped_samples: parsed.skipped_samples,
                        });
                    }
                }
                file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            }
        }
    }

    let source = Arc::new(path.to_path_buf());
    if len >= PARALLEL_PARSE_MIN_BYTES {
        let mut bytes = Vec::with_capacity(len as usize);
        file.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        if std::str::from_utf8(&bytes).is_err() {
            return Err("file is not valid UTF-8".into());
        }
        let ParseResult {
            entries,
            skipped_lines,
            skipped_samples,
        } = parse_ndjson_bytes(&bytes, source, 0);
        Ok(ParseSlice {
            entries,
            duplicates: 0,
            skipped_lines,
            skipped_samples,
        })
    } else {
        let ParseResult {
            entries,
            skipped_lines,
            skipped_samples,
        } = parse_ndjson_reader(BufReader::new(file), source, 0)?;
        Ok(ParseSlice {
            entries,
            duplicates: 0,
            skipped_lines,
            skipped_samples,
        })
    }
}

fn file_stamp(path: &Path) -> FileStamp {
    match fs::metadata(path) {
        Ok(meta) => FileStamp {
            path: path.to_path_buf(),
            len: meta.len(),
            modified: meta.modified().ok(),
            duplicates: 0,
            key_version: key_version(),
        },
        Err(_) => FileStamp {
            path: path.to_path_buf(),
            len: 0,
            modified: None,
            duplicates: 0,
            key_version: key_version(),
        },
    }
}

fn open_shared(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;
        const FILE_SHARE_DELETE: u32 = 0x0000_0004;
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }
    opts.open(path).map_err(|e| e.to_string())
}

pub(crate) fn is_log_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("json") || e.eq_ignore_ascii_case("jsonl"))
        .unwrap_or(false)
}

pub(crate) fn collect_json_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    collect_json_files_inner(dir, true)
}

/// Include newly rolled sibling files (`_001`) that share a loaded calendar day.
pub fn expand_loaded_files(loaded: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = loaded.to_vec();
    let dates: HashSet<_> = loaded
        .iter()
        .filter_map(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(date_from_filename)
        })
        .collect();
    let mut dirs = HashSet::new();
    for file in loaded {
        if let Some(parent) = file.parent() {
            dirs.insert(parent.to_path_buf());
        }
    }
    for dir in dirs {
        let Ok(found) = collect_json_files(&dir) else {
            continue;
        };
        for file in found {
            if out.iter().any(|p| p == &file) {
                continue;
            }
            let day = file
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(date_from_filename);
            match (day, dates.is_empty()) {
                (Some(day), false) if dates.contains(&day) => out.push(file),
                (None, true) => out.push(file),
                _ => {}
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn collect_json_files_inner(dir: &Path, recursive: bool) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            if is_log_file(&path) {
                out.push(path);
            }
        } else if recursive && path.is_dir() {
            if let Ok(mut nested) = collect_json_files_inner(&path, true) {
                out.append(&mut nested);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn expand_loaded_files_picks_up_same_day_roll() {
        let dir = std::env::temp_dir().join(format!("serilog-viewer-roll-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let first = dir.join("app-20261224.json");
        let roll = dir.join("app-20261224_001.json");
        fs::write(&first, "{}\n").unwrap();
        fs::write(&roll, "{}\n").unwrap();
        let expanded = expand_loaded_files(&[first.clone()]);
        assert!(expanded.iter().any(|p| p == &roll));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn copied_log_file_is_counted_once_and_stays_that_way_on_refresh() {
        let dir = std::env::temp_dir().join(format!("serilog-viewer-copy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let line = |s: u32| {
            format!("{{\"Timestamp\":\"2026-01-05T10:00:{s:02}+02:00\",\"Level\":\"Error\",\"MessageTemplate\":\"m\"}}\n")
        };
        // The repeated line inside one file is two real events.
        let text = format!("{}{}{}", line(1), line(1), line(2));
        fs::write(dir.join("a.json"), &text).unwrap();
        fs::write(dir.join("b.json"), format!("{text}{}", line(3))).unwrap();
        let paths = vec![dir.clone()];
        let first = load_paths(&paths);
        assert_eq!((first.entries.len(), first.duplicates), (4, 3));

        fs::write(dir.join("b.json"), format!("{text}{}{}", line(3), line(4))).unwrap();
        let previous = IncrementalPrev {
            entries: Arc::new(first.entries),
            stamps: first.stamps,
        };
        let second = load_paths_incremental(&paths, Some(&previous));
        assert_eq!((second.entries.len(), second.duplicates), (5, 3));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unchanged_files_are_detected_from_stamps() {
        let dir =
            std::env::temp_dir().join(format!("serilog-viewer-unchanged-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.json");
        fs::write(
            &path,
            "{\"Timestamp\":\"2026-01-05T10:00:00+02:00\",\"Level\":\"Information\",\"MessageTemplate\":\"one\"}\n",
        )
        .unwrap();
        let first = load_paths(&[path.clone()]);
        assert!(loaded_sources_unchanged(&[path.clone()], &first.stamps));

        fs::write(
            &path,
            concat!(
                "{\"Timestamp\":\"2026-01-05T10:00:00+02:00\",\"Level\":\"Information\",\"MessageTemplate\":\"one\"}\n",
                "{\"Timestamp\":\"2026-01-05T10:00:01+02:00\",\"Level\":\"Information\",\"MessageTemplate\":\"two\"}\n",
            ),
        )
        .unwrap();
        assert!(!loaded_sources_unchanged(&[path.clone()], &first.stamps));
        let _ = fs::remove_dir_all(&dir);
    }
}
