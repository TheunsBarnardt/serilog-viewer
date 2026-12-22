use crate::model::LogEntry;
use crate::parse::{parse_ndjson, ParseResult};
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default)]
pub struct LoadResult {
    pub entries: Vec<LogEntry>,
    pub files: Vec<PathBuf>,
    pub skipped_lines: usize,
    pub errors: Vec<String>,
}

pub fn load_paths(paths: &[PathBuf]) -> LoadResult {
    let mut files = Vec::new();
    for path in paths {
        if path.is_dir() {
            match collect_json_files(path) {
                Ok(mut found) => files.append(&mut found),
                Err(e) => {
                    return LoadResult {
                        errors: vec![format!("Failed to read folder {}: {e}", path.display())],
                        ..Default::default()
                    };
                }
            }
        } else {
            files.push(path.clone());
        }
    }

    files.sort();
    files.dedup();

    // Parse files in parallel — folder loads with many NDJSON files benefit most.
    let parsed: Vec<(PathBuf, Result<ParseResult, String>)> = files
        .par_iter()
        .map(|file| (file.clone(), load_file(file)))
        .collect();

    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut errors = Vec::new();
    let mut loaded_files = Vec::new();

    for (file, result) in parsed {
        match result {
            Ok(part) => {
                skipped += part.skipped_lines;
                entries.extend(part.entries);
                loaded_files.push(file);
            }
            Err(e) => errors.push(format!("{}: {e}", file.display())),
        }
    }

    // Keep chronological order across files when timestamps exist.
    entries.sort_by(|a, b| match (&a.timestamp, &b.timestamp) {
        (Some(ta), Some(tb)) => ta.cmp(tb),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a
            .source_file
            .cmp(&b.source_file)
            .then_with(|| a.id.cmp(&b.id)),
    });

    for (i, entry) in entries.iter_mut().enumerate() {
        entry.id = i;
    }

    LoadResult {
        entries,
        files: loaded_files,
        skipped_lines: skipped,
        errors,
    }
}

pub(crate) fn collect_json_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            let is_json = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("json"))
                .unwrap_or(false);
            if is_json {
                out.push(path);
            }
        }
    }
    Ok(out)
}

fn load_file(path: &Path) -> Result<ParseResult, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    Ok(parse_ndjson(&text, path, 0))
}
