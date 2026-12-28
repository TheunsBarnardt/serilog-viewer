//! Resolve the latest day / period of Serilog JSON files from preset folders.

use crate::load::collect_json_files;
use crate::prefs::{LoadPeriod, LogSetup, LogSource};
use chrono::{Duration, Local, NaiveDate};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone, PartialEq)]
pub struct SourcePreview {
    pub source_id: String,
    pub files: Vec<PathBuf>,
    pub day_label: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResolvedLoad {
    pub files: Vec<PathBuf>,
    pub previews: Vec<SourcePreview>,
    pub errors: Vec<String>,
    pub summary: String,
}

pub fn resolve_log_setup(setup: &LogSetup) -> ResolvedLoad {
    let today = Local::now().date_naive();
    let mut resolved = ResolvedLoad::default();

    for source in setup.enabled_sources() {
        let preview = preview_source(source, setup, today);
        if let Some(err) = &preview.error {
            resolved.errors.push(format!("{}: {err}", source.name));
        }
        resolved.files.extend(preview.files.iter().cloned());
        resolved.previews.push(preview);
    }

    resolved.files.sort();
    resolved.files.dedup();

    let source_count = setup.sources.iter().filter(|s| s.enabled).count();
    resolved.summary = if resolved.files.is_empty() {
        if source_count == 0 {
            "No enabled preset folders.".into()
        } else if resolved.errors.is_empty() {
            format!(
                "No log files matched {} in {source_count} folder(s).",
                period_label(setup)
            )
        } else {
            resolved.errors.join("; ")
        }
    } else {
        format!(
            "{} · {} file(s) from {source_count} folder(s)",
            period_label(setup),
            resolved.files.len()
        )
    };

    resolved
}

pub fn preview_source(source: &LogSource, setup: &LogSetup, today: NaiveDate) -> SourcePreview {
    let path = PathBuf::from(source.path.trim());
    if source.path.trim().is_empty() {
        return SourcePreview {
            source_id: source.id.clone(),
            files: Vec::new(),
            day_label: "—".into(),
            error: Some("Folder path is empty.".into()),
        };
    }
    if !path.is_dir() {
        return SourcePreview {
            source_id: source.id.clone(),
            files: Vec::new(),
            day_label: "—".into(),
            error: Some(format!("Folder not found: {}", path.display())),
        };
    }

    let files = match collect_json_files(&path) {
        Ok(files) => files,
        Err(e) => {
            return SourcePreview {
                source_id: source.id.clone(),
                files: Vec::new(),
                day_label: "—".into(),
                error: Some(format!("Failed to read folder: {e}")),
            };
        }
    };

    if files.is_empty() {
        return SourcePreview {
            source_id: source.id.clone(),
            files: Vec::new(),
            day_label: "—".into(),
            error: Some("No .json or .jsonl files in this folder.".into()),
        };
    }

    let (picked, day_label) = pick_files(&files, setup, today);
    let error = if picked.is_empty() {
        Some(format!("No files for {}.", period_label(setup)))
    } else {
        None
    };

    SourcePreview {
        source_id: source.id.clone(),
        files: picked,
        day_label,
        error,
    }
}

fn period_label(setup: &LogSetup) -> String {
    match setup.period {
        LoadPeriod::LatestDay => "latest day".into(),
        LoadPeriod::Today => "today".into(),
        LoadPeriod::Yesterday => "yesterday".into(),
        LoadPeriod::Date => setup
            .load_date
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|d| format!("date {d}"))
            .unwrap_or_else(|| "picked date".into()),
        LoadPeriod::LastDays => format!("last {} day(s)", setup.last_n_days_clamped()),
        LoadPeriod::All => "all days".into(),
    }
}

fn pick_files(files: &[PathBuf], setup: &LogSetup, today: NaiveDate) -> (Vec<PathBuf>, String) {
    match setup.period {
        LoadPeriod::LatestDay => pick_latest_day(files),
        LoadPeriod::Today => pick_dates(files, &[today], today),
        LoadPeriod::Yesterday => {
            let day = today - Duration::days(1);
            pick_dates(files, &[day], day)
        }
        LoadPeriod::Date => {
            let Some(day) = setup
                .load_date
                .as_deref()
                .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
            else {
                return pick_latest_day(files);
            };
            pick_dates(files, &[day], day)
        }
        LoadPeriod::LastDays => {
            let n = setup.last_n_days_clamped() as i64;
            let start = today - Duration::days(n - 1);
            let (mut picked, _) = pick_dates_in_range(files, start, today);
            if picked.is_empty() {
                // Nothing in the calendar window — still surface the newest day.
                pick_latest_day(files)
            } else {
                picked.sort();
                let label = format!(
                    "{} → {}",
                    start.format("%Y-%m-%d"),
                    today.format("%Y-%m-%d")
                );
                (picked, label)
            }
        }
        LoadPeriod::All => pick_all_files(files),
    }
}

fn pick_all_files(files: &[PathBuf]) -> (Vec<PathBuf>, String) {
    let mut picked = files.to_vec();
    picked.sort();
    let dated: Vec<NaiveDate> = picked.iter().filter_map(|p| date_from_path(p)).collect();
    let label = match (dated.iter().min(), dated.iter().max()) {
        (Some(start), Some(end)) if start != end => {
            format!("{} → {}", start.format("%Y-%m-%d"), end.format("%Y-%m-%d"))
        }
        (Some(day), _) => day.format("%Y-%m-%d").to_string(),
        _ => "all days".into(),
    };
    (picked, label)
}

fn pick_latest_day(files: &[PathBuf]) -> (Vec<PathBuf>, String) {
    let dated: Vec<(PathBuf, NaiveDate)> = files
        .iter()
        .filter_map(|p| date_from_path(p).map(|d| (p.clone(), d)))
        .collect();

    if let Some(latest) = dated.iter().map(|(_, d)| *d).max() {
        let mut picked: Vec<PathBuf> = dated
            .into_iter()
            .filter(|(_, d)| *d == latest)
            .map(|(p, _)| p)
            .collect();
        picked.sort();
        return (picked, latest.format("%Y-%m-%d").to_string());
    }

    pick_newest_mtime_day(files)
}

fn pick_dates(
    files: &[PathBuf],
    dates: &[NaiveDate],
    label_day: NaiveDate,
) -> (Vec<PathBuf>, String) {
    let wanted: Vec<NaiveDate> = dates.to_vec();
    let mut picked: Vec<PathBuf> = files
        .iter()
        .filter(|p| date_from_path(p).is_some_and(|d| wanted.contains(&d)))
        .cloned()
        .collect();
    picked.sort();
    (picked, label_day.format("%Y-%m-%d").to_string())
}

fn pick_dates_in_range(
    files: &[PathBuf],
    start: NaiveDate,
    end: NaiveDate,
) -> (Vec<PathBuf>, String) {
    let mut picked: Vec<PathBuf> = files
        .iter()
        .filter(|p| date_from_path(p).is_some_and(|d| d >= start && d <= end))
        .cloned()
        .collect();
    picked.sort();
    (
        picked,
        format!("{} → {}", start.format("%Y-%m-%d"), end.format("%Y-%m-%d")),
    )
}

/// Undated folders: take every JSON file whose modified time falls on the newest mtime day.
fn pick_newest_mtime_day(files: &[PathBuf]) -> (Vec<PathBuf>, String) {
    let mut stamped: Vec<(PathBuf, NaiveDate, SystemTime)> = Vec::new();
    for path in files {
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Some(day) = system_time_date(modified) else {
            continue;
        };
        stamped.push((path.clone(), day, modified));
    }

    if stamped.is_empty() {
        let mut newest = files.to_vec();
        newest.sort();
        if let Some(last) = newest.last().cloned() {
            let label = last
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("latest file")
                .to_string();
            return (vec![last], label);
        }
        return (Vec::new(), "—".into());
    }

    let latest_day = stamped.iter().map(|(_, d, _)| *d).max().unwrap();
    let mut picked: Vec<PathBuf> = stamped
        .into_iter()
        .filter(|(_, d, _)| *d == latest_day)
        .map(|(p, _, _)| p)
        .collect();
    picked.sort();
    (picked, latest_day.format("%Y-%m-%d").to_string())
}

fn system_time_date(time: SystemTime) -> Option<NaiveDate> {
    let datetime: chrono::DateTime<Local> = time.into();
    Some(datetime.date_naive())
}

/// Pull a calendar date out of a Serilog rolling filename.
/// Supports `yyyyMMdd`, `yyyy-MM-dd`, and `yyyy_MM_dd`. Last match wins.
pub fn date_from_filename(name: &str) -> Option<NaiveDate> {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);

    if let Some(date) = last_separated_date(stem, '-') {
        return Some(date);
    }
    if let Some(date) = last_separated_date(stem, '_') {
        return Some(date);
    }
    last_compact_date(stem)
}

fn date_from_path(path: &Path) -> Option<NaiveDate> {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(date_from_filename)
}

fn last_separated_date(stem: &str, sep: char) -> Option<NaiveDate> {
    let bytes = stem.as_bytes();
    let mut found = None;
    let mut i = 0;
    while i + 10 <= bytes.len() {
        if bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && bytes[i + 4] == sep as u8
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6].is_ascii_digit()
            && bytes[i + 7] == sep as u8
            && bytes[i + 8].is_ascii_digit()
            && bytes[i + 9].is_ascii_digit()
        {
            let y: i32 = stem[i..i + 4].parse().ok()?;
            let m: u32 = stem[i + 5..i + 7].parse().ok()?;
            let d: u32 = stem[i + 8..i + 10].parse().ok()?;
            if let Some(date) = valid_date(y, m, d) {
                found = Some(date);
            }
            i += 10;
        } else {
            i += 1;
        }
    }
    found
}

fn last_compact_date(stem: &str) -> Option<NaiveDate> {
    let bytes = stem.as_bytes();
    let mut found = None;
    let mut i = 0;
    while i + 8 <= bytes.len() {
        if bytes[i..i + 8].iter().all(|b| b.is_ascii_digit()) {
            let y: i32 = stem[i..i + 4].parse().unwrap_or(0);
            let m: u32 = stem[i + 4..i + 6].parse().unwrap_or(0);
            let d: u32 = stem[i + 6..i + 8].parse().unwrap_or(0);
            if let Some(date) = valid_date(y, m, d) {
                found = Some(date);
                i += 8;
                continue;
            }
        }
        i += 1;
    }
    found
}

fn valid_date(y: i32, m: u32, d: u32) -> Option<NaiveDate> {
    if !(2000..=2100).contains(&y) {
        return None;
    }
    NaiveDate::from_ymd_opt(y, m, d)
}

/// Add every immediate subdirectory of `root` that contains JSON logs.
pub fn detect_log_folders(root: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let has_json = collect_json_files(&path)
            .map(|files| !files.is_empty())
            .unwrap_or(false);
        if !has_json {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("logs")
            .to_string();
        found.push((name, path));
    }
    found.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
    found
}

pub fn file_names(files: &[PathBuf]) -> String {
    files
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefs::LogSource;
    use std::fs::File;
    use std::io::Write;

    #[test]
    fn parses_common_serilog_filenames() {
        assert_eq!(
            date_from_filename("wealth-online-20261222.json"),
            NaiveDate::from_ymd_opt(2026, 12, 22)
        );
        assert_eq!(
            date_from_filename("wealth-online-20261222_001.json"),
            NaiveDate::from_ymd_opt(2026, 12, 22)
        );
        assert_eq!(
            date_from_filename("DynamicsApi20261217.json"),
            NaiveDate::from_ymd_opt(2026, 12, 17)
        );
        assert_eq!(
            date_from_filename("dynamics-api-2026-12-17.json"),
            NaiveDate::from_ymd_opt(2026, 12, 17)
        );
        assert_eq!(date_from_filename("notes.json"), None);
    }

    #[test]
    fn latest_day_includes_rolled_files() {
        let dir = temp_dir("latest-day");
        write_file(&dir, "app-20261220.json");
        write_file(&dir, "app-20261222.json");
        write_file(&dir, "app-20261222_001.json");
        let files = collect_json_files(&dir).unwrap();
        let (picked, label) = pick_latest_day(&files);
        let names: Vec<_> = picked
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(label, "2026-12-22");
        assert_eq!(names, vec!["app-20261222.json", "app-20261222_001.json"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wealth_online_latest_day_picks_current_roll_if_present() {
        let dir = PathBuf::from(r"C:\Logs\wealth-online");
        if !dir.is_dir() {
            return;
        }
        let source = LogSource {
            id: "wealth".into(),
            name: "wealth-online".into(),
            path: dir.display().to_string(),
            enabled: true,
        };
        let preview = preview_source(&source, &LogSetup::default(), Local::now().date_naive());
        assert!(preview.error.is_none(), "{:?}", preview.error);
        assert!(!preview.files.is_empty());
        assert!(preview.files.iter().all(|p| {
            date_from_path(p).map(|d| d.format("%Y-%m-%d").to_string())
                == Some(preview.day_label.clone())
        }));
    }

    #[test]
    fn empty_setup_resolves_to_no_files() {
        let resolved = resolve_log_setup(&LogSetup::default());
        assert!(resolved.files.is_empty());
        assert_eq!(resolved.summary, "No enabled preset folders.");
    }

    #[test]
    fn today_skips_older_days() {
        let dir = temp_dir("today");
        write_file(&dir, "app-20261221.json");
        write_file(&dir, "app-20261222.json");
        let today = NaiveDate::from_ymd_opt(2026, 12, 22).unwrap();
        let setup = LogSetup {
            period: LoadPeriod::Today,
            ..LogSetup::default()
        };
        let source = LogSource {
            id: "s1".into(),
            name: "app".into(),
            path: dir.display().to_string(),
            enabled: true,
        };
        let preview = preview_source(&source, &setup, today);
        assert!(preview.error.is_none());
        assert_eq!(preview.files.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn picked_date_loads_that_previous_day() {
        let dir = temp_dir("picked-date");
        write_file(&dir, "app-20261221.json");
        write_file(&dir, "app-20261222.json");
        write_file(&dir, "app-20261222_001.json");
        let today = NaiveDate::from_ymd_opt(2026, 12, 22).unwrap();
        let mut setup = LogSetup::default();
        setup.set_selected_day(NaiveDate::from_ymd_opt(2026, 12, 21).unwrap(), today);
        let source = LogSource {
            id: "s1".into(),
            name: "app".into(),
            path: dir.display().to_string(),
            enabled: true,
        };
        let preview = preview_source(&source, &setup, today);
        assert!(preview.error.is_none(), "{:?}", preview.error);
        assert_eq!(preview.files.len(), 1);
        assert_eq!(preview.day_label, "2026-12-21");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_preset_folder_can_pick_previous_day() {
        let path = r"\\JNTAF-OWEB01\e$\Logs\WealthOnlineApi";
        if !Path::new(path).is_dir() {
            return;
        }
        let today = Local::now().date_naive();
        let previous = today.pred_opt().unwrap();
        let mut setup = LogSetup::default();
        setup.set_selected_day(previous, today);
        let source = LogSource {
            id: "live".into(),
            name: "WealthOnlineApi".into(),
            path: path.into(),
            enabled: true,
        };
        let preview = preview_source(&source, &setup, today);
        assert!(
            preview.error.is_none(),
            "expected files for {}: {:?}",
            previous,
            preview.error
        );
        assert!(!preview.files.is_empty());
        assert!(preview
            .files
            .iter()
            .all(|file| date_from_path(file) == Some(previous)));
    }

    #[test]
    fn all_days_loads_every_file() {
        let dir = temp_dir("all-days");
        write_file(&dir, "app-20261220.json");
        write_file(&dir, "app-20261222.json");
        write_file(&dir, "app-20261222_001.json");
        write_file(&dir, "notes.json");
        let today = NaiveDate::from_ymd_opt(2026, 12, 22).unwrap();
        let setup = LogSetup {
            period: LoadPeriod::All,
            ..LogSetup::default()
        };
        let source = LogSource {
            id: "s1".into(),
            name: "app".into(),
            path: dir.display().to_string(),
            enabled: true,
        };
        let preview = preview_source(&source, &setup, today);
        assert!(preview.error.is_none(), "{:?}", preview.error);
        assert_eq!(preview.files.len(), 4);
        assert_eq!(preview.day_label, "2026-12-20 → 2026-12-22");
        let _ = fs::remove_dir_all(&dir);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "serilog-viewer-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file(dir: &Path, name: &str) {
        let mut f = File::create(dir.join(name)).unwrap();
        writeln!(f, "{{}}").unwrap();
    }
}
