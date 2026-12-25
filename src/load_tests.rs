use crate::filter::{filter_indices, LogFilters};
use crate::grid_view::{apply_row_filters, discover_serilog_columns, sort_indices, SerilogColumn};
use crate::data_grid::SortDirection;
use crate::load::{load_paths, load_paths_incremental, IncrementalPrev};
use crate::prefs::{LoadPeriod, LogSetup, LogSource};
use crate::sources::resolve_log_setup;
use crate::stats::{build_corr_index, compute, related_indices, related_indices_with_index};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

#[test]
fn loads_wealth_online_sample_if_present() {
    let dir = PathBuf::from(r"C:\Logs\wealth-online");
    if !dir.exists() {
        return;
    }
    let result = load_paths(&[dir]);
    assert!(
        !result.files.is_empty(),
        "expected json files under C:\\Logs\\wealth-online"
    );
    assert!(!result.entries.is_empty(), "expected parsed serilog events");
    let refs: Vec<_> = result.entries.iter().collect();
    let agg = compute(&refs);
    assert!(agg.levels.total > 0);
    assert!(result
        .entries
        .iter()
        .any(|e| e.message.contains("Health check") || e.level.as_str() == "Error"));
    assert!(
        result.entries.iter().any(|e| e.trace_id.is_some()),
        "expected TraceId on ASP.NET request logs"
    );
    assert!(
        result.entries.iter().any(|e| e.elapsed_ms().is_some()),
        "expected Elapsed on HTTP request logs"
    );
}

#[test]
fn accepts_arbitrary_filename() {
    let dir = PathBuf::from(r"C:\Logs\wealth-online");
    if !dir.exists() {
        return;
    }
    let result = load_paths(&[dir]);
    let Some(file) = result.files.first().cloned() else {
        return;
    };
    let one = load_paths(&[file]);
    assert!(!one.entries.is_empty());
}

#[test]
fn times_load_search_sort_and_related_lookup() {
    let dir = PathBuf::from(r"C:\Logs\wealth-online");
    if !dir.exists() {
        return;
    }

    let setup = LogSetup {
        sources: vec![LogSource {
            id: "wealth-online".into(),
            name: "wealth-online".into(),
            path: dir.display().to_string(),
            enabled: true,
        }],
        auto_load: false,
        period: LoadPeriod::LastDays,
        load_date: None,
        last_n_days: 7,
        mongo: Default::default(),
    };
    let resolved = resolve_log_setup(&setup);
    let paths = if resolved.files.is_empty() {
        vec![dir.clone()]
    } else {
        resolved.files
    };

    let load_started = Instant::now();
    let loaded = load_paths(&paths);
    let load_elapsed = load_started.elapsed();
    assert!(!loaded.entries.is_empty(), "expected events from last 7 days");
    eprintln!(
        "perf load last 7 days: {load_elapsed:?} ({} events, {} files)",
        loaded.entries.len(),
        loaded.files.len()
    );

    let needle = loaded
        .entries
        .iter()
        .find_map(|entry| {
            entry.request_id().and_then(|id| {
                if !id.is_empty()
                    && !entry.message.contains(id)
                    && !entry.message_template.contains(id)
                {
                    Some(id.to_string())
                } else {
                    None
                }
            })
        })
        .expect("sample logs should include a RequestId that is absent from the message");
    let mut filters = LogFilters::default();
    filters.search = needle.clone();
    let search_started = Instant::now();
    let hits = filter_indices(&loaded.entries, &filters);
    let search_elapsed = search_started.elapsed();
    assert!(
        !hits.is_empty(),
        "search for property-only value {needle} should match"
    );
    eprintln!(
        "perf property search: {search_elapsed:?} ({needle}, {} hits)",
        hits.len()
    );

    let columns = discover_serilog_columns(&loaded.entries);
    let mut row_filters = HashMap::new();
    row_filters.insert("prop:StatusCode".into(), "200".into());
    let all_indices: Vec<usize> = (0..loaded.entries.len()).collect();
    let grid_started = Instant::now();
    let filtered = apply_row_filters(&loaded.entries, &all_indices, &columns, &row_filters);
    let sorted = sort_indices(
        &loaded.entries,
        &filtered,
        &SerilogColumn::Timestamp,
        SortDirection::Desc,
    );
    let grid_elapsed = grid_started.elapsed();
    assert!(!sorted.is_empty(), "StatusCode 200 rows should sort");
    eprintln!(
        "perf column filter + sort: {grid_elapsed:?} ({} rows)",
        sorted.len()
    );

    let corr_index = build_corr_index(&loaded.entries);
    let focus = loaded
        .entries
        .iter()
        .find(|entry| entry.correlation_id().is_some())
        .expect("sample logs should include a correlation id");
    let related_started = Instant::now();
    let related = related_indices_with_index(&loaded.entries, focus, Some(&corr_index));
    let related_elapsed = related_started.elapsed();
    let scanned = related_indices(&loaded.entries, focus);
    assert_eq!(related, scanned);
    assert!(!related.is_empty());
    eprintln!(
        "perf related lookup: {related_elapsed:?} ({} related)",
        related.len()
    );
}

#[test]
fn incremental_reload_reuses_unchanged_and_appended_files() {
    let dir = std::env::temp_dir().join(format!(
        "serilog-viewer-incr-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("roll.json");
    std::fs::write(
        &path,
        "{\"Timestamp\":\"2026-12-24T10:00:00+02:00\",\"Level\":\"Information\",\"MessageTemplate\":\"one\",\"Properties\":{}}\n",
    )
    .unwrap();

    let first = load_paths(&[path.clone()]);
    assert_eq!(first.entries.len(), 1);

    let previous = IncrementalPrev {
        entries: Arc::new(first.entries.clone()),
        stamps: first.stamps.clone(),
    };
    let unchanged = load_paths_incremental(&[path.clone()], Some(&previous));
    assert_eq!(unchanged.entries.len(), 1);
    assert_eq!(unchanged.entries[0].message, "one");

    std::fs::write(
        &path,
        concat!(
            "{\"Timestamp\":\"2026-12-24T10:00:00+02:00\",\"Level\":\"Information\",\"MessageTemplate\":\"one\",\"Properties\":{}}\n",
            "{\"Timestamp\":\"2026-12-24T10:00:01+02:00\",\"Level\":\"Information\",\"MessageTemplate\":\"two\",\"Properties\":{}}\n",
        ),
    )
    .unwrap();
    let grown = load_paths_incremental(&[path.clone()], Some(&previous));
    assert_eq!(grown.entries.len(), 2);
    assert_eq!(grown.entries[1].message, "two");

    let _ = std::fs::remove_dir_all(&dir);
}
