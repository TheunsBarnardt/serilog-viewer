use crate::load::load_paths;
use crate::stats::compute;
use std::path::PathBuf;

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
