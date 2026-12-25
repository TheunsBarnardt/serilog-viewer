//! Group errors by exception type, first stack frame, and endpoint.

use crate::model::{path_template, LogEntry};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
pub struct ErrorCluster {
    pub fingerprint: String,
    pub exception_type: String,
    pub frame: String,
    pub endpoint: String,
    pub sql: bool,
    pub count: usize,
    pub distinct_requests: usize,
    pub first_seen: String,
    pub last_seen: String,
    pub sample_trace: String,
    pub sample_id: usize,
}

pub fn cluster_errors(entries: &[LogEntry], indices: &[usize]) -> Vec<ErrorCluster> {
    struct Acc {
        cluster: ErrorCluster,
        requests: HashSet<String>,
    }
    let mut map: HashMap<String, Acc> = HashMap::new();
    for &i in indices {
        let Some(entry) = entries.get(i) else { continue };
        if !matches!(entry.level.as_str(), "Error" | "Fatal") && entry.exception.is_none() {
            continue;
        }
        let fingerprint = cluster_fingerprint(entry);
        let acc = map.entry(fingerprint.clone()).or_insert_with(|| Acc {
            cluster: ErrorCluster {
                fingerprint: fingerprint.clone(),
                exception_type: entry
                    .exception_type()
                    .unwrap_or("(no exception)")
                    .to_string(),
                frame: first_stack_frame(entry).unwrap_or_else(|| "—".into()),
                endpoint: endpoint_of(entry),
                sql: is_sql(entry),
                count: 0,
                distinct_requests: 0,
                first_seen: entry.timestamp_display(),
                last_seen: entry.timestamp_display(),
                sample_trace: entry.correlation_id().unwrap_or("").to_string(),
                sample_id: entry.id,
            },
            requests: HashSet::new(),
        });
        acc.cluster.count += 1;
        acc.cluster.last_seen = entry.timestamp_display();
        if acc.cluster.first_seen == "—" {
            acc.cluster.first_seen = entry.timestamp_display();
        }
        if let Some(req) = entry.correlation_id() {
            acc.requests.insert(req.to_string());
        }
    }
    let mut out: Vec<_> = map
        .into_values()
        .map(|mut acc| {
            acc.cluster.distinct_requests = acc.requests.len();
            acc.cluster
        })
        .collect();
    out.sort_by(|a, b| b.sql.cmp(&a.sql).then_with(|| b.count.cmp(&a.count)));
    out
}

pub fn cluster_fingerprint(entry: &LogEntry) -> String {
    format!(
        "{} · {} · {}",
        entry.exception_type().unwrap_or("(no exception)"),
        first_stack_frame(entry).unwrap_or_else(|| "—".into()),
        endpoint_of(entry)
    )
}

fn endpoint_of(entry: &LogEntry) -> String {
    entry
        .request_path_base()
        .map(path_template)
        .unwrap_or_else(|| "(no endpoint)".into())
}

fn first_stack_frame(entry: &LogEntry) -> Option<String> {
    let ex = entry.exception.as_deref()?;
    for line in ex.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.starts_with("at ") {
            return Some(trimmed.trim_start_matches("at ").to_string());
        }
    }
    None
}

fn is_sql(entry: &LogEntry) -> bool {
    let ex = entry.exception.as_deref().unwrap_or("");
    if ex.contains("SqlException") || ex.contains("SQL") {
        return true;
    }
    entry.properties.keys().any(|k| {
        let k = k.to_ascii_lowercase();
        k.contains("commandtext") || k.contains("sql")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LogLevel;

    #[test]
    fn clusters_same_exception_and_path() {
        let mut a = LogEntry::test_entry(0, LogLevel::Error, "fail");
        a.exception = Some("System.InvalidOperationException: boom\r\n   at App.Run()".into());
        a.properties
            .insert("RequestPath".into(), serde_json::json!("/Orders/1"));
        a.fill_cached_fields();
        let mut b = a.clone();
        b.id = 1;
        b.properties
            .insert("RequestPath".into(), serde_json::json!("/Orders/2"));
        let clusters = cluster_errors(&[a, b], &[0, 1]);
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].count, 2);
        assert!(clusters[0].endpoint.contains("{id}"));
    }

    #[test]
    fn missing_path_uses_no_endpoint_label() {
        let mut entry = LogEntry::test_entry(0, LogLevel::Error, "An exception occurred while iterating");
        entry.exception = Some("Microsoft.Data.SqlClient.SqlException: fail\r\n   at Db.Query()".into());
        entry.fill_cached_fields();
        let clusters = cluster_errors(&[entry], &[0]);
        assert_eq!(clusters[0].endpoint, "(no endpoint)");
        assert!(clusters[0].sql);
    }
}
