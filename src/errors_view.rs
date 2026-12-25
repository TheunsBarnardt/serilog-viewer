use crate::clusters::{cluster_errors, ErrorCluster};
use crate::filter::LogFilters;
use crate::model::LogEntry;
use crate::ui::{format_count, Icon};
use dioxus::prelude::*;
use std::sync::Arc;

#[component]
pub fn ErrorsPage(
    entries: Arc<Vec<LogEntry>>,
    indices: Arc<Vec<usize>>,
    on_filter: EventHandler<LogFilters>,
    on_export: EventHandler<Vec<ErrorCluster>>,
) -> Element {
    let clusters = cluster_errors(&entries, &indices);
    let sql: Vec<_> = clusters.iter().filter(|c| c.sql).cloned().collect();
    let other: Vec<_> = clusters.iter().filter(|c| !c.sql).cloned().collect();
    let export_clusters = clusters.clone();
    let event_total: usize = clusters.iter().map(|c| c.count).sum();
    let cluster_total = clusters.len();

    rsx! {
        div { class: "errors-page",
            div { class: "section-head summary-head",
                div {
                    h2 { class: "section-title", "Error clusters" }
                    p { class: "section-sub",
                        "{format_count(event_total)} errors in {cluster_total} groups, by exception, first stack frame and endpoint. Click a row to see its events."
                    }
                }
                button {
                    class: "btn",
                    disabled: cluster_total == 0,
                    onclick: move |_| on_export.call(export_clusters.clone()),
                    Icon { name: "download" }
                    "Export clusters"
                }
            }
            if !sql.is_empty() {
                ClusterTable {
                    title: "SQL failures".to_string(),
                    clusters: sql,
                    on_filter,
                }
            }
            ClusterTable {
                title: "Exception clusters".to_string(),
                clusters: other,
                on_filter,
            }
        }
    }
}

#[component]
fn ClusterTable(
    title: String,
    clusters: Vec<ErrorCluster>,
    on_filter: EventHandler<LogFilters>,
) -> Element {
    let max = clusters.iter().map(|c| c.count).max().unwrap_or(1).max(1);
    rsx! {
        div { class: "card errors-card",
            h3 { class: "chart-title", "{title}" }
            if clusters.is_empty() {
                p { class: "muted", "No matching errors in the loaded logs." }
            } else {
                div { class: "errors-scroll",
                table { class: "errors-table",
                    thead {
                        tr {
                            th { "Count" }
                            th { "Requests" }
                            th { "Exception" }
                            th { "Frame" }
                            th { "Endpoint" }
                            th { "First" }
                            th { "Last" }
                            th { "Trace" }
                        }
                    }
                    tbody {
                        for cluster in clusters {
                            {
                                let fingerprint = cluster.fingerprint.clone();
                                let pct = cluster.count as f64 / max as f64 * 100.0;
                                let type_class = if cluster.exception_type == "(no exception)" {
                                    "muted"
                                } else {
                                    "errors-type"
                                };
                                let first = without_millis(&cluster.first_seen);
                                let last = without_millis(&cluster.last_seen);
                                rsx! {
                                    tr {
                                        class: "errors-row",
                                        onclick: move |_| {
                                            let mut filters = LogFilters::default();
                                            filters.cluster = fingerprint.clone();
                                            filters.levels.clear();
                                            filters.levels.insert("Error".into());
                                            filters.levels.insert("Fatal".into());
                                            on_filter.call(filters);
                                        },
                                        td { class: "errors-count",
                                            span { "{format_count(cluster.count)}" }
                                            div { class: "bar-track",
                                                div { class: "bar-fill err", style: "width: {pct}%;" }
                                            }
                                        }
                                        td { "{cluster.distinct_requests}" }
                                        td { class: "{type_class}", title: "{cluster.exception_type}", "{cluster.exception_type}" }
                                        td { class: "mono", title: "{cluster.frame}", "{cluster.frame}" }
                                        td { title: "{cluster.endpoint}", "{cluster.endpoint}" }
                                        td { class: "muted", title: "{cluster.first_seen}", "{first}" }
                                        td { class: "muted", title: "{cluster.last_seen}", "{last}" }
                                        td { class: "mono muted", title: "{cluster.sample_trace}", "{cluster.sample_trace}" }
                                    }
                                }
                            }
                        }
                    }
                }
                }
            }
        }
    }
}

/// `2026-12-24 06:11:08.219` → `2026-12-24 06:11:08`. The tooltip keeps the full value.
fn without_millis(timestamp: &str) -> &str {
    timestamp.split_once('.').map_or(timestamp, |(seconds, _)| seconds)
}
