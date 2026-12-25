use crate::clusters::{cluster_errors, ErrorCluster};
use crate::filter::LogFilters;
use crate::model::LogEntry;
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

    rsx! {
        div { class: "errors-page",
            div { class: "section-head summary-head",
                div {
                    h2 { class: "section-title", "Error clusters" }
                    p { class: "section-sub", "Grouped by exception type, first stack frame, and endpoint" }
                }
                button {
                    class: "btn",
                    onclick: move |_| on_export.call(export_clusters.clone()),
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
    rsx! {
        div { class: "card",
            h3 { class: "chart-title", "{title}" }
            if clusters.is_empty() {
                p { class: "muted", "No matching errors in the current filter." }
            } else {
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
                                        td { "{cluster.count}" }
                                        td { "{cluster.distinct_requests}" }
                                        td { "{cluster.exception_type}" }
                                        td { title: "{cluster.frame}", "{cluster.frame}" }
                                        td { title: "{cluster.endpoint}", "{cluster.endpoint}" }
                                        td { "{cluster.first_seen}" }
                                        td { "{cluster.last_seen}" }
                                        td { "{cluster.sample_trace}" }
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
