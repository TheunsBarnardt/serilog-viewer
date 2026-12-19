//! Event detail / related-call analysis page.

use crate::charts::BarChart;
use crate::data_table::{
    DataTable, DataTableBody, DataTableCell, DataTableHead, DataTableHeader, DataTableRow,
    DataTableWrapper,
};
use crate::json_view::{highlight_json, token_class, JsonTokenKind};
use crate::model::LogEntry;
use crate::stats::related_indices;
use dioxus::prelude::*;
use std::sync::Arc;

#[component]
pub fn EventDetailPage(
    entries: Arc<Vec<LogEntry>>,
    event_id: usize,
    on_back: EventHandler<()>,
    on_open: EventHandler<usize>,
) -> Element {
    let Some(entry) = entries.get(event_id).cloned() else {
        return rsx! {
            div { class: "card empty-hero",
                h2 { "Event not found" }
                button { class: "btn btn-primary", onclick: move |_| on_back.call(()), "Back to overview" }
            }
        };
    };

    let related_idxs = related_indices(&entries, &entry);
    let related_count = related_idxs.len();
    let corr = entry.correlation_id().unwrap_or("—").to_string();
    let file = entry.source_file.display().to_string();
    let level_class = format!("badge {}", entry.level.css_class());
    let level = entry.level.as_str().to_string();
    let time = entry.timestamp_display();
    let elapsed = entry
        .elapsed_ms()
        .map(|ms| format!("{ms:.1} ms"))
        .unwrap_or_else(|| "—".into());
    let status = entry
        .status_code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "—".into());
    let path = entry
        .request_path_base()
        .unwrap_or("—")
        .to_string();
    let method = entry.request_method().unwrap_or("").to_string();

    // Execution graph data from related timed events (X-axis = event time).
    let mut duration_labels: Vec<String> = Vec::new();
    let mut duration_values: Vec<f64> = Vec::new();
    for &i in &related_idxs {
        let e = &entries[i];
        if let Some(ms) = e.elapsed_ms() {
            duration_labels.push(chart_time_label(e));
            duration_values.push((ms * 10.0).round() / 10.0);
        }
    }
    let has_durations = !duration_values.is_empty();
    let json_values = serde_json::to_string(&duration_values).unwrap_or_else(|_| "[]".into());
    let json_labels = serde_json::to_string(&duration_labels).unwrap_or_else(|_| "[]".into());

    let tokens = highlight_json(&entry.raw);
    let error_count = related_idxs
        .iter()
        .filter(|&&i| matches!(entries[i].level.as_str(), "Error" | "Fatal"))
        .count();

    rsx! {
        div { class: "detail-page",
            div { class: "detail-page-toolbar",
                button { class: "btn", onclick: move |_| on_back.call(()), "← Overview" }
                div { class: "detail-page-heading",
                    span { class: "{level_class}", "{level}" }
                    h2 { class: "detail-page-title", "{entry.message}" }
                }
            }

            div { class: "kpi-row detail-kpis",
                div { class: "card kpi-card",
                    div { class: "card-label", "Elapsed" }
                    div { class: "card-value", "{elapsed}" }
                }
                div { class: "card kpi-card",
                    div { class: "card-label", "Status" }
                    div { class: "card-value", "{status}" }
                }
                div { class: "card kpi-card",
                    div { class: "card-label", "Related events" }
                    div { class: "card-value", "{related_count}" }
                }
                div { class: "card kpi-card error",
                    div { class: "card-label", "Errors in trace" }
                    div { class: "card-value error", "{error_count}" }
                }
            }

            div { class: "detail-meta card",
                div { class: "meta-row",
                    span { class: "meta-key", "Time" }
                    span { "{time}" }
                }
                if !method.is_empty() || path != "—" {
                    div { class: "meta-row",
                        span { class: "meta-key", "Request path" }
                        span { "{method} {path}" }
                    }
                }
                div { class: "meta-row",
                    span { class: "meta-key", "TraceId" }
                    code { class: "meta-code", "{corr}" }
                }
                div { class: "meta-row",
                    span { class: "meta-key", "File" }
                    span { class: "muted", "{file}" }
                }
            }

            if let Some(ex) = entry.exception.clone() {
                div { class: "section-head",
                    h2 { class: "section-title", "Exception" }
                    p { class: "section-sub", "Full stack — root cause for this event" }
                }
                pre { class: "exception exception-full", "{ex}" }
            }

            div { class: "section-head",
                h2 { class: "section-title", "Execution times" }
                p { class: "section-sub", "Elapsed ms for timed events in this trace" }
            }
            div { class: "card chart-card",
                div { class: "chart-card-body",
                    if has_durations {
                        BarChart {
                            json_values,
                            json_labels,
                            show_yaxis: Some(true),
                            show_grid: Some(true),
                            value_prefix: "".to_string(),
                            class: "exec-chart".to_string(),
                        }
                    } else {
                        div { class: "muted", "No Elapsed timing on related events." }
                    }
                }
            }

            div { class: "section-head",
                h2 { class: "section-title", "Related calls" }
                p { class: "section-sub", "All events sharing this TraceId / RequestId · click to inspect" }
            }
            RelatedCallsTable {
                entries: entries.clone(),
                indices: related_idxs.clone(),
                focus_id: event_id,
                on_open,
            }

            div { class: "section-head",
                h2 { class: "section-title", "Raw JSON" }
                p { class: "section-sub", "Original NDJSON event" }
            }
            pre { class: "json-view",
                for token in tokens.iter() {
                    {
                        let class = token_class(token.kind);
                        if token.kind == JsonTokenKind::Whitespace || class.is_empty() {
                            rsx! { "{token.text}" }
                        } else {
                            rsx! { span { class: "{class}", "{token.text}" } }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn RelatedCallsTable(
    entries: Arc<Vec<LogEntry>>,
    indices: Vec<usize>,
    focus_id: usize,
    on_open: EventHandler<usize>,
) -> Element {
    let max_ms = indices
        .iter()
        .filter_map(|&i| entries[i].elapsed_ms())
        .fold(0.0_f64, f64::max)
        .max(1.0);

    if indices.is_empty() {
        return rsx! {
            div { class: "card related-panel",
                div { class: "muted", "No related calls for this trace." }
            }
        };
    }

    rsx! {
        DataTableWrapper { class: "related-table".to_string(),
            DataTable {
                DataTableHeader {
                    DataTableRow {
                        DataTableHead { class: "px-4", "Time" }
                        DataTableHead { class: "px-4", "Level" }
                        DataTableHead { class: "px-4", "Call" }
                        DataTableHead { class: "px-4 ms-cell", "Elapsed" }
                        DataTableHead { class: "px-4", "SourceContext" }
                    }
                }
                DataTableBody {
                    for &idx in indices.iter() {
                        {
                            let e = &entries[idx];
                            let id = e.id;
                            let focused = id == focus_id;
                            let data_state = if focused {
                                "selected".to_string()
                            } else {
                                String::new()
                            };
                            let level_class = format!("badge {}", e.level.css_class());
                            let level = e.level.as_str().to_string();
                            let time = e.timestamp_display();
                            let label = e.http_label();
                            let ctx = e.source_context().unwrap_or("").to_string();
                            let ms = e.elapsed_ms();
                            let ms_label = ms
                                .map(|v| format!("{v:.1} ms"))
                                .unwrap_or_else(|| "—".into());
                            let pct = ms.map(|v| (v / max_ms) * 100.0).unwrap_or(0.0);
                            let bar_class = match e.level.as_str() {
                                "Error" | "Fatal" => "exec-bar err",
                                "Warning" => "exec-bar warn",
                                _ => "exec-bar",
                            };
                            rsx! {
                                DataTableRow {
                                    data_state,
                                    onclick: move |_| on_open.call(id),
                                    DataTableCell { class: "time-cell", "{time}" }
                                    DataTableCell {
                                        span { class: "{level_class}", "{level}" }
                                    }
                                    DataTableCell {
                                        class: "msg-cell",
                                        title: "{label}",
                                        "{label}"
                                    }
                                    DataTableCell { class: "ms-cell",
                                        div { class: "dt-duration",
                                            span { class: "related-ms", "{ms_label}" }
                                            div { class: "dt-duration-track",
                                                div { class: "{bar_class}", style: "width: {pct}%;" }
                                            }
                                        }
                                    }
                                    DataTableCell {
                                        class: "msg-cell",
                                        title: "{ctx}",
                                        "{ctx}"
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

fn chart_time_label(entry: &LogEntry) -> String {
    match &entry.timestamp {
        // Second resolution keeps the axis readable; ms cluttered the range.
        Some(ts) => ts.format("%H:%M:%S").to_string(),
        None => "—".to_string(),
    }
}
