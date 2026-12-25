//! Event detail / related-call analysis page.

use crate::charts::BarChart;
use crate::data_table::{
    DataTable, DataTableBody, DataTableCell, DataTableHead, DataTableHeader, DataTableRow,
    DataTableWrapper,
};
use crate::grid_view::HighlightText;
use crate::json_view::{highlight_json, token_class, JsonTokenKind};
use crate::model::LogEntry;
use crate::redact::redact_text;
use crate::stats::related_indices_with_index;
use crate::watch::parse_query_params;
use std::collections::HashMap;
use dioxus::prelude::*;
use std::sync::Arc;

#[component]
pub fn EventDetailPage(
    entries: Arc<Vec<LogEntry>>,
    corr_index: Arc<HashMap<String, Vec<usize>>>,
    event_id: usize,
    filtered_indices: Arc<Vec<usize>>,
    search: String,
    redact: bool,
    on_back: EventHandler<()>,
    on_open: EventHandler<usize>,
    on_filter: EventHandler<crate::filter::LogFilters>,
    on_export_trace: EventHandler<usize>,
) -> Element {
    let Some(entry) = entries.get(event_id).cloned() else {
        return rsx! {
            div { class: "card empty-hero",
                h2 { "Event not found" }
                button { class: "btn btn-primary", onclick: move |_| on_back.call(()), "Back to Events" }
            }
        };
    };

    let related_idxs = related_indices_with_index(&entries, &entry, Some(&corr_index));
    let related_count = related_idxs.len();
    let corr = entry.correlation_id().unwrap_or("—").to_string();
    let file = entry.source_label();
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

    let raw_pretty = if redact {
        redact_text(&entry.raw_pretty())
    } else {
        entry.raw_pretty()
    };
    let raw_value = serde_json::from_str(&raw_pretty).unwrap_or_else(|_| entry.raw_value());
    let tokens = highlight_json(&raw_value);
    let exception_text = entry.exception.as_ref().map(|ex| {
        if redact {
            redact_text(ex)
        } else {
            ex.clone()
        }
    });
    let query_params = parse_query_params(&entry.query_string().unwrap_or_default());
    let filtered_pos = filtered_indices.iter().position(|&i| i == event_id);
    let prev_id = filtered_pos.and_then(|i| i.checked_sub(1).map(|j| filtered_indices[j]));
    let next_id = filtered_pos.and_then(|i| filtered_indices.get(i + 1).copied());
    let first_error = related_idxs.iter().copied().find(|&i| {
        matches!(entries[i].level.as_str(), "Error" | "Fatal")
    });
    let message = if redact {
        redact_text(&entry.message)
    } else {
        entry.message.clone()
    };
    let corr_copy = corr.clone();
    let error_count = related_idxs
        .iter()
        .filter(|&&i| matches!(entries[i].level.as_str(), "Error" | "Fatal"))
        .count();

    rsx! {
        div { class: "detail-page",
            div { class: "detail-page-toolbar",
                button { class: "btn", onclick: move |_| on_back.call(()), "← Events" }
                button {
                    class: "btn",
                    disabled: prev_id.is_none(),
                    onclick: move |_| {
                        if let Some(id) = prev_id {
                            on_open.call(id);
                        }
                    },
                    "Prev"
                }
                button {
                    class: "btn",
                    disabled: next_id.is_none(),
                    onclick: move |_| {
                        if let Some(id) = next_id {
                            on_open.call(id);
                        }
                    },
                    "Next"
                }
                button {
                    class: "btn",
                    onclick: {
                        let corr_copy = corr_copy.clone();
                        move |_| copy_text(&corr_copy)
                    },
                    "Copy TraceId"
                }
                button {
                    class: "btn",
                    onclick: {
                        let req = entry.request_id().unwrap_or("").to_string();
                        move |_| copy_text(&req)
                    },
                    "Copy RequestId"
                }
                button {
                    class: "btn",
                    onclick: {
                        let message = message.clone();
                        move |_| copy_text(&message)
                    },
                    "Copy message"
                }
                if exception_text.is_some() {
                    button {
                        class: "btn",
                        onclick: {
                            let ex = exception_text.clone().unwrap_or_default();
                            move |_| copy_text(&ex)
                        },
                        "Copy exception"
                    }
                }
                button {
                    class: "btn",
                    onclick: {
                        let raw = raw_pretty.clone();
                        move |_| copy_text(&raw)
                    },
                    "Copy JSON"
                }
                button {
                    class: "btn",
                    onclick: {
                        let corr = entry.correlation_id().unwrap_or("").to_string();
                        move |_| {
                            let mut filters = crate::filter::LogFilters::default();
                            filters.correlation_id = corr.clone();
                            on_filter.call(filters);
                        }
                    },
                    "Show this request only"
                }
                button {
                    class: "btn",
                    onclick: move |_| on_export_trace.call(event_id),
                    "Export trace"
                }
                div { class: "detail-page-heading",
                    span { class: "{level_class}", "{level}" }
                    h2 { class: "detail-page-title", "{message}" }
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
                if !query_params.is_empty() {
                    div { class: "meta-row",
                        span { class: "meta-key", "Query" }
                        span {
                            for (k, v) in query_params {
                                {
                                    let shown = if redact { redact_text(&format!("{k}={v}")) } else { format!("{k}={v}") };
                                    rsx! { code { class: "meta-code", "{shown} " } }
                                }
                            }
                        }
                    }
                }
                div { class: "meta-row",
                    span { class: "meta-key", "TraceId" }
                    code { class: "meta-code", "{corr}" }
                }
                div { class: "meta-row",
                    span { class: "meta-key", "Source" }
                    span { class: "muted", "{file}" }
                }
            }

            if let Some(ex) = exception_text.clone() {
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
                h2 { class: "section-title", "Request waterfall" }
                p { class: "section-sub", "Chronological events for this TraceId / RequestId, with gaps between calls" }
            }
            TraceWaterfall {
                entries: entries.clone(),
                indices: related_idxs.clone(),
                first_error,
                on_open,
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
                        let text = token.text.clone();
                        let needle = search.clone();
                        if token.kind == JsonTokenKind::Whitespace || class.is_empty() {
                            rsx! { HighlightText { text, needle } }
                        } else {
                            rsx! { span { class: "{class}", HighlightText { text, needle } } }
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

#[component]
fn TraceWaterfall(
    entries: Arc<Vec<LogEntry>>,
    indices: Vec<usize>,
    first_error: Option<usize>,
    on_open: EventHandler<usize>,
) -> Element {
    if indices.is_empty() {
        return rsx! { div { class: "muted", "No related events." } };
    }
    let start = indices
        .iter()
        .find_map(|&i| entries[i].timestamp.map(|ts| ts.timestamp_millis()));
    rsx! {
        div { class: "card waterfall",
            for (pos, &idx) in indices.iter().enumerate() {
                {
                    let e = &entries[idx];
                    let id = e.id;
                    let time = e.timestamp_display();
                    let label = e.http_label();
                    let gap = if pos == 0 {
                        "start".to_string()
                    } else {
                        match (entries[indices[pos - 1]].timestamp, e.timestamp) {
                            (Some(a), Some(b)) => format!("+{} ms", b.timestamp_millis() - a.timestamp_millis()),
                            _ => "—".into(),
                        }
                    };
                    let offset = match (start, e.timestamp) {
                        (Some(s), Some(ts)) => ts.timestamp_millis() - s,
                        _ => 0,
                    };
                    let class = if first_error == Some(idx) {
                        "waterfall-row first-error"
                    } else {
                        "waterfall-row"
                    };
                    rsx! {
                        button {
                            class: "{class}",
                            onclick: move |_| on_open.call(id),
                            span { class: "waterfall-time", "{time}" }
                            span { class: "waterfall-gap", "{gap}" }
                            span { class: "waterfall-offset", "+{offset} ms" }
                            span { class: "waterfall-label", "{label}" }
                        }
                    }
                }
            }
        }
    }
}

fn copy_text(text: &str) {
    let escaped = text.replace('\\', "\\\\").replace('\'', "\\'");
    let _ = document::eval(&format!(
        "navigator.clipboard && navigator.clipboard.writeText('{escaped}')"
    ));
}

fn chart_time_label(entry: &LogEntry) -> String {
    match &entry.timestamp {
        // Second resolution keeps the axis readable; ms cluttered the range.
        Some(ts) => ts.format("%H:%M:%S").to_string(),
        None => "—".to_string(),
    }
}
