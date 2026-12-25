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
use crate::ui::{copy_text, format_count, Icon, Menu};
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
    let mut copied = use_signal(|| false);
    let copy = use_callback(move |text: String| {
        copy_text(&text);
        copied.set(true);
        spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            copied.set(false);
        });
    });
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
    let duration_count = duration_values.len();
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
    let position = filtered_pos
        .map(|i| format!("{} of {}", format_count(i + 1), format_count(filtered_indices.len())))
        .unwrap_or_else(|| "Not in current filter".into());
    let trace_id = entry.correlation_id().unwrap_or("").to_string();
    let request_id = entry.request_id().unwrap_or("").to_string();
    let status_class = match entry.status_code() {
        Some(c) if c >= 500 => "error",
        Some(c) if c >= 400 => "warning",
        Some(_) => "success",
        None => "",
    };
    let errors_class = if related_idxs.iter().any(|&i| matches!(entries[i].level.as_str(), "Error" | "Fatal")) {
        "error"
    } else {
        ""
    };
    let error_count = related_idxs
        .iter()
        .filter(|&&i| matches!(entries[i].level.as_str(), "Error" | "Fatal"))
        .count();

    rsx! {
        div { class: "detail-page",
            div { class: "detail-page-toolbar",
                button { class: "btn", onclick: move |_| on_back.call(()), Icon { name: "chevron-left" } "Events" }
                div { class: "btn-group", role: "group", "aria-label": "Move between events",
                    button {
                        class: "btn",
                        disabled: prev_id.is_none(),
                        title: "Previous event (K)",
                        "aria-label": "Previous event",
                        onclick: move |_| {
                            if let Some(id) = prev_id {
                                on_open.call(id);
                            }
                        },
                        Icon { name: "chevron-left" }
                    }
                    button {
                        class: "btn",
                        disabled: next_id.is_none(),
                        title: "Next event (J)",
                        "aria-label": "Next event",
                        onclick: move |_| {
                            if let Some(id) = next_id {
                                on_open.call(id);
                            }
                        },
                        Icon { name: "chevron-right" }
                    }
                }
                span { class: "muted detail-position", "{position}" }
                div { class: "toolbar-spacer" }
                button {
                    class: "btn",
                    disabled: trace_id.is_empty(),
                    title: "Open Events with only this TraceId / RequestId",
                    onclick: {
                        let trace_id = trace_id.clone();
                        move |_| {
                            let mut filters = crate::filter::LogFilters::default();
                            filters.correlation_id = trace_id.clone();
                            on_filter.call(filters);
                        }
                    },
                    Icon { name: "filter" }
                    "Show this request only"
                }
                button {
                    class: "btn",
                    onclick: move |_| on_export_trace.call(event_id),
                    Icon { name: "download" }
                    "Export trace"
                }
                Menu { label: if copied() { "Copied" } else { "Copy" }, icon: "copy",
                    button {
                        class: "menu-item",
                        disabled: false,
                        onclick: {
                            let text = message.clone();
                            move |_| copy.call(text.clone())
                        },
                        "Message"
                    }
                    if let Some(ex) = exception_text.clone() {
                        button {
                            class: "menu-item",
                            onclick: move |_| copy.call(ex.clone()),
                            "Exception"
                        }
                    }
                    button {
                        class: "menu-item",
                        disabled: trace_id.is_empty(),
                        onclick: {
                            let text = trace_id.clone();
                            move |_| copy.call(text.clone())
                        },
                        "Trace ID"
                    }
                    button {
                        class: "menu-item",
                        disabled: request_id.is_empty(),
                        onclick: {
                            let text = request_id.clone();
                            move |_| copy.call(text.clone())
                        },
                        "Request ID"
                    }
                    button {
                        class: "menu-item",
                        disabled: false,
                        onclick: {
                            let text = raw_pretty.clone();
                            move |_| copy.call(text.clone())
                        },
                        "Raw JSON"
                    }
                }
            }
            div { class: "detail-page-heading",
                span { class: "{level_class}", "{level}" }
                h2 { class: "detail-page-title", "{message}" }
            }

            div { class: "kpi-row detail-kpis",
                div { class: "card kpi-card",
                    div { class: "card-label", "Elapsed" }
                    div { class: "card-value", "{elapsed}" }
                }
                div { class: "card kpi-card",
                    div { class: "card-label", "Status" }
                    div { class: "card-value {status_class}", "{status}" }
                }
                div { class: "card kpi-card",
                    div { class: "card-label", "Related events" }
                    div { class: "card-value", "{related_count}" }
                }
                div { class: "card kpi-card {errors_class}",
                    div { class: "card-label", "Errors in trace" }
                    div { class: "card-value {errors_class}", "{error_count}" }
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
                h2 { class: "section-title", "Request waterfall" }
                p { class: "section-sub", "Where the time went in this request. Click a row to open that event" }
            }
            TraceWaterfall {
                entries: entries.clone(),
                indices: related_idxs.clone(),
                first_error,
                focus_id: event_id,
                on_open,
            }

            // One bar has nothing to compare against; the waterfall already shows it.
            if duration_count > 1 {
                div { class: "section-head",
                    h2 { class: "section-title", "Execution times" }
                    p { class: "section-sub", "Elapsed ms for timed events in this trace" }
                }
                div { class: "card chart-card",
                    div { class: "chart-card-body",
                        BarChart {
                            json_values,
                            json_labels,
                            show_yaxis: Some(true),
                            show_grid: Some(true),
                            value_prefix: "".to_string(),
                            class: "exec-chart".to_string(),
                        }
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
    focus_id: usize,
    on_open: EventHandler<usize>,
) -> Element {
    if indices.is_empty() {
        return rsx! { div { class: "muted", "No related events." } };
    }
    let spans: Vec<Option<(f64, f64)>> = indices.iter().map(|&i| event_span(&entries[i])).collect();
    let bars = waterfall_bars(&spans);
    rsx! {
        div { class: "card waterfall",
            for (pos, &idx) in indices.iter().enumerate() {
                {
                    let e = &entries[idx];
                    let id = e.id;
                    let time = e
                        .timestamp
                        .map(|ts| ts.format("%H:%M:%S%.3f").to_string())
                        .unwrap_or_else(|| "—".into());
                    let full_time = e.timestamp_display();
                    let label = e.http_label();
                    let gap = if pos == 0 {
                        "start".to_string()
                    } else {
                        match (entries[indices[pos - 1]].timestamp, e.timestamp) {
                            (Some(a), Some(b)) => format!("+{} ms", b.timestamp_millis() - a.timestamp_millis()),
                            _ => "—".into(),
                        }
                    };
                    let elapsed = e.elapsed_ms().map(|ms| format!("{ms:.1} ms")).unwrap_or_default();
                    let mut class = "waterfall-row".to_string();
                    if first_error == Some(idx) {
                        class.push_str(" first-error");
                    }
                    if id == focus_id {
                        class.push_str(" current");
                    }
                    let bar_class = format!("waterfall-bar {}", e.level.css_class());
                    let bar = bars[pos];
                    rsx! {
                        button {
                            class: "{class}",
                            title: "{label}",
                            onclick: move |_| on_open.call(id),
                            span { class: "waterfall-time", title: "{full_time}", "{time}" }
                            span { class: "waterfall-gap", title: "Time since the previous event", "{gap}" }
                            span { class: "waterfall-label", "{label}" }
                            span { class: "waterfall-track",
                                if let Some((left, width)) = bar {
                                    span { class: "{bar_class}", style: "left: {left:.2}%; width: {width:.2}%;" }
                                }
                            }
                            span { class: "waterfall-elapsed", "{elapsed}" }
                        }
                    }
                }
            }
        }
    }
}

/// Start and end in ms. Serilog writes timed events when the work completes,
/// so the timestamp is the end and `Elapsed` reaches back to the start.
fn event_span(entry: &LogEntry) -> Option<(f64, f64)> {
    let end = entry.timestamp?.timestamp_millis() as f64;
    Some((end - entry.elapsed_ms().unwrap_or(0.0).max(0.0), end))
}

/// Scale spans to `(left %, width %)`, keeping instant events visible.
fn waterfall_bars(spans: &[Option<(f64, f64)>]) -> Vec<Option<(f64, f64)>> {
    const MIN_WIDTH: f64 = 0.8;
    let start = spans.iter().flatten().map(|s| s.0).fold(f64::INFINITY, f64::min);
    let end = spans.iter().flatten().map(|s| s.1).fold(f64::NEG_INFINITY, f64::max);
    let total = (end - start).max(1.0);
    spans
        .iter()
        .map(|span| {
            span.map(|(from, to)| {
                let width = ((to - from) / total * 100.0).clamp(MIN_WIDTH, 100.0);
                let left = ((from - start) / total * 100.0).min(100.0 - width);
                (left, width)
            })
        })
        .collect()
}

fn chart_time_label(entry: &LogEntry) -> String {
    match &entry.timestamp {
        // Second resolution keeps the axis readable; ms cluttered the range.
        Some(ts) => ts.format("%H:%M:%S").to_string(),
        None => "—".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waterfall_bars_scale_to_the_whole_trace() {
        let bars = waterfall_bars(&[Some((0.0, 200.0)), Some((50.0, 100.0)), None, Some((200.0, 200.0))]);
        assert_eq!(bars[0], Some((0.0, 100.0)));
        assert_eq!(bars[1], Some((25.0, 25.0)));
        assert_eq!(bars[2], None);
        let (left, width) = bars[3].unwrap();
        assert!(width > 0.0 && left + width <= 100.0);
    }

    #[test]
    fn waterfall_bars_handle_a_single_instant() {
        let (left, width) = waterfall_bars(&[Some((5.0, 5.0))])[0].unwrap();
        assert!(left >= 0.0 && width > 0.0 && left + width <= 100.0);
    }
}
