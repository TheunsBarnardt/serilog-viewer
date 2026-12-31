//! Event detail / related-call analysis page.

use crate::grid_view::HighlightText;
use crate::json_view::{highlight_pretty_json, token_class, JsonToken, JsonTokenKind};
use crate::model::LogEntry;
use crate::redact::redact_text;
use crate::stats::related_indices_in_time_order;
use crate::ui::{copy_text, format_count, Icon, Menu};
use crate::watch::parse_query_params;
use dioxus::prelude::*;
use std::collections::HashMap;
use std::sync::Arc;

const RELATED_PREVIEW: usize = 200;

#[derive(Clone, PartialEq)]
struct DetailModel {
    related_idxs: Vec<usize>,
    related_count: usize,
    raw_pretty: String,
    exception_text: Option<String>,
    prev_id: Option<usize>,
    next_id: Option<usize>,
    first_error: Option<usize>,
    message: String,
    position: String,
    trace_id: String,
    request_id: String,
    errors_class: &'static str,
    error_count: usize,
}

fn build_detail(
    entries: &[LogEntry],
    corr_index: &HashMap<String, Vec<usize>>,
    event_id: usize,
    filtered_indices: &[usize],
    redact: bool,
) -> Option<DetailModel> {
    let entry = entries.get(event_id)?;
    let related_idxs = related_indices_in_time_order(entries, entry, Some(corr_index));
    let related_count = related_idxs.len();
    let raw_pretty = if redact {
        redact_text(&entry.raw_pretty())
    } else {
        entry.raw_pretty()
    };
    let exception_text =
        entry
            .exception
            .as_ref()
            .map(|ex| if redact { redact_text(ex) } else { ex.clone() });
    let filtered_pos = filtered_indices.iter().position(|&i| i == event_id);
    let first_error = related_idxs
        .iter()
        .copied()
        .find(|&i| matches!(entries[i].level.as_str(), "Error" | "Fatal"));
    let error_count = related_idxs
        .iter()
        .filter(|&&i| matches!(entries[i].level.as_str(), "Error" | "Fatal"))
        .count();
    Some(DetailModel {
        related_idxs,
        related_count,
        raw_pretty,
        exception_text,
        prev_id: filtered_pos.and_then(|i| i.checked_sub(1).map(|j| filtered_indices[j])),
        next_id: filtered_pos.and_then(|i| filtered_indices.get(i + 1).copied()),
        first_error,
        message: if redact {
            redact_text(&entry.message)
        } else {
            entry.message.clone()
        },
        position: filtered_pos
            .map(|i| {
                format!(
                    "{} of {}",
                    format_count(i + 1),
                    format_count(filtered_indices.len())
                )
            })
            .unwrap_or_else(|| "Not in current filter".into()),
        trace_id: entry.correlation_id().unwrap_or("").to_string(),
        request_id: entry.request_id().unwrap_or("").to_string(),
        errors_class: if error_count > 0 { "error" } else { "" },
        error_count,
    })
}

#[component]
pub fn EventDetailPage(
    entries: Arc<Vec<LogEntry>>,
    corr_index: Arc<HashMap<String, Vec<usize>>>,
    event_id: usize,
    filtered_indices: Arc<Vec<usize>>,
    search: String,
    redact: bool,
    maximized: bool,
    on_close: EventHandler<()>,
    on_open: EventHandler<usize>,
    on_filter: EventHandler<crate::filter::LogFilters>,
    on_export_trace: EventHandler<usize>,
    on_export_pdf: EventHandler<usize>,
    on_toggle_maximize: EventHandler<()>,
) -> Element {
    let mut copied = use_signal(|| false);
    let mut show_all_related = use_signal(|| false);
    let mut drawer_id = use_signal(|| None::<usize>);
    let mut drawer_focus_json = use_signal(|| false);
    use_effect(use_reactive((&event_id,), move |_| {
        show_all_related.set(false);
        drawer_focus_json.set(false);
        drawer_id.set(Some(event_id));
    }));
    use_effect(use_reactive((&drawer_id,), move |_| {
        if drawer_id().is_some() {
            let script = if *drawer_focus_json.peek() {
                "const jump = () => { const body = document.querySelector('.step-drawer-body'); const json = document.getElementById('step-drawer-json'); if (body && json) body.scrollTop += json.getBoundingClientRect().top - body.getBoundingClientRect().top; }; jump(); requestAnimationFrame(() => requestAnimationFrame(jump));"
            } else {
                "const reset = () => { const body = document.querySelector('.step-drawer-body'); if (body) body.scrollTop = 0; }; reset(); requestAnimationFrame(() => requestAnimationFrame(reset));"
            };
            drawer_focus_json.set(false);
            let _ = document::eval(script);
        }
    }));
    let copy = use_callback(move |text: String| {
        copy_text(&text);
        copied.set(true);
        spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            copied.set(false);
        });
    });
    let model = use_memo(use_reactive(
        (&entries, &corr_index, &event_id, &filtered_indices, &redact),
        move |(entries, corr_index, event_id, filtered_indices, redact)| {
            build_detail(&entries, &corr_index, event_id, &filtered_indices, redact)
        },
    ));
    let Some(model) = model() else {
        return rsx! {
            div { class: "card empty-hero",
                h2 { "Event not found" }
                button { class: "btn btn-primary", onclick: move |_| on_close.call(()), "Close" }
            }
        };
    };

    let related_idxs = model.related_idxs.clone();
    let related_count = model.related_count;
    let raw_pretty = model.raw_pretty.clone();
    let exception_text = model.exception_text.clone();
    let prev_id = model.prev_id;
    let next_id = model.next_id;
    let first_error = model.first_error;
    let message = model.message.clone();
    let position = model.position.clone();
    let trace_id = model.trace_id.clone();
    let request_id = model.request_id.clone();
    let errors_class = model.errors_class;
    let error_count = model.error_count;
    let preview = if show_all_related() || related_idxs.len() <= RELATED_PREVIEW {
        related_idxs.clone()
    } else {
        related_idxs.iter().copied().take(RELATED_PREVIEW).collect()
    };
    let hidden_related = related_count.saturating_sub(preview.len());
    let maximize_title = if maximized {
        "Restore dialog size"
    } else {
        "Maximize to see the calls better"
    };
    let maximize_label = if maximized {
        "Restore dialog size"
    } else {
        "Maximize dialog"
    };
    let maximize_icon = if maximized { "restore" } else { "maximize" };
    let maximize_text = if maximized { "Restore" } else { "Expand" };

    rsx! {
        div { class: "detail-page",
            div { class: "detail-page-toolbar",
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
                    title: "{maximize_title}",
                    "aria-label": "{maximize_label}",
                    onclick: move |_| on_toggle_maximize.call(()),
                    Icon { name: maximize_icon }
                    "{maximize_text}"
                }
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
                button {
                    class: "btn",
                    title: "Save a formatted PDF of this Event analysis",
                    onclick: move |_| on_export_pdf.call(event_id),
                    Icon { name: "download" }
                    "Export PDF"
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
            div { class: "detail-page-scroll",
                div { class: "section-head",
                    h2 { class: "section-title", "Call flow" }
                    p { class: "section-sub", "What ran, in order, and where the time went. Click a step to inspect it. Double-click to open its raw JSON" }
                }
                CallFlow {
                    entries: entries.clone(),
                    indices: preview.clone(),
                    first_error,
                    focus_id: event_id,
                    inspect_id: drawer_id(),
                    redact,
                    on_inspect: move |id| {
                        drawer_focus_json.set(false);
                        drawer_id.set(Some(id));
                    },
                    on_open_json: move |id| {
                        if drawer_id() == Some(id) {
                            let _ = document::eval(
                                "const body = document.querySelector('.step-drawer-body'); const json = document.getElementById('step-drawer-json'); if (body && json) body.scrollTop += json.getBoundingClientRect().top - body.getBoundingClientRect().top;",
                            );
                        } else {
                            drawer_focus_json.set(true);
                            drawer_id.set(Some(id));
                        }
                    },
                }
                if hidden_related > 0 {
                    button {
                        class: "btn",
                        onclick: move |_| show_all_related.set(true),
                        "Show {hidden_related} more steps"
                    }
                }
            }
            if let Some(id) = drawer_id() {
                StepDrawer {
                    entries: entries.clone(),
                    event_id: id,
                    related_count,
                    error_count,
                    errors_class,
                    search: search.clone(),
                    redact,
                    on_close: move |_| drawer_id.set(None),
                    on_open: move |id| {
                        drawer_id.set(None);
                        on_open.call(id);
                    },
                    on_open_json: move |_| {
                        let _ = document::eval(
                            "const body = document.querySelector('.step-drawer-body'); const json = document.getElementById('step-drawer-json'); if (body && json) body.scrollTop += json.getBoundingClientRect().top - body.getBoundingClientRect().top;",
                        );
                    },
                }
            }
        }
    }
}

#[component]
fn CallFlow(
    entries: Arc<Vec<LogEntry>>,
    indices: Vec<usize>,
    first_error: Option<usize>,
    focus_id: usize,
    inspect_id: Option<usize>,
    redact: bool,
    on_inspect: EventHandler<usize>,
    on_open_json: EventHandler<usize>,
) -> Element {
    if indices.is_empty() {
        return rsx! { div { class: "muted", "No related events." } };
    }
    let spans: Vec<Option<(f64, f64)>> = indices.iter().map(|&i| event_span(&entries[i])).collect();
    let bars = waterfall_bars(&spans);
    rsx! {
        div { class: "card call-flow",
            for (pos, &idx) in indices.iter().enumerate() {
                {
                    let e = &entries[idx];
                    let id = e.id;
                    let step = pos + 1;
                    let time = e
                        .timestamp
                        .map(|ts| ts.format("%H:%M:%S%.3f").to_string())
                        .unwrap_or_else(|| "—".into());
                    let full_time = e.timestamp_display();
                    let gap = if pos == 0 {
                        "start".to_string()
                    } else {
                        match (entries[indices[pos - 1]].timestamp, e.timestamp) {
                            (Some(a), Some(b)) => format!("+{} ms", b.timestamp_millis() - a.timestamp_millis()),
                            _ => "—".into(),
                        }
                    };
                    let kind = e.flow_kind();
                    let action = flow_action(e, redact);
                    let call = flow_call(e, redact);
                    let source = e
                        .source_context()
                        .map(|s| s.to_string())
                        .or_else(|| e.collection_name().map(|s| s.to_string()))
                        .unwrap_or_else(|| e.source_label());
                    let status = e
                        .status_code()
                        .map(|c| c.to_string())
                        .unwrap_or_default();
                    let elapsed = e.elapsed_ms().map(|ms| format!("{ms:.1} ms")).unwrap_or_default();
                    let level_class = format!("badge {}", e.level.css_class());
                    let level = e.level.as_str().to_string();
                    let bar_class = format!("waterfall-bar {}", e.level.css_class());
                    let bar = bars[pos];
                    let mut class = "call-flow-step".to_string();
                    if first_error == Some(idx) {
                        class.push_str(" first-error");
                    }
                    if id == focus_id {
                        class.push_str(" current");
                    }
                    if inspect_id == Some(id) {
                        class.push_str(" inspected");
                    }
                    if matches!(e.level.as_str(), "Error" | "Fatal") {
                        class.push_str(" error");
                    }
                    rsx! {
                        button {
                            class: "{class}",
                            title: "{action}. Click to inspect. Double-click to open raw JSON",
                            onclick: move |_| on_inspect.call(id),
                            ondoubleclick: move |e| {
                                e.prevent_default();
                                on_open_json.call(id);
                            },
                            span { class: "call-flow-rail",
                                span { class: "call-flow-num", "{step}" }
                            }
                            span { class: "call-flow-when",
                                span { class: "call-flow-time", title: "{full_time}", "{time}" }
                                span { class: "call-flow-gap", title: "Time since the previous step", "{gap}" }
                            }
                            span { class: "call-flow-body",
                                span { class: "call-flow-top",
                                    span { class: "call-flow-kind", "{kind}" }
                                    span { class: "{level_class}", "{level}" }
                                    if !status.is_empty() {
                                        span { class: "call-flow-status", "{status}" }
                                    }
                                }
                                span { class: "call-flow-action", "{action}" }
                                if !call.is_empty() && call != action {
                                    span { class: "call-flow-call", "{call}" }
                                }
                                span { class: "call-flow-source muted", "{source}" }
                            }
                            span { class: "waterfall-track call-flow-track",
                                if let Some((left, width)) = bar {
                                    span { class: "{bar_class}", style: "left: {left:.2}%; width: {width:.2}%;" }
                                }
                            }
                            span { class: "call-flow-elapsed", "{elapsed}" }
                        }
                    }
                }
            }
        }
    }
}

/// What this step actually did: the rendered message, then the HTTP call.
fn flow_action(entry: &LogEntry, redact: bool) -> String {
    let action = entry.flow_action();
    if redact {
        redact_text(&action)
    } else {
        action
    }
}

fn flow_call(entry: &LogEntry, redact: bool) -> String {
    let label = match (entry.request_method(), entry.request_path_base()) {
        (Some(m), Some(p)) => format!("{m} {p}"),
        (None, Some(p)) => p.to_string(),
        (Some(m), None) => m.to_string(),
        (None, None) => String::new(),
    };
    if label.is_empty() {
        String::new()
    } else if redact {
        redact_text(&label)
    } else {
        label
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
    let start = spans
        .iter()
        .flatten()
        .map(|s| s.0)
        .fold(f64::INFINITY, f64::min);
    let end = spans
        .iter()
        .flatten()
        .map(|s| s.1)
        .fold(f64::NEG_INFINITY, f64::max);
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

#[component]
fn StepDrawer(
    entries: Arc<Vec<LogEntry>>,
    event_id: usize,
    related_count: usize,
    error_count: usize,
    errors_class: &'static str,
    search: String,
    redact: bool,
    on_close: EventHandler<()>,
    on_open: EventHandler<usize>,
    on_open_json: EventHandler<usize>,
) -> Element {
    let Some(entry) = entries.get(event_id) else {
        return rsx! {};
    };
    let level_class = format!("badge {}", entry.level.css_class());
    let level = entry.level.as_str().to_string();
    let kind = entry.flow_kind().to_string();
    let message = if redact {
        redact_text(&entry.message)
    } else {
        entry.message.clone()
    };
    let action = flow_action(entry, redact);
    let time = entry.timestamp_display();
    let elapsed = entry
        .elapsed_ms()
        .map(|ms| format!("{ms:.1} ms"))
        .unwrap_or_else(|| "—".into());
    let status = entry
        .status_code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "—".into());
    let status_class = match entry.status_code() {
        Some(c) if c >= 500 => "error",
        Some(c) if c >= 400 => "warning",
        Some(_) => "success",
        None => "",
    };
    let method = entry.request_method().unwrap_or("").to_string();
    let path = entry.request_path_base().unwrap_or("—").to_string();
    let query_params = parse_query_params(&entry.query_string().unwrap_or_default());
    let trace_id = entry.correlation_id().unwrap_or("—").to_string();
    let request_id = entry.request_id().unwrap_or("").to_string();
    let shown = |value: Option<&str>| match value {
        Some(v) if redact => redact_text(v),
        Some(v) => v.to_string(),
        None => String::new(),
    };
    let client_ip = shown(entry.source_ip());
    let client_ip = if client_ip.is_empty() {
        "Not recorded".to_string()
    } else {
        client_ip
    };
    let server = shown(entry.server_name());
    let source = entry.source_label();
    let context = entry
        .source_context()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let raw_pretty = if redact {
        redact_text(&entry.raw_pretty())
    } else {
        entry.raw_pretty()
    };
    let tokens = highlight_pretty_json(&raw_pretty);
    let exception_text =
        entry
            .exception
            .as_ref()
            .map(|ex| if redact { redact_text(ex) } else { ex.clone() });
    let mut copied = use_signal(|| false);
    let copy_json = {
        let raw_pretty = raw_pretty.clone();
        move |_| {
            copy_text(&raw_pretty);
            copied.set(true);
            spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                copied.set(false);
            });
        }
    };

    rsx! {
        aside {
            class: "step-drawer",
            role: "complementary",
            "aria-label": "Call step details",
            div { class: "step-drawer-head",
                div { class: "step-drawer-title",
                    span { class: "{level_class}", "{level}" }
                    span { class: "call-flow-kind", "{kind}" }
                    h2 { "{action}" }
                }
                button {
                    r#type: "button",
                    class: "step-drawer-close",
                    title: "Close step details",
                    "aria-label": "Close step details",
                    onclick: move |_| on_close.call(()),
                    Icon { name: "close" }
                }
            }
            div { class: "step-drawer-body",
                p { class: "step-drawer-message", "{message}" }
                div { class: "kpi-row step-drawer-kpis",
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
                        span { class: "meta-key", "Client IP" }
                        code { class: "meta-code", "{client_ip}" }
                    }
                    if !server.is_empty() {
                        div { class: "meta-row",
                            span { class: "meta-key", "Server" }
                            span { "{server}" }
                        }
                    }
                    div { class: "meta-row",
                        span { class: "meta-key", "TraceId" }
                        code { class: "meta-code", "{trace_id}" }
                    }
                    if !request_id.is_empty() && request_id != trace_id {
                        div { class: "meta-row",
                            span { class: "meta-key", "RequestId" }
                            code { class: "meta-code", "{request_id}" }
                        }
                    }
                    if !context.is_empty() {
                        div { class: "meta-row",
                            span { class: "meta-key", "SourceContext" }
                            span { class: "muted", "{context}" }
                        }
                    }
                    div { class: "meta-row",
                        span { class: "meta-key", "Source" }
                        span { class: "muted", "{source}" }
                    }
                }
                if let Some(ex) = exception_text {
                    div { class: "section-head",
                        h2 { class: "section-title", "Exception" }
                        p { class: "section-sub", "Full stack — root cause for this event" }
                    }
                    pre { class: "exception exception-full", "{ex}" }
                }
                div { class: "section-head", id: "step-drawer-json",
                    h2 { class: "section-title", "Raw JSON" }
                    p { class: "section-sub", "Original NDJSON event" }
                }
                JsonBlock { tokens, search }
            }
            div { class: "step-drawer-actions",
                button {
                    class: "btn",
                    onclick: move |_| on_open.call(event_id),
                    "Open event"
                }
                button {
                    class: "btn",
                    onclick: move |_| on_open_json.call(event_id),
                    "Open raw JSON"
                }
                button {
                    class: "btn",
                    onclick: copy_json,
                    if copied() { "Copied" } else { "Copy JSON" }
                }
            }
        }
    }
}

#[component]
fn JsonBlock(tokens: Vec<JsonToken>, search: String) -> Element {
    let searching = !search.trim().is_empty();
    rsx! {
        pre { class: "json-view",
            for token in tokens {
                {
                    let class = token_class(token.kind);
                    let text = token.text;
                    if searching {
                        let needle = search.clone();
                        if token.kind == JsonTokenKind::Whitespace || class.is_empty() {
                            rsx! { HighlightText { text, needle } }
                        } else {
                            rsx! { span { class: "{class}", HighlightText { text, needle } } }
                        }
                    } else if token.kind == JsonTokenKind::Whitespace || class.is_empty() {
                        rsx! { "{text}" }
                    } else {
                        rsx! { span { class: "{class}", "{text}" } }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waterfall_bars_scale_to_the_whole_trace() {
        let bars = waterfall_bars(&[
            Some((0.0, 200.0)),
            Some((50.0, 100.0)),
            None,
            Some((200.0, 200.0)),
        ]);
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

    #[test]
    fn flow_action_uses_the_rendered_message() {
        let mut entry = LogEntry::test_entry(
            0,
            crate::model::LogLevel::Information,
            "HTTP GET /x responded 200",
        );
        entry
            .properties
            .insert("RequestMethod".into(), serde_json::json!("GET"));
        entry
            .properties
            .insert("RequestPath".into(), serde_json::json!("/x"));
        assert_eq!(flow_action(&entry, false), "HTTP GET /x responded 200");
        assert_eq!(entry.flow_kind(), "Log");
    }

    #[test]
    fn flow_kind_marks_blackbox_stages() {
        let mut request =
            LogEntry::test_entry(0, crate::model::LogLevel::Information, "POST /login");
        request
            .properties
            .insert("Collection".into(), serde_json::json!("api_requests"));
        assert_eq!(request.flow_kind(), "Request");
        request
            .properties
            .insert("StatusCode".into(), serde_json::json!(401));
        assert_eq!(request.flow_kind(), "Completed");
        let mut db = LogEntry::test_entry(1, crate::model::LogLevel::Information, "usp_Login");
        db.properties.insert(
            "Collection".into(),
            serde_json::json!("database_operations"),
        );
        assert_eq!(db.flow_kind(), "Database");
        let mut outbound = LogEntry::test_entry(
            2,
            crate::model::LogLevel::Information,
            "Outbound HTTP POST https://example.test/check",
        );
        outbound
            .properties
            .insert("Collection".into(), serde_json::json!("api_requests"));
        outbound
            .properties
            .insert("StatusCode".into(), serde_json::json!(200));
        assert_eq!(outbound.flow_kind(), "HTTP");
    }
}
