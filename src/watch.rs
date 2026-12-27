//! Configurable flagged API call Watch screens (additive — does not alter other views).

use crate::filter::TextPattern;
use crate::grid_view::{http_method_css_class, http_status_css_class};
use crate::json_view::{highlight_json, token_class, JsonTokenKind};
use crate::model::LogEntry;
use crate::prefs::{
    load_watch_rules, new_watch_rule_id, save_watch_rules, WatchRule,
};
use dioxus::prelude::*;
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq)]
pub struct WatchRuleSummary {
    pub rule: WatchRule,
    pub match_count: usize,
    pub distinct_paths: usize,
    pub status_4xx_pct: f64,
    pub avg_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub first_time: Option<String>,
    pub last_time: Option<String>,
    /// Indices into the loaded entries vec.
    pub indices: Vec<usize>,
}

pub fn rule_matches(rule: &WatchRule, entry: &LogEntry) -> bool {
    if !rule.enabled {
        return false;
    }
    let method = rule.method.trim();
    if !method.is_empty() {
        let Some(got) = entry.request_method() else {
            return false;
        };
        if !got.eq_ignore_ascii_case(method) {
            return false;
        }
    }
    let path_pat = rule.path.trim();
    if !path_pat.is_empty() {
        let Some(path) = entry.request_path_base() else {
            return false;
        };
        if !TextPattern::parse(path_pat).is_match(path) {
            return false;
        }
    }
    if !rule.statuses.is_empty() {
        let Some(code) = entry.status_code() else {
            return false;
        };
        if !rule.statuses.contains(&code) {
            return false;
        }
    }
    // Require at least one HTTP signal so non-request logs are not swept in by
    // an empty "match everything" rule while editing.
    entry.request_path_base().is_some() || entry.status_code().is_some()
}

pub fn compute_watch_matches(
    entries: &[LogEntry],
    rules: &[WatchRule],
) -> Vec<WatchRuleSummary> {
    let http_indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.request_path_base().is_some() || e.status_code().is_some())
        .map(|(i, _)| i)
        .collect();
    rules
        .iter()
        .map(|rule| {
            let indices: Vec<usize> = http_indices
                .iter()
                .copied()
                .filter(|&i| rule_matches(rule, &entries[i]))
                .collect();
            summarize_rule(rule.clone(), entries, indices)
        })
        .collect()
}

fn summarize_rule(
    rule: WatchRule,
    entries: &[LogEntry],
    indices: Vec<usize>,
) -> WatchRuleSummary {
    let mut paths = HashSet::new();
    let mut status_4xx = 0usize;
    let mut samples: Vec<f64> = Vec::new();
    let mut first_time: Option<String> = None;
    let mut last_time: Option<String> = None;

    for &i in &indices {
        let e = &entries[i];
        if let Some(p) = e.request_path_base() {
            paths.insert(p.to_string());
        }
        if e.status_code().is_some_and(|c| (400..500).contains(&c)) {
            status_4xx += 1;
        }
        if let Some(ms) = e.elapsed_ms() {
            samples.push(ms);
        }
        let t = e.timestamp_display();
        if first_time.is_none() {
            first_time = Some(t.clone());
        }
        last_time = Some(t);
    }

    let match_count = indices.len();
    let status_4xx_pct = if match_count == 0 {
        0.0
    } else {
        (status_4xx as f64 / match_count as f64) * 100.0
    };
    let avg_ms = if samples.is_empty() {
        None
    } else {
        Some(samples.iter().sum::<f64>() / samples.len() as f64)
    };
    let p95_ms = if samples.is_empty() {
        None
    } else {
        let mut s = samples;
        let idx = ((s.len() - 1) as f64 * 0.95).round() as usize;
        let (_, v, _) = s.select_nth_unstable_by(idx, f64::total_cmp);
        Some(*v)
    };

    WatchRuleSummary {
        rule,
        match_count,
        distinct_paths: paths.len(),
        status_4xx_pct,
        avg_ms,
        p95_ms,
        first_time,
        last_time,
        indices,
    }
}

fn statuses_to_edit(statuses: &[i64]) -> String {
    statuses
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn parse_statuses(raw: &str) -> Vec<i64> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .filter_map(|part| {
            let t = part.trim();
            if t.is_empty() {
                None
            } else {
                t.parse().ok()
            }
        })
        .collect()
}

fn number(raw: &str) -> u32 {
    raw.trim().parse().unwrap_or(0)
}

/// Decode `%XX` / `+` query values for readable Watch detail.
pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = from_hex(bytes[i + 1]);
                let lo = from_hex(bytes[i + 2]);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse `?a=1&b=x%27` into decoded `(name, value)` pairs (order preserved).
pub fn parse_query_params(query: &str) -> Vec<(String, String)> {
    let q = query.trim().trim_start_matches('?');
    if q.is_empty() {
        return Vec::new();
    }
    q.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(part), String::new()),
        })
        .collect()
}

#[component]
pub fn WatchPage(entries: Arc<Vec<LogEntry>>) -> Element {
    let mut rules = use_signal(load_watch_rules);
    let mut selected_rule_id = use_signal(|| {
        load_watch_rules()
            .first()
            .map(|r| r.id.clone())
            .unwrap_or_default()
    });
    let mut selected_call = use_signal(|| None::<usize>);
    let mut editing = use_signal(|| None::<WatchRule>);
    let mut is_new = use_signal(|| false);

    let mut summaries = use_signal(Vec::<WatchRuleSummary>::new);
    let mut watch_gen = use_signal(|| 0u64);
    let entries_for_watch = entries.clone();
    use_effect(move || {
        let entries_for_summary = entries_for_watch.clone();
        let rules_now = rules();
        let gen = watch_gen.peek().wrapping_add(1);
        watch_gen.set(gen);
        spawn(async move {
            let computed = tokio::task::spawn_blocking(move || {
                compute_watch_matches(&entries_for_summary, &rules_now)
            })
            .await
            .unwrap_or_default();
            if *watch_gen.peek() == gen {
                summaries.set(computed);
            }
        });
    });

    let selected_summary = use_memo(move || {
        let id = selected_rule_id();
        summaries()
            .into_iter()
            .find(|s| s.rule.id == id)
    });

    rsx! {
        div { class: "watch-layout",
            aside { class: "watch-list",
                div { class: "watch-list-head",
                    span { class: "watch-list-title", "Watch rules" }
                    span { class: "watch-list-count", "{rules().len()}" }
                    button {
                        class: "btn watch-add-btn",
                        title: "Add rule",
                        onclick: move |_| {
                            let rule = WatchRule {
                                id: new_watch_rule_id(),
                                name: "New rule".into(),
                                method: String::new(),
                                path: String::new(),
                                statuses: Vec::new(),
                                enabled: true,
                                at_least: 0,
                                within_minutes: 0,
                            };
                            is_new.set(true);
                            editing.set(Some(rule));
                        },
                        "+ Add"
                    }
                }
                if rules().is_empty() {
                    div { class: "watch-list-empty",
                        "No rules yet. Add a rule to flag API calls by method, path, and status."
                    }
                } else {
                    div { class: "watch-list-scroll",
                        for summary in summaries().iter() {
                            {
                                let id = summary.rule.id.clone();
                                let id_select = id.clone();
                                let id_edit = id.clone();
                                let active = selected_rule_id() == id;
                                let row_class = if active {
                                    "watch-row active"
                                } else {
                                    "watch-row"
                                };
                                let name = summary.rule.name.clone();
                                let enabled = summary.rule.enabled;
                                let count = summary.match_count;
                                let method = summary.rule.method.clone();
                                let path = summary.rule.path.clone();
                                let status_label = if summary.rule.statuses.is_empty() {
                                    "any".to_string()
                                } else {
                                    statuses_to_edit(&summary.rule.statuses)
                                };
                                rsx! {
                                    div { class: "{row_class}", key: "{id}",
                                        button {
                                            class: "watch-row-main",
                                            onclick: move |_| {
                                                selected_rule_id.set(id_select.clone());
                                                selected_call.set(None);
                                            },
                                            div { class: "watch-row-top",
                                                span {
                                                    class: if enabled {
                                                        "watch-row-name"
                                                    } else {
                                                        "watch-row-name muted"
                                                    },
                                                    "{name}"
                                                }
                                                span { class: "watch-row-count", "{count}" }
                                            }
                                            div { class: "watch-row-meta",
                                                if !method.is_empty() {
                                                    span { class: "watch-chip", "{method}" }
                                                }
                                                span { class: "watch-chip path", title: "{path}", "{path}" }
                                                span { class: "watch-chip", "{status_label}" }
                                                if let Some((calls, minutes)) = summary.rule.limit() {
                                                    span { class: "watch-chip", title: "Alerts at this many calls", "{calls} in {minutes} min" }
                                                }
                                                if !enabled {
                                                    span { class: "watch-chip off", "off" }
                                                }
                                            }
                                        }
                                        div { class: "watch-row-actions",
                                            button {
                                                class: "watch-icon-btn",
                                                title: "Edit rule",
                                                onclick: move |e| {
                                                    e.stop_propagation();
                                                    if let Some(rule) =
                                                        rules().iter().find(|r| r.id == id_edit).cloned()
                                                    {
                                                        is_new.set(false);
                                                        editing.set(Some(rule));
                                                    }
                                                },
                                                "Edit"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "watch-main",
                if let Some(edit) = editing() {
                    WatchRuleEditor {
                        rule: edit,
                        is_new: is_new(),
                        on_cancel: move |_| editing.set(None),
                        on_save: move |rule: WatchRule| {
                            rules.with_mut(|list| {
                                if let Some(slot) = list.iter_mut().find(|r| r.id == rule.id) {
                                    *slot = rule.clone();
                                } else {
                                    list.push(rule.clone());
                                }
                                save_watch_rules(list);
                            });
                            selected_rule_id.set(rule.id);
                            editing.set(None);
                            selected_call.set(None);
                        },
                        on_delete: move |id: String| {
                            rules.with_mut(|list| {
                                list.retain(|r| r.id != id);
                                save_watch_rules(list);
                            });
                            editing.set(None);
                            selected_call.set(None);
                            if selected_rule_id() == id {
                                selected_rule_id.set(
                                    rules().first().map(|r| r.id.clone()).unwrap_or_default(),
                                );
                            }
                        },
                    }
                } else if let Some(summary) = selected_summary() {
                    if let Some(call_id) = selected_call() {
                        {
                            let match_ids: Vec<usize> = summary
                                .indices
                                .iter()
                                .map(|&i| entries[i].id)
                                .collect();
                            rsx! {
                                WatchCallDetail {
                                    entries: entries.clone(),
                                    event_id: call_id,
                                    match_ids,
                                    on_back: move |_| selected_call.set(None),
                                    on_navigate: move |id| selected_call.set(Some(id)),
                                }
                            }
                        }
                    } else {
                        {
                            let panel_key = summary.rule.id.clone();
                            rsx! {
                                WatchRulePanel {
                                    key: "{panel_key}",
                                    summary,
                                    entries: entries.clone(),
                                    on_open_call: move |id| selected_call.set(Some(id)),
                                    on_edit: move |_| {
                                        if let Some(rule) = rules()
                                            .iter()
                                            .find(|r| r.id == selected_rule_id())
                                            .cloned()
                                        {
                                            is_new.set(false);
                                            editing.set(Some(rule));
                                        }
                                    },
                                    on_toggle: move |_| {
                                        let id = selected_rule_id();
                                        rules.with_mut(|list| {
                                            if let Some(r) = list.iter_mut().find(|r| r.id == id) {
                                                r.enabled = !r.enabled;
                                            }
                                            save_watch_rules(list);
                                        });
                                    },
                                }
                            }
                        }
                    }
                } else {
                    div { class: "watch-empty",
                        h2 { "No rule selected" }
                        p { "Add a watch rule or select one from the list." }
                    }
                }
            }
        }
    }
}

#[component]
fn WatchRulePanel(
    summary: WatchRuleSummary,
    entries: Arc<Vec<LogEntry>>,
    on_open_call: EventHandler<usize>,
    on_edit: EventHandler<()>,
    on_toggle: EventHandler<()>,
) -> Element {
    let mut page = use_signal(|| 0usize);
    let mut page_size = use_signal(|| 50usize);

    let matching = summary.indices.len();
    let size = page_size();
    let page_count = matching.div_ceil(size).max(1);
    let current_page = page().min(page_count - 1);
    let start = current_page * size;
    let end = (start + size).min(matching);
    let page_indices = &summary.indices[start..end];
    let range_label = if matching == 0 {
        "0–0".to_string()
    } else {
        format!("{}–{}", start + 1, end)
    };

    let name = summary.rule.name.clone();
    let enabled_label = if summary.rule.enabled {
        "Enabled"
    } else {
        "Disabled"
    };
    let avg = summary
        .avg_ms
        .map(|v| format!("{v:.1} ms"))
        .unwrap_or_else(|| "—".into());
    let p95 = summary
        .p95_ms
        .map(|v| format!("{v:.1} ms"))
        .unwrap_or_else(|| "—".into());
    let span = match (&summary.first_time, &summary.last_time) {
        (Some(a), Some(b)) if a != b => format!("{a} → {b}"),
        (Some(a), _) => a.clone(),
        _ => "—".into(),
    };
    rsx! {
        div { class: "watch-panel",
            div { class: "watch-panel-header",
                div { class: "watch-title-block",
                    h2 { class: "watch-title", "{name}" }
                    span {
                        class: if summary.rule.enabled {
                            "watch-enabled on"
                        } else {
                            "watch-enabled"
                        },
                        "{enabled_label}"
                    }
                }
                div { class: "watch-panel-actions",
                    button { class: "btn", onclick: move |_| on_toggle.call(()),
                        if summary.rule.enabled { "Disable" } else { "Enable" }
                    }
                    button { class: "btn", onclick: move |_| on_edit.call(()), "Edit rule" }
                }
            }
            div { class: "watch-stats",
                WatchStat { label: "Matches", value: format!("{}", summary.match_count) }
                WatchStat { label: "Distinct paths", value: format!("{}", summary.distinct_paths) }
                WatchStat { label: "4xx rate", value: format!("{:.1}%", summary.status_4xx_pct) }
                WatchStat { label: "Avg latency", value: avg }
                WatchStat { label: "p95", value: p95 }
                WatchStat { label: "Time span", value: span }
            }
            div { class: "watch-calls-head",
                h3 { "Matching calls" }
                span { class: "muted", "{summary.match_count} in loaded logs" }
            }
            if summary.indices.is_empty() {
                div { class: "watch-calls-empty", "No matching calls in the current load." }
            } else {
                div { class: "watch-calls-block",
                    div { class: "watch-calls-table-wrap",
                        table { class: "watch-calls-table",
                            thead {
                                tr {
                                    th { "Time" }
                                    th { "Method" }
                                    th { "Path" }
                                    th { "Status" }
                                    th { "Elapsed" }
                                    th { "File" }
                                }
                            }
                            tbody {
                                for &idx in page_indices.iter() {
                                    {
                                        let e = &entries[idx];
                                        let id = e.id;
                                        let time = e.timestamp_display();
                                        let method = e.request_method().unwrap_or("—").to_string();
                                        let path = e.request_path_base().unwrap_or("—").to_string();
                                        let status = e
                                            .status_code()
                                            .map(|c| c.to_string())
                                            .unwrap_or_else(|| "—".into());
                                        let elapsed = e
                                            .elapsed_ms()
                                            .map(|ms| format!("{ms:.1} ms"))
                                            .unwrap_or_else(|| "—".into());
                                        let file = e
                                            .source_file
                                            .file_name()
                                            .and_then(|n| n.to_str())
                                            .unwrap_or("—")
                                            .to_string();
                                        let method_class = format!("badge method {}", http_method_css_class(&method));
                                        let status_class = format!("badge status {}", http_status_css_class(&status));
                                        rsx! {
                                            tr {
                                                key: "{id}",
                                                class: "watch-call-row",
                                                onclick: move |_| on_open_call.call(id),
                                                td { "{time}" }
                                                td { span { class: "{method_class}", "{method}" } }
                                                td { class: "watch-path-cell", title: "{path}", "{path}" }
                                                td { span { class: "{status_class}", "{status}" } }
                                                td { class: "watch-num", "{elapsed}" }
                                                td { class: "muted", "{file}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "watch-pager",
                        div { class: "watch-pager-size",
                            span { class: "muted", "Rows" }
                            for &size_opt in &[50usize, 100, 200] {
                                {
                                    let selected = page_size() == size_opt;
                                    rsx! {
                                        button {
                                            class: if selected { "btn btn-grid is-on" } else { "btn btn-grid" },
                                            onclick: move |_| {
                                                page_size.set(size_opt);
                                                page.set(0);
                                            },
                                            "{size_opt}"
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "watch-pager-nav",
                            span { class: "muted", "{range_label} of {matching}" }
                            button {
                                class: "btn btn-grid",
                                disabled: current_page == 0,
                                onclick: move |_| {
                                    page.with_mut(|p| *p = p.saturating_sub(1));
                                },
                                "Prev"
                            }
                            span { class: "watch-pager-page",
                                "Page {current_page + 1} / {page_count}"
                            }
                            button {
                                class: "btn btn-grid",
                                disabled: current_page + 1 >= page_count,
                                onclick: move |_| {
                                    page.with_mut(|p| {
                                        if *p + 1 < page_count {
                                            *p += 1;
                                        }
                                    });
                                },
                                "Next"
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn WatchStat(label: String, value: String) -> Element {
    rsx! {
        div { class: "watch-stat",
            span { class: "watch-stat-label", "{label}" }
            span { class: "watch-stat-value", "{value}" }
        }
    }
}

#[component]
fn WatchRuleEditor(
    rule: WatchRule,
    is_new: bool,
    on_cancel: EventHandler<()>,
    on_save: EventHandler<WatchRule>,
    on_delete: EventHandler<String>,
) -> Element {
    let mut name = use_signal(|| rule.name.clone());
    let mut method = use_signal(|| rule.method.clone());
    let mut path = use_signal(|| rule.path.clone());
    let mut statuses = use_signal(|| statuses_to_edit(&rule.statuses));
    let mut enabled = use_signal(|| rule.enabled);
    let shown = |n: u32| if n == 0 { String::new() } else { n.to_string() };
    let mut at_least = use_signal(|| shown(rule.at_least as u32));
    let mut within = use_signal(|| shown(rule.within_minutes));
    let half_limit = (number(&at_least()) > 1) != (number(&within()) > 0);
    let rule_id_delete = rule.id.clone();
    let rule_id_save = rule.id.clone();
    let title = if is_new { "Add watch rule" } else { "Edit watch rule" };

    rsx! {
        div { class: "watch-editor",
            h2 { class: "watch-title", "{title}" }
            p { class: "watch-editor-hint",
                "Path uses the same glob style as Events filters (*Login*, */Auth/Account/Login). Statuses are optional comma-separated codes."
            }
            div { class: "watch-form",
                label { class: "watch-field",
                    span { "Name" }
                    input {
                        class: "watch-input",
                        value: "{name}",
                        oninput: move |e| name.set(e.value()),
                    }
                }
                label { class: "watch-field",
                    span { "Method (optional)" }
                    input {
                        class: "watch-input",
                        placeholder: "POST",
                        value: "{method}",
                        oninput: move |e| method.set(e.value()),
                    }
                }
                label { class: "watch-field",
                    span { "Path glob" }
                    input {
                        class: "watch-input",
                        placeholder: "*/Auth/Account/Login",
                        value: "{path}",
                        oninput: move |e| path.set(e.value()),
                    }
                }
                label { class: "watch-field",
                    span { "Statuses (optional)" }
                    input {
                        class: "watch-input",
                        placeholder: "400, 401",
                        value: "{statuses}",
                        oninput: move |e| statuses.set(e.value()),
                    }
                }
                div { class: "watch-limit",
                    label { class: "watch-field",
                        span { "Alert at (calls, optional)" }
                        input {
                            class: "watch-input",
                            r#type: "number",
                            min: "0",
                            placeholder: "Every new match",
                            value: "{at_least}",
                            oninput: move |e| at_least.set(e.value()),
                        }
                    }
                    label { class: "watch-field",
                        span { "Within (minutes)" }
                        input {
                            class: "watch-input",
                            r#type: "number",
                            min: "0",
                            placeholder: "5",
                            value: "{within}",
                            oninput: move |e| within.set(e.value()),
                        }
                    }
                }
                if half_limit {
                    p { class: "watch-editor-hint", role: "status",
                        "Fill in both, with at least 2 calls. Otherwise the rule alerts on every new match."
                    }
                }
                label { class: "watch-check",
                    input {
                        r#type: "checkbox",
                        checked: enabled(),
                        onchange: move |e| enabled.set(e.checked()),
                    }
                    "Enabled"
                }
            }
            div { class: "watch-editor-actions",
                button { class: "btn", onclick: move |_| on_cancel.call(()), "Cancel" }
                if !is_new {
                    button {
                        class: "btn watch-danger",
                        onclick: move |_| on_delete.call(rule_id_delete.clone()),
                        "Delete"
                    }
                }
                button {
                    class: "btn btn-primary",
                    onclick: move |_| {
                        let saved = WatchRule {
                            id: rule_id_save.clone(),
                            name: name().trim().to_string(),
                            method: method().trim().to_string(),
                            path: path().trim().to_string(),
                            statuses: parse_statuses(&statuses()),
                            enabled: enabled(),
                            at_least: number(&at_least()) as usize,
                            within_minutes: number(&within()),
                        };
                        on_save.call(saved);
                    },
                    "Save"
                }
            }
        }
    }
}

#[component]
fn WatchCallDetail(
    entries: Arc<Vec<LogEntry>>,
    event_id: usize,
    match_ids: Vec<usize>,
    on_back: EventHandler<()>,
    on_navigate: EventHandler<usize>,
) -> Element {
    let Some(entry) = entries.get(event_id).cloned() else {
        return rsx! {
            div { class: "watch-empty",
                h2 { "Call not found" }
                button { class: "btn", onclick: move |_| on_back.call(()), "Back" }
            }
        };
    };

    let pos = match_ids.iter().position(|&id| id == event_id);
    let total = match_ids.len();
    let (can_prev, can_next, prev_id, next_id, pos_label) = match pos {
        Some(i) => {
            let prev = i.checked_sub(1).map(|j| match_ids[j]);
            let next = (i + 1 < total).then(|| match_ids[i + 1]);
            (
                prev.is_some(),
                next.is_some(),
                prev,
                next,
                format!("{} / {}", i + 1, total),
            )
        }
        None => (false, false, None, None, format!("— / {total}")),
    };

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
    let path = entry.request_path_base().unwrap_or("—").to_string();
    let method = entry.request_method().unwrap_or("").to_string();
    let request_label = if method.is_empty() {
        path.clone()
    } else {
        format!("{method} {path}")
    };
    let query_raw = entry.query_string().unwrap_or_default();
    let params = parse_query_params(&query_raw);
    let file = entry.source_file.display().to_string();
    let corr = entry.correlation_id().unwrap_or("—").to_string();
    let tokens = highlight_json(&entry.raw_value());
    let message = entry.message.clone();
    let has_params = !params.is_empty();

    rsx! {
        div { class: "watch-detail",
            div { class: "watch-detail-top",
                div { class: "watch-detail-toolbar",
                    button { class: "btn", onclick: move |_| on_back.call(()), "← Matching calls" }
                    span { class: "{level_class}", "{level}" }
                    h2 { class: "watch-title", title: "{message}", "{message}" }
                    div { class: "watch-detail-nav",
                        button {
                            class: "btn btn-grid",
                            disabled: !can_prev,
                            title: "Previous matching call",
                            onclick: move |_| {
                                if let Some(id) = prev_id {
                                    on_navigate.call(id);
                                }
                            },
                            "Prev"
                        }
                        span { class: "watch-detail-pos", "{pos_label}" }
                        button {
                            class: "btn btn-grid",
                            disabled: !can_next,
                            title: "Next matching call",
                            onclick: move |_| {
                                if let Some(id) = next_id {
                                    on_navigate.call(id);
                                }
                            },
                            "Next"
                        }
                    }
                }
                div { class: "watch-stats",
                    WatchStat { label: "Elapsed", value: elapsed }
                    WatchStat { label: "Status", value: status }
                    WatchStat { label: "Request", value: request_label }
                    WatchStat { label: "Time", value: time }
                }
                div { class: "watch-detail-meta",
                    div { class: "watch-meta-row",
                        span { class: "watch-meta-key", "Trace / correlation" }
                        code { "{corr}" }
                    }
                    div { class: "watch-meta-row",
                        span { class: "watch-meta-key", "File" }
                        span { class: "muted", "{file}" }
                    }
                    if has_params {
                        div { class: "watch-meta-row watch-meta-query",
                            span { class: "watch-meta-key", "Query string" }
                            code { class: "watch-query-raw", title: "{query_raw}", "{query_raw}" }
                        }
                    }
                }
                if has_params {
                    div { class: "watch-params",
                        h3 { class: "watch-section-title", "Query parameters" }
                        table { class: "watch-params-table",
                            thead {
                                tr {
                                    th { "Name" }
                                    th { "Value (decoded)" }
                                }
                            }
                            tbody {
                                for (name, value) in params.iter() {
                                    {
                                        let name = name.clone();
                                        let value = value.clone();
                                        rsx! {
                                            tr {
                                                key: "{name}",
                                                td { class: "watch-param-name", "{name}" }
                                                td { class: "watch-param-value", title: "{value}", "{value}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(ex) = entry.exception.clone() {
                    h3 { class: "watch-section-title", "Exception" }
                    pre { class: "watch-exception", "{ex}" }
                }
            }
            div { class: "watch-json-block",
                h3 { class: "watch-section-title", "Raw JSON" }
                pre { class: "json-view watch-json",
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LogLevel;
    use crate::parse::parse_ndjson;
    use serde_json::json;

    fn entry_http(method: &str, path: &str, status: i64) -> LogEntry {
        use std::path::Path;
        let line = format!(
            r#"{{"Timestamp":"2026-12-15T12:00:00Z","Level":"Information","MessageTemplate":"HTTP {{RequestMethod}} {{RequestPath}} responded {{StatusCode}}","Properties":{{"RequestMethod":"{method}","RequestPath":"{path}","StatusCode":{status},"Elapsed":10.0}}}}"#
        );
        parse_ndjson(&line, Path::new("test.json"), 0)
            .entries
            .into_iter()
            .next()
            .unwrap()
    }

    #[test]
    fn matches_method_path_and_status() {
        let rule = WatchRule {
            id: "t".into(),
            name: "login".into(),
            method: "POST".into(),
            path: "*/Auth/Account/Login".into(),
            statuses: vec![400],
            enabled: true,
            at_least: 0,
            within_minutes: 0,
        };
        let hit = entry_http("POST", "/Auth/Account/Login", 400);
        let miss_status = entry_http("POST", "/Auth/Account/Login", 200);
        let miss_path = entry_http("POST", "/Auth/Account/Logout", 400);
        assert!(rule_matches(&rule, &hit));
        assert!(!rule_matches(&rule, &miss_status));
        assert!(!rule_matches(&rule, &miss_path));
    }

    #[test]
    fn glob_path_without_method_or_status() {
        let rule = WatchRule {
            id: "t".into(),
            name: "otp".into(),
            method: String::new(),
            path: "*ResendOtpSms*".into(),
            statuses: Vec::new(),
            enabled: true,
            at_least: 0,
            within_minutes: 0,
        };
        let hit = entry_http(
            "POST",
            "/WealthOnlineApi/Auth/Account/ResendOtpSms",
            200,
        );
        assert!(rule_matches(&rule, &hit));
    }

    #[test]
    fn disabled_rule_never_matches() {
        let mut rule = WatchRule {
            id: "t".into(),
            name: "x".into(),
            method: "POST".into(),
            path: "*Login*".into(),
            statuses: vec![400],
            enabled: false,
            at_least: 0,
            within_minutes: 0,
        };
        let hit = entry_http("POST", "/Auth/Account/Login", 400);
        assert!(!rule_matches(&rule, &hit));
        rule.enabled = true;
        assert!(rule_matches(&rule, &hit));
    }

    #[test]
    fn summary_counts_and_4xx_rate() {
        let entries = vec![
            entry_http("POST", "/Auth/Account/Login", 400),
            entry_http("POST", "/Auth/Account/Login", 400),
            entry_http("POST", "/Auth/Account/Login", 200),
        ];
        // Force third to not match by using status filter.
        let rules = vec![WatchRule {
            id: "t".into(),
            name: "failed".into(),
            method: "POST".into(),
            path: "*Login*".into(),
            statuses: vec![400],
            enabled: true,
            at_least: 0,
            within_minutes: 0,
        }];
        let out = compute_watch_matches(&entries, &rules);
        assert_eq!(out[0].match_count, 2);
        assert_eq!(out[0].status_4xx_pct, 100.0);
        assert_eq!(out[0].distinct_paths, 1);
    }

    #[test]
    fn parse_statuses_splits_commas() {
        assert_eq!(parse_statuses("400, 401"), vec![400, 401]);
        assert!(parse_statuses("").is_empty());
    }

    #[test]
    fn parse_query_params_decodes_sql_injection_style() {
        let q = "?identityNumber=x%27+or+tct_identitynumber+ne+%27x";
        let params = parse_query_params(q);
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].0, "identityNumber");
        assert_eq!(params[0].1, "x' or tct_identitynumber ne 'x");
    }

    #[test]
    fn non_http_entry_ignored() {
        let mut e = entry_http("GET", "/health", 200);
        e.properties.remove("RequestPath");
        e.properties.remove("RequestMethod");
        e.properties.remove("StatusCode");
        e.properties.insert("SourceContext".into(), json!("Worker"));
        e.level = LogLevel::Information;
        let rule = WatchRule {
            id: "t".into(),
            name: "all".into(),
            method: String::new(),
            path: String::new(),
            statuses: Vec::new(),
            enabled: true,
            at_least: 0,
            within_minutes: 0,
        };
        assert!(!rule_matches(&rule, &e));
    }
}
