//! Investigate page: what the attacker did, what was affected, and the analyst's review.

use crate::advice::to_fix;
use crate::attack_map::{build, AttackMap, AttackMapView, MapBox, MapFilter, Outcome};
use crate::attack_rules::{load_rules, AttackRules, RuleId};
use crate::cloudflare::{load_export, EdgeExport};
use crate::clusters::{cluster_errors, ErrorCluster};
use crate::evidence::{mask_record, mask_tail, Call, IpLink, Record};
use crate::filter::{EventSet, LogFilters};
use crate::format::{clock, day_of};
use crate::incident_report::{
    default_incident_file_name, write_affected_xlsx, write_incident_pdf, IncidentReport,
};
use crate::investigate::{
    analyze_with, role_key, source_name, user_name, Affected, Finding, Impact, Incident,
    Investigation, Severity, ACROSS_SOURCES,
};
use crate::known_errors::{learn, Statuses};
use crate::marks::{load_marks, save_marks, Marks, Verdict};
use crate::model::LogEntry;
use crate::ui::{format_count, Icon, Menu, MenuStay};
use dioxus::prelude::*;
use std::collections::{BTreeSet, HashSet};
use std::ops::Deref;
use std::sync::Arc;

const ROWS: usize = 50;

/// Results for Investigate and Errors, computed together from one set of events.
pub struct AnalysisData {
    pub entries: Arc<Vec<LogEntry>>,
    pub edge: Option<Arc<EdgeExport>>,
    pub inv: Investigation,
    pub clusters: Vec<ErrorCluster>,
    /// Which error groups are new to this PC or came back.
    pub known: Statuses,
    /// Why the error history could not be used.
    pub history_error: Option<String>,
}

/// Compared by address, because the content is large and never changes.
#[derive(Clone)]
pub struct Analysis(Arc<AnalysisData>);

impl PartialEq for Analysis {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Deref for Analysis {
    type Target = AnalysisData;
    fn deref(&self) -> &AnalysisData {
        &self.0
    }
}

impl Analysis {
    pub fn run(
        entries: Arc<Vec<LogEntry>>,
        edge: Option<Arc<EdgeExport>>,
        rules: &AttackRules,
    ) -> Self {
        let inv = analyze_with(&entries, edge.as_deref(), rules);
        let clusters = cluster_errors(&entries, &inv.calls);
        Self(Arc::new(AnalysisData {
            entries,
            edge,
            inv,
            clusters,
            known: Statuses::new(),
            history_error: None,
        }))
    }

    /// [`Self::run`], and add the error groups to the history saved on this PC.
    pub fn run_and_learn(
        entries: Arc<Vec<LogEntry>>,
        edge: Option<Arc<EdgeExport>>,
        rules: &AttackRules,
    ) -> Self {
        let mut done = Self::run(entries, edge, rules);
        if let Some(data) = Arc::get_mut(&mut done.0) {
            let times = || {
                data.entries
                    .iter()
                    .filter_map(|e| Some(e.timestamp?.timestamp_millis()))
            };
            let days: BTreeSet<i64> = times().map(day_of).collect();
            match learn(&data.clusters, &days, times().max().unwrap_or(0)) {
                Ok(known) => data.known = known,
                Err(e) => data.history_error = Some(e),
            }
        }
        done
    }

    pub fn is_for(
        &self,
        entries: &Arc<Vec<LogEntry>>,
        edge: &Option<Arc<EdgeExport>>,
        rules: &AttackRules,
    ) -> bool {
        let same_edge = match (&self.edge, edge) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        Arc::ptr_eq(&self.entries, entries) && same_edge && self.inv.rules == *rules
    }

    fn events_filter(&self, label: String, calls: &[usize]) -> LogFilters {
        let keys: HashSet<String> = calls
            .iter()
            .map(|&i| EventSet::key_of(&self.entries[self.inv.calls[i].entry]))
            .collect();
        LogFilters::for_events(label, keys)
    }
}

/// Kept by the app, so the page looks the same after opening an event and coming back.
#[derive(Clone, Copy, PartialEq)]
pub struct InvestigateState {
    pub edge: Signal<Option<Arc<EdgeExport>>>,
    pub marks: Signal<Marks>,
    /// The saved rules. Changing them checks the loaded logs again.
    pub rules: Signal<AttackRules>,
    importing: Signal<bool>,
    as_list: Signal<bool>,
    source: Signal<Option<String>>,
    record: Signal<Option<String>>,
    open_columns: Signal<BTreeSet<String>>,
    selected: Signal<Option<String>>,
    step: Signal<Option<usize>>,
    impact: Signal<Option<Impact>>,
    full_ids: Signal<bool>,
}

pub fn use_investigate_state() -> InvestigateState {
    InvestigateState {
        edge: use_signal(|| None),
        marks: use_signal(load_marks),
        rules: use_signal(load_rules),
        importing: use_signal(|| false),
        as_list: use_signal(|| false),
        source: use_signal(|| None),
        record: use_signal(|| None),
        open_columns: use_signal(BTreeSet::new),
        selected: use_signal(|| None),
        step: use_signal(|| None),
        impact: use_signal(|| Some(Impact::Changed)),
        full_ids: use_signal(|| false),
    }
}

/// How values are written on this page.
#[derive(Clone, Copy, PartialEq)]
struct Style {
    redact: bool,
    tz: i32,
    date: bool,
}

impl Style {
    fn time(self, ms: i64) -> String {
        clock(ms, self.tz, self.date)
    }

    /// `05:21` or `05:21–08:14`. The end has a date only when it is on another day.
    fn range(self, first: i64, last: i64) -> String {
        let short = |ms, date| {
            let full = clock(ms, self.tz, date);
            full[..full.len() - 3].to_string()
        };
        let (a, b) = (short(first, self.date), short(last, self.date));
        let same_day = clock(first, self.tz, true)[..6] == clock(last, self.tz, true)[..6];
        match a == b {
            true => a,
            false if same_day => format!("{a}–{}", short(last, false)),
            false => format!("{a} – {b}"),
        }
    }

    fn record(self, record: &Record) -> String {
        if self.redact {
            mask_record(record)
        } else {
            record.value.clone()
        }
    }
}

fn call_count(n: usize) -> String {
    if n == 1 {
        "1 call".into()
    } else {
        format!("{} calls", format_count(n))
    }
}

#[component]
pub fn InvestigatePage(
    analysis: Option<Analysis>,
    busy: bool,
    state: InvestigateState,
    files: Vec<String>,
    redact: bool,
    tz: i32,
    on_open: EventHandler<usize>,
    on_filter: EventHandler<LogFilters>,
    on_status: EventHandler<String>,
    on_rules: EventHandler<Option<RuleId>>,
    /// Adds a user to the known admins.
    on_admin: EventHandler<String>,
) -> Element {
    let incident = use_memo(use_reactive((&analysis,), move |(analysis,)| {
        analysis
            .map(|a| a.inv.reviewed(&state.marks.read()))
            .unwrap_or_default()
    }));
    let map = use_memo(use_reactive(
        (&analysis, &redact),
        move |(analysis, redact)| {
            let filter = MapFilter {
                source: (state.source)(),
                record: (state.record)(),
            };
            analysis
                .map(|a| {
                    build(
                        &a.inv,
                        &incident.read(),
                        &filter,
                        &state.open_columns.read(),
                        redact,
                    )
                })
                .unwrap_or_default()
        },
    ));
    let Some(analysis) = analysis else {
        return rsx! {
            div { class: "card empty-hero", role: "status",
                h2 { "Looking for attack activity…" }
                p { "Large logs take a few seconds the first time." }
            }
        };
    };
    let i = incident.read();
    let style = Style {
        redact,
        tz,
        date: clock(i.first_ms, tz, true)[..6] != clock(i.last_ms, tz, true)[..6],
    };
    let full_date = Style {
        date: true,
        ..style
    };
    let marks = state.marks.read();
    let count = |impact: Impact| {
        i.affected
            .iter()
            .filter(|a| a.impact == impact && !marks.is_excluded(&a.key))
            .count()
    };
    let way_in = i.way_in.map(|c| &analysis.inv.calls[c]);
    let nothing = i.sources.is_empty();
    let high_alert = i.findings.iter().any(|f| f.severity == Severity::High);

    rsx! {
        div { class: "inv-page",
            div { class: "section-head summary-head",
                div {
                    h2 { class: "section-title", "What happened" }
                    p { class: "section-sub", "{scope_text(&analysis)}" }
                }
                div { class: "inv-tools",
                    button { class: "btn", title: "Choose what counts as attack activity", onclick: move |_| on_rules.call(None),
                        Icon { name: "rules" }
                        "Edit rules"
                    }
                    ExportMenu {
                        analysis: analysis.clone(),
                        incident,
                        state,
                        files,
                        tz,
                        disabled: nothing || busy,
                        on_status,
                    }
                }
            }
            RoleChanges { analysis: analysis.clone(), state, style: full_date, on_open, on_status, on_admin }
            if nothing {
                div { class: "card empty-hero",
                    h2 { "Nothing suspicious found" }
                    p {
                        "No source in the loaded logs shows injection, failed authentication, bursts of rejected calls, walking through records or unusual changes. That is not proof that nothing happened."
                    }
                    if let Some(note) = analysis.inv.rules.note() { p { "{note}" } }
                    for line in not_counted(&analysis.inv) { p { key: "{line}", "{line}" } }
                }
                WeakSigns { analysis: analysis.clone(), incident, state, style: full_date, on_filter, on_status }
            } else {
                div { class: if high_alert { "inv-alert high" } else { "inv-alert" }, role: "alert",
                    strong { "Attack activity found" }
                    p { "{alert_text(&i, way_in, style, full_date)}" }
                }
                div { class: "kpi-row",
                    Fact { label: "First suspicious call", value: full_date.time(i.first_ms), hint: format!("{} findings", i.findings.len()) }
                    Fact {
                        label: "Likely way in",
                        value: way_in.map(|c| crate::attack_map::short_title(&c.route, 26)).unwrap_or_else(|| "Not found".into()),
                        hint: way_in.map(|c| format!("{} at {}", c.attack.unwrap_or("First success"), full_date.time(c.time_ms))).unwrap_or_default(),
                    }
                    Fact { label: "Last activity", value: full_date.time(i.last_ms), hint: format!("{} suspicious sources", format_count(i.sources.len())) }
                    for impact in [Impact::Changed, Impact::Exposed, Impact::Possible] {
                        button {
                            key: "{impact.label()}",
                            class: "card kpi-card kpi-clickable",
                            title: "{impact.meaning()}",
                            onclick: move |_| {
                                let mut chosen = state.impact;
                                chosen.set(Some(impact));
                                let _ = document::eval("document.getElementById('affected')?.scrollIntoView({behavior:'smooth'})");
                            },
                            span { class: "card-label", "{impact.label()}" }
                            span { class: "card-value {impact_class(impact)}", "{format_count(count(impact))}" }
                            span { class: "card-hint", "clients, accounts and users" }
                        }
                    }
                }
                WhatToFix { analysis: analysis.clone(), incident, on_rules }
                MapCard { analysis: analysis.clone(), incident, map, state, style, on_open, on_filter }
                Findings { analysis: analysis.clone(), incident, state, style, on_filter, on_status, on_rules }
                AffectedList { analysis: analysis.clone(), incident, state, style, on_filter, on_status }
                Sources { analysis: analysis.clone(), incident, state, style, on_filter, on_status }
                Addresses { analysis: analysis.clone(), incident, state, style, on_filter, on_status }
                WeakSigns { analysis: analysis.clone(), incident, state, style: full_date, on_filter, on_status }
                Limits { analysis: analysis.clone(), incident }
            }
        }
    }
}

fn scope_text(a: &Analysis) -> String {
    format!(
        "{} calls checked in {} Serilog events, on this PC.",
        format_count(a.inv.calls.len()),
        format_count(a.entries.len())
    )
}

fn alert_text(
    incident: &Incident,
    way_in: Option<&Call>,
    style: Style,
    full_date: Style,
) -> String {
    let mut parts = vec![
        format!(
            "{} suspicious {}, {} {}.",
            format_count(incident.sources.len()),
            if incident.sources.len() == 1 {
                "source"
            } else {
                "sources"
            },
            format_count(incident.findings.len()),
            if incident.findings.len() == 1 {
                "finding"
            } else {
                "findings"
            },
        ),
        format!(
            "First suspicious call {}.",
            full_date.time(incident.first_ms)
        ),
    ];
    if let Some(c) = way_in {
        parts.push(format!(
            "Likely way in: {} at {}.",
            crate::attack_map::short_title(&c.route, 42),
            style.time(c.time_ms)
        ));
    }
    parts.join(" ")
}

fn impact_class(impact: Impact) -> &'static str {
    match impact {
        Impact::Changed => "error",
        Impact::Exposed => "warning",
        Impact::Possible | Impact::Attempted => "",
    }
}

#[component]
fn Fact(label: String, value: String, hint: String) -> Element {
    rsx! {
        div { class: "card kpi-card",
            span { class: "card-label", "{label}" }
            span { class: "card-value fact-value", title: "{value}", "{value}" }
            span { class: "card-hint", "{hint}" }
        }
    }
}

#[component]
fn CloudflareButton(state: InvestigateState, on_status: EventHandler<String>) -> Element {
    let mut edge = state.edge;
    let mut importing = state.importing;
    let import = move |_| {
        spawn(async move {
            let picked = rfd::AsyncFileDialog::new()
                .add_filter("Cloudflare export", &["xlsx", "csv"])
                .set_title("Import a Cloudflare request export")
                .pick_file()
                .await;
            let Some(file) = picked else { return };
            importing.set(true);
            on_status.call("Reading the Cloudflare export…".into());
            let path = file.path().to_path_buf();
            let result = tokio::task::spawn_blocking(move || load_export(&path))
                .await
                .unwrap_or_else(|e| Err(format!("Import failed: {e}")));
            importing.set(false);
            match result {
                Ok(export) => {
                    let skipped = match export.skipped {
                        0 => String::new(),
                        n => format!(
                            " {} rows had no usable time, address or path.",
                            format_count(n)
                        ),
                    };
                    on_status.call(format!(
                        "Imported {} Cloudflare calls.{skipped}",
                        format_count(export.rows.len())
                    ));
                    edge.set(Some(Arc::new(export)));
                }
                Err(e) => on_status.call(e),
            }
        });
    };
    let loaded = edge.read().as_ref().map(|e| e.file_name.clone());
    rsx! {
        if let Some(name) = loaded {
            span { class: "stat-pill on inv-file", title: "{name}", "Cloudflare: {name}" }
            button { class: "btn", onclick: move |_| edge.set(None), "Remove" }
        } else {
            button { class: "btn", disabled: importing(), onclick: import,
                Icon { name: "folder" }
                if importing() { "Importing…" } else { "Add from Cloudflare export" }
            }
        }
    }
}

#[component]
fn ExportMenu(
    analysis: Analysis,
    incident: Memo<Incident>,
    state: InvestigateState,
    files: Vec<String>,
    tz: i32,
    disabled: bool,
    on_status: EventHandler<String>,
) -> Element {
    let mut full = state.full_ids;
    let export = use_callback(move |pdf: bool| {
        let report = IncidentReport {
            analysis: analysis.clone(),
            incident: incident.read().clone(),
            marks: state.marks.read().clone(),
            files: files.clone(),
            full_ids: full(),
            tz,
        };
        spawn(async move {
            let (kind, ext) = if pdf {
                ("PDF", "pdf")
            } else {
                ("Excel", "xlsx")
            };
            let stem = if pdf {
                "incident-report"
            } else {
                "affected-list"
            };
            let name = default_incident_file_name(stem, ext, &report.analysis.entries, report.tz);
            let picked = rfd::AsyncFileDialog::new()
                .add_filter(kind, &[ext])
                .set_file_name(&name)
                .save_file()
                .await;
            let Some(file) = picked else { return };
            let path = file.path().to_path_buf();
            on_status.call("Writing the export…".into());
            let result = tokio::task::spawn_blocking(move || {
                let done = if pdf {
                    write_incident_pdf(&path, &report)
                } else {
                    write_affected_xlsx(&path, &report)
                };
                done.map(|_| path)
            })
            .await
            .unwrap_or_else(|e| Err(format!("Export failed: {e}")));
            on_status.call(match result {
                Ok(path) => format!("Saved {}", path.display()),
                Err(e) => e,
            });
        });
    });
    rsx! {
        Menu { label: "Export", icon: "download", title: "Save the report or the affected list", disabled,
            button { class: "menu-item", onclick: move |_| export.call(true),
                strong { "Incident report (PDF)" }
                span { "Full report: summary, attack flow, findings and affected records" }
            }
            button { class: "menu-item", onclick: move |_| export.call(false),
                strong { "Affected list (Excel)" }
                span { "One row per client, account or user" }
            }
            MenuStay {
                label { class: "menu-field",
                    span { "Include full IDs and emails" }
                    input { r#type: "checkbox", checked: full(), onchange: move |e| full.set(e.checked()) }
                }
            }
        }
    }
}

// ---- Map and step list ----

#[component]
fn MapCard(
    analysis: Analysis,
    incident: Memo<Incident>,
    map: Memo<AttackMap>,
    state: InvestigateState,
    style: Style,
    on_open: EventHandler<usize>,
    on_filter: EventHandler<LogFilters>,
) -> Element {
    let InvestigateState {
        mut as_list,
        mut source,
        mut record,
        mut open_columns,
        mut selected,
        mut step,
        ..
    } = state;
    let mut playing = use_signal(|| false);
    let total = map.read().boxes.len();
    let play = move |_| {
        if playing() {
            playing.set(false);
            return;
        }
        playing.set(true);
        spawn(async move {
            let mut at = match step() {
                Some(s) if s < total => s,
                _ => 0,
            };
            while playing() && at < total {
                at += 1;
                step.set(Some(at));
                tokio::time::sleep(std::time::Duration::from_millis(900)).await;
            }
            if at >= total {
                step.set(None);
            }
            playing.set(false);
        });
    };
    let m = map.read();
    let i = incident.read();
    let mut timeline: Vec<&MapBox> = m.boxes.iter().collect();
    timeline.sort_by_key(|b| b.order);
    let shown = step().unwrap_or(total).min(total);
    let caption = match shown {
        0 => "Before the first step".to_string(),
        s => timeline
            .get(s - 1)
            .map(|b| format!("{}  {}", style.time(b.first_ms), b.title))
            .unwrap_or_default(),
    };
    let times: Vec<String> = m
        .boxes
        .iter()
        .map(|b| style.range(b.first_ms, b.last_ms))
        .collect();
    let picked = selected().and_then(|id| m.boxes.iter().position(|b| b.id == id));
    let mut reset = move || {
        selected.set(None);
        step.set(None);
    };

    rsx! {
        div { class: "card map-card", id: "attack-map-card",
            div { class: "map-bar",
                div { class: "btn-group", role: "group", "aria-label": "View",
                    button { class: if as_list() { "btn" } else { "btn is-on" }, "aria-pressed": if as_list() { "false" } else { "true" }, onclick: move |_| as_list.set(false), "Map" }
                    button { class: if as_list() { "btn is-on" } else { "btn" }, "aria-pressed": if as_list() { "true" } else { "false" }, onclick: move |_| as_list.set(true), "Steps" }
                }
                select {
                    class: "select",
                    "aria-label": "Source",
                    onchange: move |e| {
                        source.set(Some(e.value()).filter(|v| !v.is_empty()));
                        reset();
                    },
                    option { value: "", selected: source().is_none(), "All sources" }
                    for s in i.sources.iter().take(200) {
                        option { key: "{s.key}", value: "{s.key}", selected: source().as_ref() == Some(&s.key),
                            "{source_name(&s.label, style.redact)} ({format_count(s.calls.len())})"
                        }
                    }
                }
                select {
                    class: "select",
                    "aria-label": "Client, account or user",
                    onchange: move |e| {
                        record.set(Some(e.value()).filter(|v| !v.is_empty()));
                        reset();
                    },
                    option { value: "", selected: record().is_none(), "All clients and accounts" }
                    for a in i.affected.iter().take(300) {
                        option { key: "{a.key}", value: "{a.key}", selected: record().as_ref() == Some(&a.key),
                            "{a.record.kind.label()} {style.record(&a.record)}"
                        }
                    }
                }
                if !open_columns.read().is_empty() {
                    button { class: "btn", onclick: move |_| open_columns.set(BTreeSet::new()), "Fold long columns" }
                }
                if !as_list() {
                    div { class: "btn-group map-zoom", role: "group", "aria-label": "Zoom",
                        button { class: "btn", "aria-label": "Zoom out", onclick: move |_| { let _ = document::eval("attackMap.zoom(0.8)"); }, "−" }
                        button { class: "btn", title: "Fit the map and put moved boxes back", onclick: move |_| { let _ = document::eval("attackMap.fit()"); }, "Fit" }
                        button { class: "btn", "aria-label": "Zoom in", onclick: move |_| { let _ = document::eval("attackMap.zoom(1.25)"); }, "+" }
                    }
                }
            }
            if total == 0 {
                p { class: "muted map-empty", "No steps match these filters." }
            } else {
                div { class: if as_list() { "map-stage list" } else { "map-stage" },
                    if as_list() {
                        div { class: "errors-scroll",
                            table { class: "errors-table step-table",
                                thead { tr { th { "Time" } th { "Step" } th { "What" } th { "Calls" } th { "Results" } } }
                                tbody {
                                    for b in timeline.iter().filter(|b| b.stage.is_some() && b.order < shown) {
                                        tr {
                                            key: "{b.id}",
                                            class: "errors-row",
                                            onclick: { let id = b.id.clone(); move |_| selected.set(Some(id.clone())) },
                                            td { "{style.range(b.first_ms, b.last_ms)}" }
                                            td { span { class: "tag map-{b.outcome.css()}", "{m.headers[b.column]}" } }
                                            td { button { class: "link-btn mono", "{b.title}" } }
                                            td { "{format_count(b.calls.len())}" }
                                            td { class: "mono", "{b.results}" }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        AttackMapView {
                            map: m.clone(),
                            selected: selected(),
                            step: step(),
                            times,
                            on_select: move |id| selected.set(Some(id)),
                            on_unfold: move |header| { open_columns.write().insert(header); },
                        }
                    }
                    if let Some(at) = picked {
                        StepPanel { key: "{m.boxes[at].id}", analysis: analysis.clone(), incident, map, at, style, on_open, on_filter, on_close: move |_| selected.set(None) }
                    }
                }
                div { class: "map-foot",
                    button { class: "btn", onclick: play, if playing() { "Pause" } else { "Replay" } }
                    input {
                        r#type: "range",
                        min: "0",
                        max: "{total}",
                        value: "{shown}",
                        "aria-label": "Replay position",
                        "aria-valuetext": "{caption}",
                        oninput: move |e| {
                            playing.set(false);
                            let at = e.value().parse::<usize>().unwrap_or(total);
                            step.set((at < total).then_some(at));
                        },
                    }
                    span { class: "map-caption", title: "{caption}", "{caption}" }
                }
                if !as_list() {
                    div { class: "map-legend",
                        for outcome in Outcome::ALL {
                            span { key: "{outcome.label()}", i { class: "map-{outcome.css()}" } "{outcome.label()}" }
                        }
                        span { i { class: "line" } "Shown by the logs" }
                        span { i { class: "line dashed" } "Inferred" }
                        span { class: "muted", "Drag to move, scroll to zoom, click a box for its calls" }
                    }
                }
            }
        }
    }
}

#[component]
fn StepPanel(
    analysis: Analysis,
    incident: Memo<Incident>,
    map: Memo<AttackMap>,
    at: usize,
    style: Style,
    on_open: EventHandler<usize>,
    on_filter: EventHandler<LogFilters>,
    on_close: EventHandler<()>,
) -> Element {
    let mut limit = use_signal(|| ROWS);
    let m = map.read();
    let i = incident.read();
    let Some(b) = m.boxes.get(at) else {
        return rsx! {};
    };
    let calls = &analysis.inv.calls;
    let members: HashSet<usize> = b.calls.iter().copied().collect();
    let reasons: Vec<&Finding> = i
        .findings
        .iter()
        .filter(|f| f.calls.iter().any(|c| members.contains(c)))
        .take(4)
        .collect();
    let mut records: Vec<&Record> = b.calls.iter().flat_map(|&c| &calls[c].records).collect();
    records.sort();
    records.dedup();
    let roles: BTreeSet<&str> = b
        .calls
        .iter()
        .filter_map(|&c| calls[c].token.as_ref())
        .flat_map(|t| t.roles.iter().map(String::as_str))
        .collect();
    let addresses: Vec<(&crate::investigate::Address, usize)> = {
        let mut list: Vec<_> = i
            .addresses
            .iter()
            .map(|a| (a, a.calls.iter().filter(|c| members.contains(c)).count()))
            .filter(|(_, n)| *n > 0)
            .collect();
        list.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        list
    };
    let links: Vec<(String, &crate::attack_map::Link)> = m
        .links
        .iter()
        .filter_map(|l| match (l.from == at, l.to == at) {
            (true, _) => Some((format!("To {}", m.boxes[l.to].title), l)),
            (_, true) => Some((format!("From {}", m.boxes[l.from].title), l)),
            _ => None,
        })
        .collect();
    let span = match (style.time(b.first_ms), style.time(b.last_ms)) {
        (first, last) if first == last => first,
        (first, last) => format!("{first} to {last}"),
    };
    let notes = b
        .source_key
        .as_ref()
        .and_then(|k| i.sources.iter().find(|s| &s.key == k));
    let show = {
        let label = format!("{}: {}", call_count(b.calls.len()), b.title);
        let filter = analysis.events_filter(label, &b.calls);
        move |_| on_filter.call(filter.clone())
    };

    rsx! {
        aside { class: "map-panel", "aria-label": "Step details",
            div { class: "map-panel-head",
                span { class: "tag map-{b.outcome.css()}", "{m.headers[b.column]}" }
                button { class: "btn btn-icon", "aria-label": "Close details", onclick: move |_| on_close.call(()), "×" }
            }
            h3 { class: "mono", "{b.title}" }
            p { class: "muted",
                "{call_count(b.calls.len())}, {span}. {b.results}"
            }
            if let Some(s) = notes {
                for note in &s.notes {
                    p { "{note}" }
                }
            }
            if !roles.is_empty() {
                p { "Role in the token, not verified: {roles.iter().copied().collect::<Vec<_>>().join(\", \")}" }
            }
            if !reasons.is_empty() {
                h4 { "Why it is here" }
                for f in reasons {
                    p { key: "{f.key}", class: "panel-reason", strong { "{f.title}. " } "{f.detail}" }
                }
            }
            if !records.is_empty() {
                h4 { "Records in these calls ({format_count(records.len())})" }
                p { class: "panel-records",
                    for r in records.iter().take(12) {
                        span { class: "tag", "{r.kind.label()} {style.record(r)}" }
                    }
                    if records.len() > 12 {
                        span { class: "muted", "and {format_count(records.len() - 12)} more" }
                    }
                }
            }
            if !addresses.is_empty() {
                h4 { "Addresses, from Cloudflare ({format_count(addresses.len())})" }
                p { class: "panel-records",
                    for (a, n) in addresses.iter().take(6) {
                        span { class: "tag", "{a.ip} {a.country} · {n}" }
                    }
                    if addresses.len() > 6 {
                        span { class: "muted", "and {format_count(addresses.len() - 6)} more" }
                    }
                }
            }
            if !links.is_empty() {
                h4 { "Links" }
                ul { class: "plain-list",
                    for (n, (name, link)) in links.iter().take(8).enumerate() {
                        li { key: "{n}",
                            span { class: "mono", title: "{name}", "{crate::attack_map::short_title(name, 40)}" }
                            span { class: "muted", if link.proven { "{link.reason}" } else { "Inferred. {link.reason}" } }
                        }
                    }
                }
            }
            div { class: "panel-calls-head",
                h4 { "Calls" }
                button { class: "btn", onclick: show, Icon { name: "events" } "Show in Events" }
            }
            ul { class: "panel-calls",
                for &c in b.calls.iter().take(limit()) {
                    CallRow { key: "{c}", analysis: analysis.clone(), call: c, style, on_open }
                }
            }
            if b.calls.len() > limit() {
                button { class: "btn", onclick: move |_| limit += 200, "Show more ({format_count(b.calls.len() - limit())} left)" }
            }
        }
    }
}

#[component]
fn CallRow(analysis: Analysis, call: usize, style: Style, on_open: EventHandler<usize>) -> Element {
    let c = &analysis.inv.calls[call];
    let status = match c.status {
        200..=299 => "success",
        500.. => "error",
        400..=499 => "warning",
        _ => "",
    };
    let who = match &c.ip {
        IpLink::Unknown => c
            .user
            .as_ref()
            .map(|u| {
                format!(
                    "User {}",
                    if style.redact {
                        mask_tail(u)
                    } else {
                        u.clone()
                    }
                )
            })
            .unwrap_or_else(|| "Address not logged".into()),
        IpLink::Ambiguous(ips) => format!("One of {} addresses", ips.len()),
        link => format!("{} ({})", link.ip().unwrap_or(""), link.label()),
    };
    let entry = c.entry;
    let code = if c.status == 0 {
        "—".to_string()
    } else {
        c.status.to_string()
    };
    rsx! {
        li {
            button { class: "call-row", title: "Open this event", onclick: move |_| on_open.call(entry),
                span { "{style.time(c.time_ms)}" }
                span { class: "call-status {status}", "{code}" }
                span { class: "mono call-route", title: "{c.method} {c.route}", "{c.method} {crate::attack_map::short_title(&c.route, 34)}" }
                span { class: "muted", "{who}" }
            }
        }
    }
}

// ---- Review ----

#[component]
fn MarkControl(
    mark_key: String,
    state: InvestigateState,
    on_status: EventHandler<String>,
) -> Element {
    let mut marks = state.marks;
    let mark = marks.read().get(&mark_key);
    let mut save = move |change: &dyn Fn(&mut Marks)| {
        change(&mut marks.write());
        if let Err(e) = save_marks(&marks.peek()) {
            on_status.call(e);
        }
    };
    let note_key = mark_key.clone();
    rsx! {
        div { class: "mark",
            select {
                class: "select",
                "aria-label": "Review",
                onchange: move |e| {
                    let verdict = Verdict::ALL.into_iter().find(|v| v.label() == e.value());
                    save(&|m| m.set_verdict(&mark_key, verdict));
                },
                option { value: "", selected: mark.verdict.is_none(), "Not reviewed" }
                for v in Verdict::ALL {
                    option { key: "{v.label()}", value: "{v.label()}", selected: mark.verdict == Some(v), "{v.label()}" }
                }
            }
            input {
                class: "input",
                r#type: "text",
                placeholder: "Note",
                "aria-label": "Note",
                value: "{mark.note}",
                onchange: move |e| save(&|m| m.set_note(&note_key, &e.value())),
            }
        }
    }
}

/// Asks about every successful role change: this person did it, is that right?
#[component]
fn RoleChanges(
    analysis: Analysis,
    state: InvestigateState,
    style: Style,
    on_open: EventHandler<usize>,
    on_status: EventHandler<String>,
    on_admin: EventHandler<String>,
) -> Element {
    let mut limit = use_signal(|| 5usize);
    let mut answered = use_signal(|| false);
    let mut marks = state.marks;
    let inv = &analysis.inv;
    if inv.role_changes.is_empty() {
        return rsx! {};
    }
    let answer = use_callback(move |(key, verdict): (String, Option<Verdict>)| {
        marks.write().set_verdict(&key, verdict);
        if let Err(e) = save_marks(&marks.peek()) {
            on_status.call(e);
        }
    });
    let all: Vec<(usize, String, Option<Verdict>)> = inv
        .role_changes
        .iter()
        .map(|&i| {
            let key = role_key(&inv.calls[i]);
            let verdict = marks.read().verdict(&key);
            (i, key, verdict)
        })
        .collect();
    // One that is not OK stays in view.
    let done = |v: &Option<Verdict>| v.is_some_and(|v| v != Verdict::Confirmed);
    let hidden = all.iter().filter(|(_, _, v)| done(v)).count();
    let rows: Vec<_> = all
        .iter()
        .filter(|(_, _, v)| answered() || !done(v))
        .collect();
    let open = inv.open_role_changes(&marks.read());
    let unnamed = all
        .iter()
        .filter(|(i, _, _)| inv.calls[*i].actor().is_none())
        .count();
    rsx! {
        div { class: "section-head",
            div {
                h2 { class: "section-title", "Role changes" }
                p { class: "section-sub",
                    if open == 0 { "You have answered all of them." } else { "{format_count(open)} to check. A role change is always shown, also when a known admin made it." }
                }
            }
            if hidden > 0 {
                button { class: "btn", "aria-pressed": if answered() { "true" } else { "false" }, onclick: move |_| answered.toggle(),
                    if answered() { "Hide the ones that are OK" } else { "Show {format_count(hidden)} that are OK" }
                }
            }
        }
        if !rows.is_empty() {
            div { class: "card finding role-changes",
                for (i, key, verdict) in rows.iter().take(limit()) {
                    RoleRow { key: "{i}", analysis: analysis.clone(), call: *i, verdict: *verdict, style, on_open, on_admin,
                        on_answer: {
                            let key = key.clone();
                            move |v| answer.call((key.clone(), v))
                        },
                    }
                }
                if rows.len() > limit() {
                    button { class: "btn", onclick: move |_| limit += 50, "Show more ({format_count(rows.len() - limit())} left)" }
                }
                if unnamed > 0 {
                    p { class: "muted",
                        "{format_count(unnamed)} of these do not say who did it. Log UserId on every request in the API to see it here next time."
                    }
                }
            }
        }
    }
}

#[component]
fn RoleRow(
    analysis: Analysis,
    call: usize,
    verdict: Option<Verdict>,
    style: Style,
    on_open: EventHandler<usize>,
    on_admin: EventHandler<String>,
    on_answer: EventHandler<Option<Verdict>>,
) -> Element {
    let c = &analysis.inv.calls[call];
    let entry = c.entry;
    let user = c.actor().map(str::to_string);
    let admin = user.as_deref().is_some_and(|u| analysis.inv.is_admin(u));
    let from =
        c.ip.ip()
            .map(|ip| format!(" from {ip}"))
            .unwrap_or_default();
    let records: Vec<String> = c
        .records
        .iter()
        .take(4)
        .map(|r| format!("{} {}", r.kind.label(), style.record(r)))
        .collect();
    rsx! {
        div { class: "finding-row",
            div {
                p {
                    strong {
                        if let Some(u) = &user { "Done by {user_name(u, style.redact)}" } else { "The logs do not say who did it" }
                    }
                    if admin { span { class: "tag", "Known admin" } }
                    if verdict == Some(Verdict::Confirmed) { span { class: "tag sev-high", "Not OK" } }
                }
                p { class: "muted",
                    span { class: "mono", "{style.time(c.time_ms)}  {c.method} {c.route}" }
                    "{from}"
                    if !records.is_empty() { ". For {records.join(\", \")}" }
                }
            }
            button { class: "btn", onclick: move |_| on_open.call(entry), "Show event" }
            div { class: "role-answer",
                match verdict {
                    None => rsx! {
                        span { "Is this OK?" }
                        button { class: "btn", onclick: move |_| on_answer.call(Some(Verdict::Legitimate)), "Yes" }
                        button { class: "btn", onclick: move |_| on_answer.call(Some(Verdict::Confirmed)), "No" }
                    },
                    Some(v) => rsx! {
                        span { class: "muted", if v == Verdict::Confirmed { "You said no." } else { "You said it is OK." } }
                        button { class: "btn", onclick: move |_| on_answer.call(None), "Undo" }
                    },
                }
                if let Some(u) = user.filter(|_| !admin) {
                    button {
                        class: "btn",
                        title: "Email, password and account changes by this user are no longer flagged. Role changes still are.",
                        onclick: move |_| on_admin.call(u.clone()),
                        "Add to known admins"
                    }
                }
            }
        }
    }
}

/// What to change so the attack does not work next time, one block per rule.
#[component]
fn WhatToFix(
    analysis: Analysis,
    incident: Memo<Incident>,
    on_rules: EventHandler<Option<RuleId>>,
) -> Element {
    let fixes = to_fix(&analysis.inv, &incident.read());
    if fixes.is_empty() {
        return rsx! {};
    }
    rsx! {
        div { class: "section-head",
            div {
                h2 { class: "section-title", "What to fix" }
                p { class: "section-sub", "Most serious first. The viewer only reads logs and cannot block calls, so these changes are made in the app or its firewall." }
            }
        }
        div { class: "card fix-list",
            for (n, fix) in fixes.into_iter().enumerate() {
                details { key: "{fix.title}", open: n == 0,
                    summary {
                        span { class: "tag sev-{fix.severity.label().to_lowercase()}", "{fix.severity.label()}" }
                        strong { "{fix.title}" }
                        span { class: "muted", if fix.succeeded { "Some calls succeeded" } else { "No call succeeded" } }
                    }
                    div { class: "advice",
                        Advised { title: "Where", text: fix.place }
                        if fix.risk.is_empty() && fix.prevent.is_empty() {
                            p { class: "muted", "You have not described the risk of this rule yet." }
                            button { class: "btn", onclick: move |_| on_rules.call(Some(fix.rule)), "Describe it" }
                        } else {
                            Advised { title: "The risk", text: fix.risk }
                            Steps { steps: fix.prevent }
                            Advised { title: "Check now", text: fix.check }
                        }
                    }
                }
            }
        }
    }
}

/// One part of the advice. Nothing is shown without text.
#[component]
pub fn Advised(title: &'static str, #[props(into)] text: String) -> Element {
    rsx! {
        if !text.is_empty() {
            div {
                h3 { "{title}" }
                p { "{text}" }
            }
        }
    }
}

#[component]
pub fn Steps(steps: Vec<String>) -> Element {
    rsx! {
        if !steps.is_empty() {
            div {
                h3 { "How to prevent it" }
                ul {
                    for step in steps { li { "{step}" } }
                }
            }
        }
    }
}

#[component]
fn Findings(
    analysis: Analysis,
    incident: Memo<Incident>,
    state: InvestigateState,
    style: Style,
    on_filter: EventHandler<LogFilters>,
    on_status: EventHandler<String>,
    on_rules: EventHandler<Option<RuleId>>,
) -> Element {
    let mut all = use_signal(|| false);
    let i = incident.read();
    // Many addresses can show the same sign, so the list is grouped by sign.
    let mut groups: Vec<(&str, Severity, Vec<&Finding>)> = Vec::new();
    for f in &i.findings {
        match groups.iter_mut().find(|g| g.0 == f.title) {
            Some(g) => {
                g.1 = g.1.max(f.severity);
                g.2.push(f);
            }
            None => groups.push((&f.title, f.severity, vec![f])),
        }
    }
    let name = |f: &Finding| match i.sources.iter().find(|s| s.key == f.source) {
        Some(s) => source_name(&s.label, style.redact),
        None if f.source == ACROSS_SOURCES => "Several sources together".into(),
        None => String::new(),
    };
    let limit = if all() { usize::MAX } else { 5 };
    rsx! {
        div { class: "section-head",
            div {
                h2 { class: "section-title", "Findings" }
                p { class: "section-sub", "Why these sources look suspicious. Mark a finding as legitimate or ruled out and its calls leave the map and the counts." }
            }
            button { class: "btn", "aria-pressed": if all() { "true" } else { "false" }, onclick: move |_| all.toggle(),
                if all() { "Show fewer" } else { "Show every finding" }
            }
        }
        for (title, severity, list) in groups {
            div { key: "{title}", class: "card finding",
                div { class: "finding-head",
                    span { class: "tag sev-{severity.label().to_lowercase()}", "{severity.label()}" }
                    strong { "{title}" }
                    if list.len() > 1 {
                        span { class: "muted", "{format_count(list.len())} times" }
                    }
                    button {
                        class: "btn finding-rule",
                        title: "Change when this is flagged",
                        onclick: {
                            let rule = list[0].rule;
                            move |_| on_rules.call(Some(rule))
                        },
                        "Edit rule"
                    }
                }
                for f in list.iter().take(limit) {
                    div { key: "{f.key}", class: "finding-row",
                        div {
                            p { span { class: "mono", "{style.time(f.first_ms)}  {name(f)}" } }
                            p { "{f.detail}" if let Some(by) = analysis.inv.done_by(f, style.redact) { strong { " {by}" } } }
                        }
                        button {
                            class: "btn",
                            onclick: {
                                let filter = analysis.events_filter(format!("{}: {title}", call_count(f.calls.len())), &f.calls);
                                move |_| on_filter.call(filter.clone())
                            },
                            "Show events"
                        }
                        MarkControl { mark_key: f.key.clone(), state, on_status }
                    }
                }
                if list.len() > limit {
                    p { class: "muted", "and {format_count(list.len() - limit)} more" }
                }
            }
        }
        if !i.set_aside.is_empty() {
            div { class: "card finding",
                div { class: "finding-head", strong { "Set aside" } span { class: "muted", "Not counted" } }
                for f in &i.set_aside {
                    div { key: "{f.key}", class: "finding-row",
                        div {
                            p { span { class: "mono", "{style.time(f.first_ms)}  {name(f)}" } }
                            p { "{f.title}. {f.detail}" }
                        }
                        span {}
                        MarkControl { mark_key: f.key.clone(), state, on_status }
                    }
                }
            }
        }
    }
}

/// Findings that say little on their own, such as an attack tool that got nowhere.
#[component]
fn WeakSigns(
    analysis: Analysis,
    incident: Memo<Incident>,
    state: InvestigateState,
    style: Style,
    on_filter: EventHandler<LogFilters>,
    on_status: EventHandler<String>,
) -> Element {
    let mut limit = use_signal(|| 5usize);
    let i = incident.read();
    if i.weak.is_empty() {
        return rsx! {};
    }
    let name = |f: &Finding| {
        let source = analysis.inv.sources.iter().find(|s| s.key == f.source);
        source
            .map(|s| source_name(&s.label, style.redact))
            .unwrap_or_default()
    };
    rsx! {
        div { class: "section-head",
            div {
                h2 { class: "section-title", "Weak signs" }
                p { class: "section-sub", "Not enough to call these sources suspicious, and not counted above. Mark a source as confirmed to include it." }
            }
        }
        div { class: "card finding",
            for f in i.weak.iter().take(limit()) {
                div { key: "{f.key}", class: "finding-row",
                    div {
                        p { span { class: "mono", "{style.time(f.first_ms)}  {name(f)}" } }
                        p { strong { "{f.title}. " } "{f.detail}" if let Some(by) = analysis.inv.done_by(f, style.redact) { strong { " {by}" } } }
                    }
                    button {
                        class: "btn",
                        onclick: {
                            let filter = analysis.events_filter(format!("{}: {}", call_count(f.calls.len()), f.title), &f.calls);
                            move |_| on_filter.call(filter.clone())
                        },
                        "Show events"
                    }
                    MarkControl { mark_key: f.source.clone(), state, on_status }
                }
            }
            if i.weak.len() > limit() {
                button { class: "btn", onclick: move |_| limit += 50, "Show more ({format_count(i.weak.len() - limit())} left)" }
            }
        }
    }
}

#[component]
fn AffectedList(
    analysis: Analysis,
    incident: Memo<Incident>,
    state: InvestigateState,
    style: Style,
    on_filter: EventHandler<LogFilters>,
    on_status: EventHandler<String>,
) -> Element {
    let mut limit = use_signal(|| ROWS);
    let InvestigateState {
        mut impact,
        mut record,
        mut source,
        mut selected,
        marks,
        ..
    } = state;
    let i = incident.read();
    let excluded = |a: &Affected| marks.read().is_excluded(&a.key);
    let rows: Vec<&Affected> = i
        .affected
        .iter()
        .filter(|a| match impact() {
            Some(want) => a.impact == want && !excluded(a),
            None => excluded(a),
        })
        .collect();
    let tabs = Impact::ALL.into_iter().map(Some).chain([None]);
    let count = |tab: Option<Impact>| {
        i.affected
            .iter()
            .filter(|a| tab.map_or(excluded(a), |t| a.impact == t && !excluded(a)))
            .count()
    };
    let meaning = impact()
        .map(Impact::meaning)
        .unwrap_or("You marked these as legitimate or ruled out");
    rsx! {
        div { class: "section-head", id: "affected",
            div {
                h2 { class: "section-title", "What was affected" }
                p { class: "section-sub", "{meaning}." }
            }
        }
        div { class: "btn-group", role: "group", "aria-label": "Kind of impact",
            for tab in tabs {
                button {
                    key: "{tab.map(Impact::label).unwrap_or(\"Set aside\")}",
                    class: if impact() == tab { "btn is-on" } else { "btn" },
                    "aria-pressed": if impact() == tab { "true" } else { "false" },
                    onclick: move |_| {
                        impact.set(tab);
                        limit.set(ROWS);
                    },
                    "{tab.map(Impact::label).unwrap_or(\"Set aside\")} {format_count(count(tab))}"
                }
            }
        }
        div { class: "card errors-card",
            if rows.is_empty() {
                p { class: "muted", "Nothing here." }
            } else {
                div { class: "errors-scroll",
                    table { class: "errors-table affected-table",
                        thead { tr { th { "Record" } th { "Where" } th { "From" } th { "Calls" } th { "When" } th { "Review" } th { "" } } }
                        tbody {
                            for a in rows.iter().take(limit()) {
                                tr { key: "{a.key}",
                                    td { span { class: "muted", "{a.record.kind.label()} " } strong { "{style.record(&a.record)}" } }
                                    td { class: "mono", title: "{a.routes.join(\"\\n\")}",
                                        "{crate::attack_map::short_title(&a.routes[0], 32)}"
                                        if a.routes.len() > 1 { span { class: "muted", " and {a.routes.len() - 1} more" } }
                                    }
                                    td { title: "{a.sources.len()} sources",
                                        "{source_name(&a.sources[0], style.redact)}"
                                        if a.sources.len() > 1 { span { class: "muted", " and {a.sources.len() - 1} more" } }
                                    }
                                    td { "{format_count(a.calls.len())}" }
                                    td { "{style.range(a.first_ms, a.last_ms)}" }
                                    td { MarkControl { mark_key: a.key.clone(), state, on_status } }
                                    td { class: "row-actions",
                                        button {
                                            class: "btn",
                                            title: "Show only this record on the map",
                                            onclick: {
                                                let key = a.key.clone();
                                                move |_| {
                                                    source.set(None);
                                                    selected.set(None);
                                                    record.set(Some(key.clone()));
                                                    let _ = document::eval("document.getElementById('attack-map-card')?.scrollIntoView({behavior:'smooth'})");
                                                }
                                            },
                                            "Map"
                                        }
                                        button {
                                            class: "btn",
                                            onclick: {
                                                let label = format!("{}: {} {}", call_count(a.calls.len()), a.record.kind.label(), style.record(&a.record));
                                                let filter = analysis.events_filter(label, &a.calls);
                                                move |_| on_filter.call(filter.clone())
                                            },
                                            "Events"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if rows.len() > limit() {
                    button { class: "btn", onclick: move |_| limit += 200, "Show more ({format_count(rows.len() - limit())} left)" }
                }
            }
        }
    }
}

#[component]
fn Sources(
    analysis: Analysis,
    incident: Memo<Incident>,
    state: InvestigateState,
    style: Style,
    on_filter: EventHandler<LogFilters>,
    on_status: EventHandler<String>,
) -> Element {
    let mut limit = use_signal(|| 20usize);
    let i = incident.read();
    let marks = state.marks.read();
    let mut rows: Vec<_> = analysis
        .inv
        .sources
        .iter()
        .filter(|s| s.suspicious() || marks.verdict(&s.key).is_some())
        .collect();
    rows.sort_by_key(|s| marks.is_excluded(&s.key));
    let signs = |key: &str| {
        let titles: BTreeSet<&str> = analysis
            .inv
            .findings
            .iter()
            .filter(|f| f.source == key)
            .map(|f| f.title.as_str())
            .collect();
        titles.into_iter().collect::<Vec<_>>().join(", ")
    };
    rsx! {
        div { class: "section-head",
            div {
                h2 { class: "section-title", "Sources" }
                p { class: "section-sub",
                    "{format_count(i.sources.len())} counted. Attackers often switch addresses, so several of these can be one person. Mark your own offices and services as legitimate."
                }
            }
        }
        div { class: "card errors-card",
            div { class: "errors-scroll",
                table { class: "errors-table sources-table",
                    thead { tr { th { "Source" } th { "Signs" } th { "Score" } th { "Calls" } th { "When" } th { "Review" } th { "" } } }
                    tbody {
                        for s in rows.iter().take(limit()) {
                            tr { key: "{s.key}", class: if marks.is_excluded(&s.key) { "set-aside" } else { "" },
                                td { strong { "{source_name(&s.label, style.redact)}" } }
                                td { title: "{signs(&s.key)}", "{signs(&s.key)}"
                                    for note in &s.notes { span { class: "muted", " {note}." } }
                                }
                                td { "{s.score}" }
                                td { "{format_count(s.calls.len())}" }
                                td { "{style.range(s.first_ms, s.last_ms)}" }
                                td { MarkControl { mark_key: s.key.clone(), state, on_status } }
                                td { class: "row-actions",
                                    button {
                                        class: "btn",
                                        onclick: {
                                            let label = format!("{} from {}", call_count(s.calls.len()), source_name(&s.label, style.redact));
                                            let filter = analysis.events_filter(label, &s.calls);
                                            move |_| on_filter.call(filter.clone())
                                        },
                                        "Events"
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if rows.len() > limit() {
                button { class: "btn", onclick: move |_| limit += 200, "Show more ({format_count(rows.len() - limit())} left)" }
            }
        }
    }
}

/// Who made the calls, when the log events do not say. Never changes what was found.
#[component]
fn Addresses(
    analysis: Analysis,
    incident: Memo<Incident>,
    state: InvestigateState,
    style: Style,
    on_filter: EventHandler<LogFilters>,
    on_status: EventHandler<String>,
) -> Element {
    let mut limit = use_signal(|| 20usize);
    let i = incident.read();
    let marks = state.marks.read();
    let recorded = analysis
        .inv
        .calls
        .iter()
        .filter(|c| matches!(c.ip, IpLink::Recorded(_)))
        .count();
    // The sources already are the addresses.
    if recorded == analysis.inv.calls.len() {
        return rsx! {};
    }
    let rows = &i.addresses;
    rsx! {
        div { class: "section-head",
            div {
                h2 { class: "section-title", "Client addresses" }
                p { class: "section-sub",
                    if analysis.edge.is_some() {
                        "Added from Cloudflare to the calls above. Findings and counts still come from Serilog only. Mark your own offices and services as legitimate and their calls leave the counts."
                    } else {
                        "Optional. These Serilog events do not say which address made a call. Log ClientIp and UserId in the API to have it next time, or add it now from a Cloudflare export. The findings stay the same."
                    }
                }
            }
            div { class: "inv-tools", CloudflareButton { state, on_status } }
        }
        if analysis.edge.is_some() {
            div { class: "card errors-card",
                if rows.is_empty() {
                    p { class: "muted", "No suspicious call matches a call in this export. Check that it covers the same period." }
                } else {
                    div { class: "errors-scroll",
                        table { class: "errors-table sources-table",
                            thead { tr { th { "Address" } th { "Match" } th { "Country" } th { "Calls" } th { "When" } th { "Review" } th { "" } } }
                            tbody {
                                for a in rows.iter().take(limit()) {
                                    tr { key: "{a.ip}", class: if marks.is_excluded(&a.key()) { "set-aside" } else { "" },
                                        td { strong { "{a.ip}" } }
                                        td {
                                            "{format_count(a.exact)} exact, {format_count(a.calls.len() - a.exact)} likely"
                                            if a.known_days > 0 { span { class: "muted", ". Seen {a.known_days} day(s) earlier" } }
                                        }
                                        td { "{a.country}" }
                                        td { "{format_count(a.calls.len())}" }
                                        td { "{style.range(a.first_ms, a.last_ms)}" }
                                        td { MarkControl { mark_key: a.key(), state, on_status } }
                                        td { class: "row-actions",
                                            button {
                                                class: "btn",
                                                onclick: {
                                                    let filter = analysis.events_filter(format!("{} from {}", call_count(a.calls.len()), a.ip), &a.calls);
                                                    move |_| on_filter.call(filter.clone())
                                                },
                                                "Events"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if rows.len() > limit() {
                        button { class: "btn", onclick: move |_| limit += 200, "Show more ({format_count(rows.len() - limit())} left)" }
                    }
                }
            }
        }
    }
}

/// What these logs cannot answer. Also used in the PDF.
pub fn limits(incident: &Incident, inv: &Investigation) -> Vec<String> {
    let mut out = vec![
        "Responses are not logged. \"Likely exposed\" means the call for that record succeeded, not that the data was seen leaving.".to_string(),
    ];
    if incident.injection_ok > 0 {
        out.push(format!(
            "{} injection calls returned 200. The logs do not show which records came back, so more people can be affected than this list shows. Repeat the same queries on a test copy to find out.",
            format_count(incident.injection_ok)
        ));
    }
    if incident.untargeted_changes > 0 {
        out.push(format!(
            "{} successful changes do not name their target in the URL or in a logged request body. Check the audit tables in the database for those times.",
            format_count(incident.untargeted_changes)
        ));
    }
    if incident.sources.iter().any(|s| !s.identified) {
        out.push("Some calls have no address or user. They are grouped by time, so they can come from more than one person.".into());
    }
    out.extend(not_counted(inv));
    if let Some(m) = inv.matched {
        out.push(format!(
            "Addresses come from Cloudflare: {} calls matched exactly, {} likely (time, method, path and status only), {} could be more than one address and {} had no match.",
            format_count(m.exact), format_count(m.likely), format_count(m.ambiguous), format_count(m.unmatched)
        ));
        if m.not_logged > 0 {
            out.push(format!(
                "Cloudflare holds {} calls to the same APIs with no event in the loaded logs. They are not counted here, so check that the log files of every server are loaded.",
                format_count(m.not_logged)
            ));
        }
    }
    out.extend(inv.rules.note());
    out.push(
        "User IDs and roles read from tokens are not verified. A forged token can name anyone."
            .into(),
    );
    out
}

/// Rules with steps that could not see everything, by name.
fn not_counted(inv: &Investigation) -> Vec<String> {
    inv.unlinked
        .iter()
        .filter_map(|u| {
            let own = inv.rules.own.iter().find(|o| RuleId::Own(o.id) == u.rule)?;
            Some(format!("{}: {}", own.title(), u.text))
        })
        .collect()
}

#[component]
fn Limits(analysis: Analysis, incident: Memo<Incident>) -> Element {
    rsx! {
        div { class: "card limits",
            h3 { "What these logs cannot show" }
            ul {
                for line in limits(&incident.read(), &analysis.inv) {
                    li { key: "{line}", "{line}" }
                }
            }
        }
    }
}
