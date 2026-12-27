mod alerts;
mod analytics;
mod attack_map;
mod charts;
mod cloudflare;
mod clusters;
mod data_grid;
mod data_table;
mod detail;
mod errors_view;
mod event_report;
mod evidence;
mod export_pdf;
mod export_xlsx;
mod filter;
mod format;
mod grid_view;
mod incident_report;
mod investigate;
mod investigate_view;
mod json_view;
mod known_errors;
mod load;
mod marks;
mod blackbox_crypto;
mod mongo;
mod query;
mod redact;
#[cfg(test)]
mod load_tests;
mod model;
mod parse;
mod prefs;
mod setup;
mod sources;
mod stats;
mod ui;
mod watch;

use crate::alerts::{Alert, AlertBar, Page, Snapshot, Tracker};
use crate::analytics::AnalyticsPage;
use crate::charts::{BarChart, CallHeatmapChart};
use crate::detail::EventDetailPage;
use crate::errors_view::ErrorsPage;
use crate::event_report::{build_event_report, default_event_pdf_name, write_event_pdf};
use crate::export_pdf::{default_summary_pdf_name, write_summary_pdf, ErrorReport, SummaryExport};
use crate::filter::{filter_indices, LogFilters};
use serde_json::Value as JsonValue;
use crate::grid_view::SerilogDataGridPanel;
use crate::investigate_view::{use_investigate_state, Analysis, InvestigatePage};
use crate::load::{
    expand_loaded_files, load_paths_incremental, loaded_sources_unchanged, IncrementalPrev, LoadResult,
};
use crate::mongo::{
    append_missing_trace_events, fetch_trace, is_mongo_entry, is_mongo_path, load_blackbox,
    merge_entries, mongo_document_id, tail_blackbox,
};
use crate::model::LogEntry;
use crate::prefs::{
    load_log_setup, load_ui_prefs, load_watch_rules, save_log_setup, save_ui_prefs, LogSetup,
    SavedFilters, SavedView,
};
use crate::setup::{PresetDayPicker, SetupPage};
use crate::sources::{preview_source, resolve_log_setup};
use crate::stats::{compute, Aggregates, NamedCount, NamedMs, SlowCall, TimelineBucket};
use crate::ui::{
    format_count, Dialog, DialogBody, DialogContent, DialogDescription, DialogHeader, DialogTitle,
    Icon, Menu, MenuStay,
};
use crate::watch::WatchPage;
use dioxus::prelude::*;
use std::path::PathBuf;
use std::sync::Arc;


#[derive(Clone, Copy, PartialEq, Eq)]
enum AppView {
    Overview,
    Events,
    Analytics,
    Watch,
    Errors,
    Investigate,
    Setup,
}

impl AppView {
    fn title(self) -> &'static str {
        match self {
            Self::Overview => "Summary",
            Self::Events => "Events",
            Self::Analytics => "Analytics",
            Self::Watch => "Watch",
            Self::Errors => "Errors",
            Self::Investigate => "Investigate",
            Self::Setup => "Setup",
        }
    }
}

const DEFAULT_DIR: &str = r"C:\Logs\wealth-online";
const TAIL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

// Bundled into the binary so styles/scripts load under `cargo run` / CodeLLDB.
// (`asset!` only resolves after `dx` rewrites hashes into the exe.)
const MAIN_CSS: &str = include_str!("../assets/main.css");
const APEXCHARTS_JS: &str = include_str!("../assets/js/apexcharts.min.js");
const CHART_INIT_JS: &str = include_str!("../assets/js/chart_init.js");
const ATTACK_MAP_JS: &str = include_str!("../assets/js/attack_map.js");
const BACKGROUND_JS: &str = include_str!("../assets/js/background_updates.js");

#[component]
fn BundledAssets() -> Element {
    rsx! {
        document::Style { { MAIN_CSS } }
        document::Script { { APEXCHARTS_JS } }
        document::Script { { CHART_INIT_JS } }
        document::Script { { ATTACK_MAP_JS } }
        document::Script { { BACKGROUND_JS } }
    }
}

fn main() {
    dioxus::LaunchBuilder::desktop()
        .with_cfg(
            dioxus::desktop::Config::new()
                .with_window(
                    dioxus::desktop::WindowBuilder::new().with_title("Serilog Analyzer"),
                )
                .with_background_color((11, 11, 12, 255)),
        )
        .launch(App);
}

#[derive(Clone)]
struct AppData {
    entries: Arc<Vec<LogEntry>>,
    files: Vec<PathBuf>,
    stamps: Vec<crate::load::FileStamp>,
    #[allow(dead_code)]
    skipped_lines: usize,
    roots: Vec<PathBuf>,
    corr_index: Arc<std::collections::HashMap<String, Vec<usize>>>,
    grid_columns: Arc<Vec<crate::grid_view::SerilogColumn>>,
    skipped_samples: Vec<crate::parse::SkippedLine>,
    include_mongo: bool,
    /// Stays the same while live tail adds events. Alerts compare with the start of a load.
    load_id: u64,
}

fn new_load_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

#[component]
fn App() -> Element {
    let mut data = use_signal(|| None::<AppData>);
    let mut filters = use_signal(LogFilters::default);
    let mut selected_id = use_signal(|| None::<usize>);
    let mut view = use_signal(|| AppView::Overview);
    let mut loading = use_signal(|| false);
    let mut status = use_signal(|| "Open Serilog NDJSON .json file(s) or a folder to begin.".to_string());
    let mut last_dir = use_signal(|| PathBuf::from(DEFAULT_DIR));
    let mut loaded_from_setup = use_signal(|| false);
    let mut startup_done = use_signal(|| false);
    let mut prefs_tick = use_signal(|| 0u32);
    let mut tail_paused = use_signal(|| false);
    let mut tail_loop_started = use_signal(|| false);
    let mut tail_busy = use_signal(|| false);
    let mut follow_tail = use_signal(|| true);
    let mut new_errors = use_signal(|| 0usize);
    let mut last_error_count = use_signal(|| 0usize);
    let mut follow_tick = use_signal(|| 0u32);
    let mut show_skipped = use_signal(|| false);
    let mut pending_folder = use_signal(|| None::<PathBuf>);
    let mut folder_tail = use_signal(|| None::<(PathBuf, LogSetup)>);
    let mut redact = use_signal(|| load_ui_prefs().redact_secrets);
    let mut tz_offset = use_signal(|| load_ui_prefs().tz_offset_minutes);
    let mut fetched_trace = use_signal(|| None::<String>);
    let mut last_updated = use_signal(|| None::<chrono::DateTime<chrono::Utc>>);
    let mut event_open = use_signal(|| false);
    let mut events_kept = use_signal(|| false);
    let investigate = use_investigate_state();
    let mut analysis = use_signal(|| None::<Analysis>);
    let mut analysing = use_signal(|| false);
    let mut known_errors = use_signal(crate::known_errors::Statuses::new);
    let tracker = use_hook(|| Arc::new(std::sync::Mutex::new(Tracker::default())));
    let mut alerts = use_signal(Vec::<Alert>::new);
    let mut alerts_enabled = use_signal(|| load_ui_prefs().alerts_enabled);

    use_effect(move || {
        if startup_done() {
            return;
        }
        startup_done.set(true);
        let setup = load_log_setup();
        if setup.auto_load && setup.has_enabled_sources() {
            spawn(async move {
                apply_setup_load(
                    &mut data,
                    &mut selected_id,
                    &mut status,
                    &mut loading,
                    &mut loaded_from_setup,
                    &mut folder_tail,
                    &mut fetched_trace,
                    &mut last_updated,
                )
                .await;
            });
        }
    });

    use_effect(move || {
        if tail_loop_started() {
            return;
        }
        tail_loop_started.set(true);
        spawn(async move {
            loop {
                tokio::time::sleep(TAIL_INTERVAL).await;
                if tail_paused() || !load_ui_prefs().tail_enabled || loading() || tail_busy() {
                    continue;
                }
                if data().is_none() {
                    continue;
                }
                tail_busy.set(true);
                run_live_refresh(
                    false,
                    loaded_from_setup(),
                    folder_tail(),
                    follow_tail(),
                    view(),
                    event_open(),
                    &mut data,
                    &mut status,
                    &mut selected_id,
                    &mut new_errors,
                    &mut last_error_count,
                    &mut follow_tick,
                    &mut last_updated,
                )
                .await;
                tail_busy.set(false);
            }
        });
    });

    use_effect(move || {
        if !event_open() {
            return;
        }
        let Some(app) = data() else { return };
        if !app.include_mongo {
            return;
        }
        let Some(id) = selected_id() else { return };
        let Some(entry) = app.entries.get(id) else { return };
        let Some(trace) = entry.correlation_id().map(|s| s.to_string()) else {
            return;
        };
        if fetched_trace().as_deref() == Some(trace.as_str()) {
            return;
        }
        fetched_trace.set(Some(trace.clone()));
        spawn(async move {
            let setup = load_log_setup();
            if !setup.mongo.enabled {
                return;
            }
            let extra = tokio::task::spawn_blocking(move || fetch_trace(&setup.mongo, &trace))
                .await
                .unwrap_or_else(|_| Ok(Vec::new()))
                .unwrap_or_default();
            if extra.is_empty() {
                return;
            }
            let Some(app) = data() else { return };
            let selected_key = selected_id()
                .and_then(|id| app.entries.get(id).map(|entry| entry.bookmark_key()));
            let entries_for_merge = app.entries.clone();
            let columns_for_merge = app.grid_columns.clone();
            let merged = tokio::task::spawn_blocking(move || {
                let mut entries = (*entries_for_merge).clone();
                let added = append_missing_trace_events(&mut entries, extra);
                if added == 0 {
                    return None;
                }
                let corr_index = stats::build_corr_index(&entries);
                let grid_columns =
                    crate::grid_view::merge_serilog_columns(&columns_for_merge, &entries);
                Some((entries, added, corr_index, grid_columns))
            })
            .await
            .ok()
            .flatten();
            let Some((entries, added, corr_index, grid_columns)) = merged else {
                return;
            };
            if let Some(key) = selected_key {
                if let Some(id) = entries.iter().position(|entry| entry.bookmark_key() == key) {
                    selected_id.set(Some(id));
                }
            }
            data.set(Some(AppData {
                entries: Arc::new(entries),
                files: app.files,
                stamps: app.stamps,
                skipped_lines: app.skipped_lines,
                roots: app.roots,
                corr_index: Arc::new(corr_index),
                grid_columns: Arc::new(grid_columns),
                skipped_samples: app.skipped_samples,
                include_mongo: app.include_mongo,
                load_id: app.load_id,
            }));
            status.set(format!("Trace lookup added {added} Blackbox event(s)."));
        });
    });

    use_effect(move || {
        if selected_id().is_none() && event_open() {
            event_open.set(false);
        }
    });

    use_effect(move || {
        if data().is_none() {
            if events_kept() {
                events_kept.set(false);
            }
            return;
        }
        if view() == AppView::Events && !events_kept() {
            events_kept.set(true);
        }
    });

    // Indices only — never clone LogEntry for the filtered set.
    // Events filters stay on Events / Event analysis. Other screens use every loaded event.
    let mut filtered_indices = use_signal(|| Arc::new(Vec::<usize>::new()));
    // Which loaded buffer `filtered_indices` belongs to. After a reload the
    // previous index list can still be on screen for one frame.
    let mut filtered_source = use_signal(|| None::<Arc<Vec<LogEntry>>>);
    let mut all_indices = use_signal(|| Arc::new(Vec::<usize>::new()));
    let mut aggregates = use_signal(|| Arc::new(Aggregates::default()));
    let mut filter_gen = use_signal(|| 0u64);
    let mut stats_key = use_signal(|| None::<(usize, usize)>);

    use_effect(move || {
        match data() {
            Some(app) => all_indices.set(Arc::new((0..app.entries.len()).collect())),
            None => all_indices.set(Arc::new(Vec::new())),
        }
    });

    use_effect(move || {
        let mut eval = document::eval(
            r#"
            if (!window.__serilogKeysBound) {
              window.__serilogKeysBound = true;
              document.addEventListener('keydown', (e) => {
                const tag = (e.target && e.target.tagName) || '';
                if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
                  if (e.key !== 'Escape') return;
                }
                if (e.ctrlKey || e.metaKey || e.altKey) return;
                if (e.key === 'Enter' && (tag === 'BUTTON' || e.target.closest?.('[role="button"]'))) return;
                if (e.key === 'Escape' && document.querySelector('.menu-panel')) return;
                try { dioxus.send({ key: e.key }); } catch (_) {}
              });
            }
            "#,
        );
        spawn(async move {
            loop {
                let Ok(detail) = eval.recv::<JsonValue>().await else { break };
                let Some(key) = detail.get("key").and_then(|v| v.as_str()) else { continue };
                match key {
                    "/" => {
                        event_open.set(false);
                        view.set(AppView::Events);
                        spawn(async move {
                            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                            let _ = document::eval(
                                "const el = document.getElementById('events-search'); if (el) { el.focus(); el.select(); }",
                            );
                        });
                    }
                    "j" | "k" => {
                        let ids = current_event_indices(data(), filtered_source(), filtered_indices());
                        if ids.is_empty() { continue; }
                        let pos = selected_id().and_then(|id| ids.iter().position(|&i| i == id));
                        let next = match pos {
                            Some(p) if key == "j" => (p + 1).min(ids.len() - 1),
                            Some(p) => p.saturating_sub(1),
                            None => 0,
                        };
                        selected_id.set(Some(ids[next]));
                    }
                    "Enter" => {
                        if view() == AppView::Events && selected_id().is_some_and(|id| current_event_indices(data(), filtered_source(), filtered_indices()).contains(&id)) {
                            event_open.set(true);
                        }
                    }
                    "Escape" => {
                        if event_open() {
                            event_open.set(false);
                        }
                    }
                    "t" => {
                        if selected_id().is_some() {
                            event_open.set(true);
                        }
                    }
                    "b" => {
                        if let (Some(app), Some(id)) = (data(), selected_id()) {
                            if let Some(entry) = app.entries.get(id) {
                                let key = entry.bookmark_key();
                                let mut prefs = load_ui_prefs();
                                if let Some(pos) = prefs.bookmarks.iter().position(|k| k == &key) {
                                    prefs.bookmarks.remove(pos);
                                } else {
                                    prefs.bookmarks.push(key);
                                }
                                save_ui_prefs(&prefs);
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
    });

    use_effect(move || {
        let Some(app) = data() else {
            filtered_indices.set(Arc::new(Vec::new()));
            filtered_source.set(None);
            aggregates.set(Arc::new(Aggregates::default()));
            stats_key.set(None);
            return;
        };
        let _ = prefs_tick();
        let entries = app.entries.clone();
        let mut next_filters = filters();
        next_filters.tz_offset_minutes = tz_offset();
        next_filters.bookmarks = load_ui_prefs().bookmarks.into_iter().collect();
        let gen = filter_gen.peek().wrapping_add(1);
        filter_gen.set(gen);
        if next_filters.is_passthrough() {
            filtered_indices.set(Arc::new((0..entries.len()).collect()));
            filtered_source.set(Some(entries.clone()));
        }
        spawn(async move {
            let entries_for_filter = entries.clone();
            let filters_for_work = next_filters.clone();
            let indices = tokio::task::spawn_blocking(move || {
                Arc::new(filter_indices(&entries_for_filter, &filters_for_work))
            })
            .await
            .unwrap_or_else(|_| Arc::new(Vec::new()));
            if *filter_gen.peek() != gen {
                return;
            }
            filtered_indices.set(indices);
            filtered_source.set(Some(entries));
        });
    });

    use_effect(move || {
        if view() != AppView::Overview {
            return;
        }
        let Some(app) = data() else {
            return;
        };
        let entries = app.entries.clone();
        let indices = all_indices();
        if indices.len() != entries.len() {
            return;
        }
        spawn(async move {
            compute_overview_stats(entries, indices, stats_key, aggregates).await;
        });
    });

    // Investigate and Errors share one analysis. It starts as soon as logs are loaded,
    // so Investigate can raise an alert even before that page is opened.
    use_effect(move || {
        if analysing() {
            return;
        }
        let edge = (investigate.edge)();
        let Some((entries, load_id)) = data.read().as_ref().map(|app| (app.entries.clone(), app.load_id)) else {
            analysis.set(None);
            return;
        };
        if analysis.peek().as_ref().is_some_and(|a| a.is_for(&entries, &edge)) {
            return;
        }
        analysing.set(true);
        let tracker = tracker.clone();
        spawn(async move {
            let done = tokio::task::spawn_blocking(move || Analysis::run_and_learn(entries, edge)).await;
            match done {
                Ok(result) => {
                    known_errors.set(result.known.clone());
                    analysis.set(Some(result.clone()));
                    // Read after the analysis, so a mark or rule changed in the meantime counts.
                    let marks = investigate.marks.peek().clone();
                    let new = tokio::task::spawn_blocking(move || {
                        let rules = load_watch_rules();
                        tracker.lock().unwrap_or_else(|e| e.into_inner()).observe(&Snapshot {
                            load_id,
                            entries: &result.entries,
                            inv: &result.inv,
                            clusters: &result.clusters,
                            known: &result.known,
                            marks: &marks,
                            rules: &rules,
                        })
                    })
                    .await
                    .unwrap_or_default();
                    let same_load = data.peek().as_ref().is_some_and(|app| app.load_id == load_id);
                    if !new.is_empty() && same_load && *alerts_enabled.peek() {
                        crate::alerts::merge(&mut alerts.write(), new.clone());
                        // The bar in the app shows the same, so a failure here loses nothing.
                        let shown = tokio::task::spawn_blocking(move || crate::alerts::notify(&new)).await;
                        if let Ok(Err(e)) = shown {
                            status.set(e);
                        }
                    }
                }
                Err(e) => status.set(format!("Analysis failed: {e}")),
            }
            // Runs the effect again, in case new events arrived in the meantime.
            analysing.set(false);
        });
    });
    // Alerts are about the logs on screen, so they go when other logs are loaded.
    let shown_load = use_memo(move || data.read().as_ref().map(|app| app.load_id));
    use_effect(move || {
        let _ = shown_load();
        alerts.write().clear();
    });
    // Open an event found by the analysis. New events may have shifted the list since then.
    let mut open_found = move |_from: AppView, id: usize| {
        let found = analysis.peek().as_ref().and_then(|a| {
            let app = data.peek();
            let now = &app.as_ref()?.entries;
            if Arc::ptr_eq(now, &a.entries) {
                return Some(id);
            }
            let key = a.entries.get(id)?.bookmark_key();
            now.iter().position(|e| e.bookmark_key() == key)
        });
        if let Some(id) = found {
            selected_id.set(Some(id));
            event_open.set(true);
        }
    };

    // Warm Analytics from every loaded event. Events filters do not apply here.
    let analytics = use_resource(move || {
        let entries = data.read().as_ref().map(|app| app.entries.clone());
        let indices = all_indices();
        async move {
            let Some(entries) = entries else {
                return Ok(stats::ApiAnalytics::default());
            };
            if indices.len() != entries.len() {
                return Ok(stats::ApiAnalytics::default());
            }
            tokio::task::spawn_blocking(move || {
                stats::compute_api_analytics(indices.iter().map(|&i| &entries[i]))
            })
            .await
        }
    });

    use_effect(|| {
        let _ = document::eval(
            r#"document.documentElement.classList.add('dark');
               document.documentElement.style.colorScheme = 'dark';
               document.body && (document.body.style.background = '#0b0b0c');"#,
        );
    });

    // ApexCharts bar clicks → Events with a matching filter.
    use_effect(move || {
        let mut eval = document::eval(
            r#"
            if (!window.__serilogChartClickBound) {
              window.__serilogChartClickBound = true;
              document.addEventListener('serilog-chart-click', (e) => {
                try { dioxus.send(e.detail); } catch (_) {}
              });
            }
            dioxus.send({ ready: true });
            "#,
        );
        spawn(async move {
            loop {
                let Ok(detail) = eval.recv::<JsonValue>().await else {
                    break;
                };
                if detail.get("ready").and_then(|v| v.as_bool()) == Some(true) {
                    continue;
                }
                let kind = detail
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("search");
                let label = detail
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let series = detail
                    .get("series")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                // Execution-time labels may be truncated with "…" — strip so search still hits.
                let search_label = label
                    .trim_end_matches('…')
                    .trim_end_matches("...")
                    .trim();
                let next = match kind {
                    "level" | "timeline" if !series.is_empty() => LogFilters::for_level(series),
                    "level" | "timeline" if !label.is_empty()
                        && matches!(
                            label,
                            "Information" | "Warning" | "Error" | "Fatal" | "Debug" | "Verbose"
                        ) =>
                    {
                        LogFilters::for_level(label)
                    }
                    "path" if !label.is_empty() => LogFilters::for_path(label),
                    "source_context" if !label.is_empty() => {
                        LogFilters::for_source_context(label)
                    }
                    _ if !search_label.is_empty() => LogFilters::for_search(search_label),
                    _ => continue,
                };
                filters.set(next);
                event_open.set(false);
                view.set(AppView::Events);
            }
        });
    });

    let file_count = data().map(|d| d.files.len()).unwrap_or(0);
    let event_count = data().map(|d| d.entries.len()).unwrap_or(0);
    // Keep a count on Errors after the page is opened. Groups match the Errors page;
    // until that analysis finishes, count Error and Fatal events so the badge is not blank.
    let error_badge = analysis().map(|a| a.clusters.len()).unwrap_or_else(|| {
        data().as_ref().map(|app| {
            app.entries
                .iter()
                .filter(|e| matches!(e.level.as_str(), "Error" | "Fatal"))
                .count()
        }).unwrap_or(0)
    });
    let error_badge_title = if analysis().is_some() {
        "Error groups in the loaded logs"
    } else {
        "Error and Fatal events in the loaded logs"
    };
    let last_updated_label = last_updated()
        .map(|ts| format_last_updated(ts, tz_offset()))
        .unwrap_or_default();
    // The skipped-lines panel covers every page, so navigation also closes it.
    let mut go = move |next: AppView| {
        show_skipped.set(false);
        event_open.set(false);
        view.set(next);
    };

    rsx! {
        BundledAssets {}

        div { class: "app",
            aside { class: "sidebar",
                div { class: "brand",
                    div { class: "brand-mark", "SA" }
                    div { class: "brand-text",
                        span { class: "brand-title", "Serilog Analyzer" }
                        span { class: "brand-sub", "errors · slow calls · traces" }
                    }
                }
                nav { class: "nav-list", "aria-label": "Workspace",
                    NavItem { icon: "summary", label: "Summary", active: view() == AppView::Overview && !event_open(), on_click: move |_| go(AppView::Overview) }
                    NavItem { icon: "events", label: "Events", active: view() == AppView::Events && !event_open(), on_click: move |_| go(AppView::Events) }
                    NavItem {
                        icon: "detail",
                        label: "Event analysis",
                        active: event_open(),
                        disabled: selected_id().is_none(),
                        on_click: move |_| {
                            show_skipped.set(false);
                            event_open.set(true);
                        },
                    }
                    NavItem {
                        icon: "errors",
                        label: "Errors",
                        active: view() == AppView::Errors && !event_open(),
                        badge: error_badge,
                        badge_title: error_badge_title,
                        on_click: move |_| go(AppView::Errors),
                    }
                    NavItem {
                        icon: "investigate",
                        label: "Investigate",
                        active: view() == AppView::Investigate && !event_open(),
                        badge: analysis().map(|a| a.inv.reviewed(&investigate.marks.read()).findings.len()).unwrap_or(0),
                        badge_title: "Attack findings still under review",
                        on_click: move |_| go(AppView::Investigate),
                    }
                    NavItem { icon: "analytics", label: "Analytics", active: view() == AppView::Analytics && !event_open(), on_click: move |_| go(AppView::Analytics) }
                    NavItem { icon: "watch", label: "Watch", active: view() == AppView::Watch && !event_open(), on_click: move |_| go(AppView::Watch) }
                    NavItem { icon: "setup", label: "Setup", active: view() == AppView::Setup && !event_open(), on_click: move |_| go(AppView::Setup) }
                }
                div { class: "sidebar-keys",
                    span { kbd { "/" } "Search" }
                    span { kbd { "J" } kbd { "K" } "Move" }
                    span { kbd { "Enter" } "Open" }
                    span { kbd { "B" } "Bookmark" }
                }
                div { class: "sidebar-foot",
                    if event_count > 0 {
                        strong { "{format_count(event_count)} events" }
                        span { "from {file_count} source(s)" }
                    }
                    span { "Local only, nothing is uploaded" }
                }
            }

            div { class: "main-col",
                Toolbar {
                    loading: loading(),
                    status: status(),
                    last_updated: last_updated_label,
                    file_count,
                    page_title: view().title().to_string(),
                    has_presets: {
                        let _ = prefs_tick();
                        load_log_setup().has_enabled_sources()
                    },
                    preset_day: {
                        let _ = prefs_tick();
                        let today = chrono::Local::now().date_naive();
                        load_log_setup()
                            .selected_day(today)
                            .format("%Y-%m-%d")
                            .to_string()
                    },
                    on_preset_day: move |value: String| {
                        let today = chrono::Local::now().date_naive();
                        let Some(day) = chrono::NaiveDate::parse_from_str(&value, "%Y-%m-%d").ok() else {
                            return;
                        };
                        let mut setup = load_log_setup();
                        if setup.is_selected_day(day, today) {
                            return;
                        }
                        setup.set_selected_day(day, today);
                        save_log_setup(&setup);
                        prefs_tick.set(prefs_tick() + 1);
                        spawn(async move {
                            apply_setup_load(
                                &mut data,
                                &mut selected_id,
                                &mut status,
                                &mut loading,
                                &mut loaded_from_setup,
                                &mut folder_tail,
                                &mut fetched_trace,
                                &mut last_updated,
                            )
                            .await;
                        });
                    },
                    on_load_presets: move |_| {
                        spawn(async move {
                            apply_setup_load(
                                &mut data,
                                &mut selected_id,
                                &mut status,
                                &mut loading,
                                &mut loaded_from_setup,
                                &mut folder_tail,
                                &mut fetched_trace,
                                &mut last_updated,
                            )
                            .await;
                        });
                    },
                    on_open_files: move |_| {
                        let dir = last_dir();
                        spawn(async move {
                            loading.set(true);
                            status.set("Opening file dialog…".into());
                            let mut dialog = rfd::AsyncFileDialog::new()
                                .add_filter("Serilog JSON", &["json", "jsonl"])
                                .set_title("Open Serilog log file(s)");
                            if dir.exists() {
                                dialog = dialog.set_directory(&dir);
                            }
                            if let Some(handles) = dialog.pick_files().await {
                                let paths: Vec<PathBuf> = handles.iter().map(|h| h.path().to_path_buf()).collect();
                                if let Some(parent) = paths.first().and_then(|p| p.parent()) {
                                    last_dir.set(parent.to_path_buf());
                                }
                                loaded_from_setup.set(false);
                                folder_tail.set(None);
                                apply_load(paths, &mut data, &mut selected_id, &mut status, &mut loading, &mut fetched_trace, &mut last_updated).await;
                            } else {
                                loading.set(false);
                                status.set("Open cancelled.".into());
                            }
                        });
                    },
                    on_open_folder: move |_| {
                        let dir = last_dir();
                        spawn(async move {
                            loading.set(true);
                            status.set("Opening folder dialog…".into());
                            let mut dialog = rfd::AsyncFileDialog::new().set_title("Open folder of Serilog JSON logs");
                            if dir.exists() {
                                dialog = dialog.set_directory(&dir);
                            }
                            if let Some(handle) = dialog.pick_folder().await {
                                let path = handle.path().to_path_buf();
                                last_dir.set(path.clone());
                                loaded_from_setup.set(false);
                                loading.set(false);
                                pending_folder.set(Some(path));
                                status.set("Choose a period for this folder.".into());
                            } else {
                                loading.set(false);
                                status.set("Open cancelled.".into());
                            }
                        });
                    },
                    on_refresh: move |_| {
                        spawn(async move {
                            if loading() || tail_busy() {
                                return;
                            }
                            loading.set(true);
                            tail_busy.set(true);
                            run_live_refresh(
                                true,
                                loaded_from_setup(),
                                folder_tail(),
                                follow_tail(),
                                view(),
                                event_open(),
                                &mut data,
                                &mut status,
                                &mut selected_id,
                                &mut new_errors,
                                &mut last_error_count,
                                &mut follow_tick,
                                &mut last_updated,
                            )
                            .await;
                            tail_busy.set(false);
                            loading.set(false);
                        });
                    },
                    on_reload: move |_| {
                        if loaded_from_setup() {
                            spawn(async move {
                                apply_setup_load(
                                    &mut data,
                                    &mut selected_id,
                                    &mut status,
                                    &mut loading,
                                    &mut loaded_from_setup,
                                    &mut folder_tail,
                                    &mut fetched_trace,
                                    &mut last_updated,
                                )
                                .await;
                            });
                            return;
                        }
                        let Some(app) = data() else { return; };
                        let paths = if app.roots.is_empty() {
                            app.files.clone()
                        } else {
                            app.roots.clone()
                        };
                        if paths.is_empty() {
                            return;
                        }
                        spawn(async move {
                            loading.set(true);
                            apply_load(paths, &mut data, &mut selected_id, &mut status, &mut loading, &mut fetched_trace, &mut last_updated).await;
                        });
                    },
                    div { class: "btn-group", role: "group", "aria-label": "Live tail",
                        button {
                            class: if tail_paused() { "btn live-btn" } else { "btn live-btn live" },
                            title: if tail_paused() { "Live updates are paused. Click to resume" } else { "Checking for new events every 30s. Click to pause" },
                            "aria-pressed": if tail_paused() { "false" } else { "true" },
                            onclick: move |_| tail_paused.set(!tail_paused()),
                            span { class: "live-dot" }
                            if tail_paused() { "Paused" } else { "Live" }
                        }
                        button {
                            class: if follow_tail() { "btn is-on" } else { "btn" },
                            title: "Select and scroll to new events as they arrive",
                            "aria-pressed": if follow_tail() { "true" } else { "false" },
                            onclick: move |_| follow_tail.set(!follow_tail()),
                            "Follow"
                        }
                        button {
                            class: "btn",
                            title: "Jump to the latest event",
                            "aria-label": "Jump to the latest event",
                            onclick: move |_| {
                                if let Some(app) = data() {
                                    if let Some(last) = app.entries.last() {
                                        selected_id.set(Some(last.id));
                                    }
                                }
                                go(AppView::Events);
                                follow_tick.set(follow_tick().wrapping_add(1));
                            },
                            Icon { name: "latest" }
                        }
                    }
                    Menu { label: "Options", icon: "setup", title: "Timezone, redaction, skipped lines",
                        MenuStay {
                            label { class: "menu-field",
                                span { "Timezone" }
                                select {
                                    class: "select",
                                    value: "{tz_offset}",
                                    onchange: move |e| {
                                        if let Ok(v) = e.value().parse::<i32>() {
                                            tz_offset.set(v);
                                            let mut prefs = load_ui_prefs();
                                            prefs.tz_offset_minutes = v;
                                            save_ui_prefs(&prefs);
                                        }
                                    },
                                    option { value: "0", selected: tz_offset() == 0, "UTC" }
                                    option { value: "60", selected: tz_offset() == 60, "UTC+1" }
                                    option { value: "120", selected: tz_offset() == 120, "UTC+2" }
                                    option { value: "-300", selected: tz_offset() == -300, "UTC-5" }
                                }
                            }
                            label { class: "menu-field",
                                span { "Redact secrets" }
                                input {
                                    r#type: "checkbox",
                                    checked: redact(),
                                    onchange: move |e| {
                                        let next = e.checked();
                                        redact.set(next);
                                        let mut prefs = load_ui_prefs();
                                        prefs.redact_secrets = next;
                                        save_ui_prefs(&prefs);
                                    },
                                }
                            }
                            label {
                                class: "menu-field",
                                title: "Tells you about new high findings, new or returning errors and Watch rules while Live is on. Also when this window is minimised",
                                span { "Alerts" }
                                input {
                                    r#type: "checkbox",
                                    checked: alerts_enabled(),
                                    onchange: move |e| {
                                        let next = e.checked();
                                        alerts_enabled.set(next);
                                        if !next {
                                            alerts.write().clear();
                                        }
                                        let mut prefs = load_ui_prefs();
                                        prefs.alerts_enabled = next;
                                        save_ui_prefs(&prefs);
                                    },
                                }
                            }
                        }
                        button {
                            class: "menu-item",
                            onclick: move |_| show_skipped.set(true),
                            "Show skipped lines"
                        }
                    }
                    if redact() {
                        span { class: "stat-pill on", title: "Secrets are masked. Change this in Options", "Redacted" }
                    }
                }
                AlertBar {
                    alerts,
                    on_open: move |page| go(match page {
                        Page::Investigate => AppView::Investigate,
                        Page::Errors => AppView::Errors,
                        Page::Watch => AppView::Watch,
                    }),
                }

                div {
                    class: if view() == AppView::Events && data().is_some() {
                        "content content-events"
                    } else if view() == AppView::Analytics && data().is_some() {
                        "content content-analytics"
                    } else if view() == AppView::Watch && data().is_some() {
                        "content content-watch"
                    } else {
                        "content"
                    },
                    if let Some(folder) = pending_folder() {
                        FolderPeriodPicker {
                            folder,
                            on_cancel: move |_| {
                                pending_folder.set(None);
                                status.set("Folder open cancelled.".into());
                            },
                            on_load: move |(paths, setup): (Vec<PathBuf>, LogSetup)| {
                                let folder = pending_folder();
                                pending_folder.set(None);
                                if let Some(folder) = folder {
                                    folder_tail.set(Some((folder, setup)));
                                }
                                spawn(async move {
                                    loading.set(true);
                                    apply_load(paths, &mut data, &mut selected_id, &mut status, &mut loading, &mut fetched_trace, &mut last_updated).await;
                                });
                            },
                        }
                    } else if show_skipped() {
                        SkippedInspector {
                            samples: data().map(|d| d.skipped_samples.clone()).unwrap_or_default(),
                            on_close: move |_| show_skipped.set(false),
                        }
                    } else if view() == AppView::Setup {
                        SetupPage {
                            loading: loading(),
                            prefs_tick: prefs_tick(),
                            last_dir,
                            on_load: move |_| {
                                spawn(async move {
                                    apply_setup_load(
                                        &mut data,
                                        &mut selected_id,
                                        &mut status,
                                        &mut loading,
                                        &mut loaded_from_setup,
                                        &mut folder_tail,
                                        &mut fetched_trace,
                                        &mut last_updated,
                                    )
                                    .await;
                                });
                            },
                            on_status: move |msg: String| status.set(msg),
                            on_changed: move |_| prefs_tick.set(prefs_tick() + 1),
                        }
                    } else if let Some(app) = data() {
                        { rsx! {
                        if events_kept() || view() == AppView::Events {
                        div {
                            class: "events-keep",
                            hidden: view() != AppView::Events,
                            SerilogDataGridPanel {
                                entries: app.entries.clone(),
                                columns: app.grid_columns.clone(),
                                indices: current_event_indices(
                                    data(),
                                    filtered_source(),
                                    filtered_indices(),
                                ),
                                loaded_count: app.entries.len(),
                                selected_id: selected_id(),
                                filters: filters(),
                                redact: redact(),
                                saved_views: load_ui_prefs().saved_views,
                                follow_tick: follow_tick(),
                                on_filters: move |f| {
                                    filters.set(f);
                                },
                                on_select: move |id| {
                                    selected_id.set(Some(id));
                                    event_open.set(true);
                                },
                                on_open_trace: move |id| {
                                    selected_id.set(Some(id));
                                    event_open.set(true);
                                },
                                on_save_view: move |name: String| {
                                    let mut prefs = load_ui_prefs();
                                    let current = filters();
                                    prefs.saved_views.retain(|v| v.name != name);
                                    prefs.saved_views.push(SavedView {
                                        name,
                                        filters: SavedFilters {
                                            search: current.search,
                                            source_context: current.source_context,
                                            date_from: current.date_from,
                                            date_to: current.date_to,
                                            property_key: current.property_key,
                                            property_value: current.property_value,
                                            query: current.query,
                                            status_family: current.status_family,
                                            tod_from: current.tod_from,
                                            tod_to: current.tod_to,
                                            levels: current.levels.into_iter().collect(),
                                        },
                                    });
                                    save_ui_prefs(&prefs);
                                    prefs_tick.set(prefs_tick() + 1);
                                },
                                on_toggle_bookmark: move |id: usize| {
                                    if let Some(app) = data() {
                                        if let Some(entry) = app.entries.get(id) {
                                            let key = entry.bookmark_key();
                                            let mut prefs = load_ui_prefs();
                                            if let Some(pos) = prefs.bookmarks.iter().position(|k| k == &key) {
                                                prefs.bookmarks.remove(pos);
                                            } else {
                                                prefs.bookmarks.push(key);
                                            }
                                            save_ui_prefs(&prefs);
                                            prefs_tick.set(prefs_tick() + 1);
                                        }
                                    }
                                },
                                on_status: move |msg: String| {
                                    status.set(msg);
                                },
                            }
                        }
                        }
                        if view() != AppView::Events {
                        match view() {
                            AppView::Setup | AppView::Events => rsx! {},
                            AppView::Watch => rsx! {
                                WatchPage { entries: app.entries.clone() }
                            },
                            AppView::Errors => rsx! {
                                ErrorsPage {
                                    analysis: analysis(),
                                    known: known_errors,
                                    marks: investigate.marks,
                                    redact: redact(),
                                    tz: tz_offset(),
                                    on_open: move |id| open_found(AppView::Errors, id),
                                    on_investigate: move |_| {
                                        event_open.set(false);
                                        view.set(AppView::Investigate);
                                    },
                                    on_fixed: move |(fingerprint, fixed): (String, bool)| {
                                        let now = fixed.then(|| chrono::Utc::now().timestamp_millis());
                                        match crate::known_errors::set_fixed(&fingerprint, now) {
                                            Ok(()) => {
                                                known_errors.write().insert(fingerprint, crate::known_errors::Status { known: None, fixed_ms: now });
                                            }
                                            Err(e) => status.set(e),
                                        }
                                    },
                                    on_filter: move |f: LogFilters| {
                                        filters.set(f);
                                        event_open.set(false);
                                        view.set(AppView::Events);
                                    },
                                    on_export: move |clusters: Vec<crate::clusters::ErrorCluster>| {
                                        spawn(async move {
                                            if let Some(message) = export_clusters_csv(clusters, tz_offset()).await {
                                                status.set(message);
                                            }
                                        });
                                    },
                                }
                            },
                            AppView::Investigate => rsx! {
                                InvestigatePage {
                                    analysis: analysis(),
                                    busy: analysing(),
                                    state: investigate,
                                    files: app
                                        .files
                                        .iter()
                                        .filter_map(|f| f.file_name().and_then(|n| n.to_str()).map(str::to_string))
                                        .collect::<Vec<_>>(),
                                    redact: redact(),
                                    tz: tz_offset(),
                                    on_open: move |id| open_found(AppView::Investigate, id),
                                    on_filter: move |f: LogFilters| {
                                        filters.set(f);
                                        event_open.set(false);
                                        view.set(AppView::Events);
                                    },
                                    on_status: move |msg: String| status.set(msg),
                                }
                            },
                            AppView::Analytics => rsx! {
                                AnalyticsPage {
                                    analytics,
                                    on_filter: move |f: LogFilters| {
                                        filters.set(f);
                                        event_open.set(false);
                                        view.set(AppView::Events);
                                    },
                                }
                            },
                            AppView::Overview => {
                                let on_filter = move |f: LogFilters| {
                                    filters.set(f);
                                    event_open.set(false);
                                    view.set(AppView::Events);
                                };
                                let export_entries = app.entries.clone();
                                let export_files = app.files.clone();
                                let export_indices = all_indices();
                                let export_agg = aggregates();
                                let overview_agg = aggregates();
                                rsx! {
                                    div { class: "section-head summary-head",
                                        div {
                                            h2 { class: "section-title", "Events by level" }
                                            p { class: "section-sub", "Click any number to see those events" }
                                        }
                                        button {
                                            class: "btn",
                                            disabled: loading(),
                                            title: "Save a formatted PDF of this Summary",
                                            onclick: move |_| {
                                                let entries = export_entries.clone();
                                                let files = export_files.clone();
                                                let indices = export_indices.clone();
                                                let aggregates = (*export_agg).clone();
                                                spawn(async move {
                                                    status.set("Choose where to save the Summary PDF…".into());
                                                    let dialog = rfd::AsyncFileDialog::new()
                                                        .add_filter("PDF", &["pdf"])
                                                        .set_file_name(&default_summary_pdf_name())
                                                        .set_title("Export Summary PDF");
                                                    if let Some(handle) = dialog.save_file().await {
                                                        let path = handle.path().to_path_buf();
                                                        status.set("Writing Summary PDF…".into());
                                                        let result = tokio::task::spawn_blocking(move || {
                                                            let report = build_summary_export(
                                                                &entries,
                                                                &indices,
                                                                &files,
                                                                aggregates,
                                                            );
                                                            write_summary_pdf(&path, &report).map(|_| path)
                                                        })
                                                        .await;
                                                        match result {
                                                            Ok(Ok(saved)) => {
                                                                status.set(format!(
                                                                    "Summary PDF saved: {}",
                                                                    saved.display()
                                                                ));
                                                                let _ = webbrowser::open(&saved.display().to_string());
                                                            }
                                                            Ok(Err(err)) => status.set(err),
                                                            Err(err) => status.set(format!("PDF export failed: {err}")),
                                                        }
                                                    } else {
                                                        status.set("PDF export cancelled.".into());
                                                    }
                                                });
                                            },
                                            Icon { name: "download" }
                                            "Export PDF"
                                        }
                                    }
                                    Dashboard {
                                        aggregates: overview_agg.clone(),
                                        on_filter,
                                    }
                                    StatusAndCompare {
                                        aggregates: overview_agg.clone(),
                                        on_filter,
                                    }

                                    SummaryCallHeatmap {
                                        candles: overview_agg.call_candles.clone(),
                                        on_filter,
                                    }

                                    div { class: "section-head",
                                        h2 { class: "section-title", "Find the cause" }
                                        p { class: "section-sub", "Click a bar to open Events with that filter" }
                                    }
                                    Insights {
                                        aggregates: overview_agg.clone(),
                                        on_open: move |id| {
                                            selected_id.set(Some(id));
                                            event_open.set(true);
                                        },
                                        on_filter,
                                    }

                                    div { class: "section-head",
                                        h2 { class: "section-title", "Trends" }
                                        p { class: "section-sub", "Click a series or bar to open Events with that filter" }
                                    }
                                    Charts {
                                        aggregates: overview_agg.clone(),
                                        on_filter,
                                    }
                                }
                            }
                        }
                        }
                        } }
                    } else {
                        div { class: "card empty-hero",
                            h2 { "No logs loaded yet" }
                            p {
                                "Open files, save preset folders, or enable Blackbox MongoDB in Setup so the latest day loads automatically."
                            }
                            span { class: "empty-path", "Sample: {DEFAULT_DIR}" }
                            if {
                                let _ = prefs_tick();
                                load_log_setup().has_enabled_sources()
                            } {
                                button {
                                    class: "btn btn-primary",
                                    disabled: loading(),
                                    onclick: move |_| {
                                        spawn(async move {
                                            apply_setup_load(
                                                &mut data,
                                                &mut selected_id,
                                                &mut status,
                                                &mut loading,
                                                &mut loaded_from_setup,
                                                &mut folder_tail,
                                                &mut fetched_trace,
                                                &mut last_updated,
                                            )
                                            .await;
                                        });
                                    },
                                    "Load preset logs"
                                }
                            } else {
                                button {
                                    class: "btn btn-primary",
                                    onclick: move |_| {
                                        event_open.set(false);
                                        view.set(AppView::Setup);
                                    },
                                    "Open Setup"
                                }
                            }
                        }
                    }
                }
            }
            if event_open() {
                if let (Some(app), Some(id)) = (data(), selected_id()) {
                    Dialog {
                        open: true,
                        on_close: move |_| event_open.set(false),
                        DialogContent {
                            class: "dialog-event".to_string(),
                            DialogBody {
                                DialogHeader {
                                    DialogTitle { "Event analysis" }
                                    DialogDescription {
                                        "Selected event, related calls, and the request waterfall."
                                    }
                                }
                                EventDetailPage {
                                    entries: app.entries.clone(),
                                    corr_index: app.corr_index.clone(),
                                    event_id: id,
                                    filtered_indices: current_event_indices(
                                        data(),
                                        filtered_source(),
                                        filtered_indices(),
                                    ),
                                    search: filters().search,
                                    redact: redact(),
                                    on_close: move |_| event_open.set(false),
                                    on_open: move |id| {
                                        selected_id.set(Some(id));
                                        event_open.set(true);
                                    },
                                    on_filter: move |f: LogFilters| {
                                        filters.set(f);
                                        event_open.set(false);
                                        view.set(AppView::Events);
                                    },
                                    on_export_trace: {
                                        let entries = app.entries.clone();
                                        let corr_index = app.corr_index.clone();
                                        move |id| {
                                            let entries = entries.clone();
                                            let corr_index = corr_index.clone();
                                            spawn(async move {
                                                export_trace_csv(entries, corr_index, id).await;
                                            });
                                        }
                                    },
                                    on_export_pdf: {
                                        let entries = app.entries.clone();
                                        let corr_index = app.corr_index.clone();
                                        move |id| {
                                            let entries = entries.clone();
                                            let corr_index = corr_index.clone();
                                            spawn(async move {
                                                export_event_pdf(entries, corr_index, id, status).await;
                                            });
                                        }
                                    },
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn compute_overview_stats(
    entries: Arc<Vec<LogEntry>>,
    indices: Arc<Vec<usize>>,
    mut stats_key: Signal<Option<(usize, usize)>>,
    mut aggregates: Signal<Arc<Aggregates>>,
) {
    let key = (
        Arc::as_ptr(&entries) as usize,
        Arc::as_ptr(&indices) as usize,
    );
    if stats_key.peek().as_ref() == Some(&key) {
        return;
    }
    let entries_for_stats = entries;
    let stats_indices = indices;
    let computed = tokio::task::spawn_blocking(move || {
        let refs: Vec<&LogEntry> = stats_indices.iter().map(|&i| &entries_for_stats[i]).collect();
        compute(&refs)
    })
    .await
    .unwrap_or_default();
    stats_key.set(Some(key));
    aggregates.set(Arc::new(computed));
}

async fn apply_load(
    paths: Vec<PathBuf>,
    data: &mut Signal<Option<AppData>>,
    selected_id: &mut Signal<Option<usize>>,
    status: &mut Signal<String>,
    loading: &mut Signal<bool>,
    fetched_trace: &mut Signal<Option<String>>,
    last_updated: &mut Signal<Option<chrono::DateTime<chrono::Utc>>>,
) {
    status.set("Reading and parsing logs…".into());
    let roots = paths.clone();
    let previous = data().map(|app| IncrementalPrev {
        entries: app.entries.clone(),
        stamps: app.stamps.clone(),
    });
    let result = tokio::task::spawn_blocking(move || {
        load_paths_incremental(&paths, previous.as_ref())
    })
        .await
        .unwrap_or_else(|e| LoadResult {
            errors: vec![format!("Load task failed: {e}")],
            ..Default::default()
        });
    let msg = if result.errors.is_empty() {
        format!(
            "Loaded {} event(s) from {} file(s) ({}).",
            result.entries.len(),
            result.files.len(),
            skipped_note(result.skipped_lines, result.duplicates)
        )
    } else {
        format!(
            "Loaded {} event(s) from {} file(s); {} error(s): {}",
            result.entries.len(),
            result.files.len(),
            result.errors.len(),
            result.errors.join("; ")
        )
    };
    status.set(msg);
    selected_id.set(None);
    let corr_index = Arc::new(stats::build_corr_index(&result.entries));
    let grid_columns = Arc::new(crate::grid_view::discover_serilog_columns(&result.entries));
    data.set(Some(AppData {
        entries: Arc::new(result.entries),
        files: result.files,
        stamps: result.stamps,
        skipped_lines: result.skipped_lines,
        roots,
        corr_index,
        grid_columns,
        skipped_samples: result.skipped_samples,
        include_mongo: false,
        load_id: new_load_id(),
    }));
    fetched_trace.set(None);
    last_updated.set(Some(chrono::Utc::now()));
    loading.set(false);
}

/// Indices that belong to the events currently on screen. A reload can replace
/// the buffer before the filter task writes a matching index list.
fn current_event_indices(
    data: Option<AppData>,
    source: Option<Arc<Vec<LogEntry>>>,
    indices: Arc<Vec<usize>>,
) -> Arc<Vec<usize>> {
    let Some(app) = data else {
        return Arc::new(Vec::new());
    };
    match source {
        Some(src) if Arc::ptr_eq(&app.entries, &src) => {
            crate::grid_view::indices_in_range(app.entries.len(), indices)
        }
        _ => Arc::new((0..app.entries.len()).collect()),
    }
}

fn skipped_note(lines: usize, duplicates: usize) -> String {
    let mut note = format!("{lines} skipped line(s)");
    if duplicates > 0 {
        note.push_str(&format!(", {duplicates} copied event(s) counted once"));
    }
    note
}

struct TailOutcome {
    grew: bool,
}

async fn run_live_refresh(
    announce: bool,
    loaded_from_setup: bool,
    folder_tail: Option<(PathBuf, LogSetup)>,
    follow_tail: bool,
    view: AppView,
    event_open: bool,
    data: &mut Signal<Option<AppData>>,
    status: &mut Signal<String>,
    selected_id: &mut Signal<Option<usize>>,
    new_errors: &mut Signal<usize>,
    last_error_count: &mut Signal<usize>,
    follow_tick: &mut Signal<u32>,
    last_updated: &mut Signal<Option<chrono::DateTime<chrono::Utc>>>,
) {
    let Some(app) = data() else { return };
    let paths = resolve_tail_paths(&app, loaded_from_setup, folder_tail);
    if paths.is_empty() && !app.include_mongo {
        if announce {
            status.set("Nothing to refresh.".into());
        }
        return;
    }
    if announce {
        status.set("Refreshing…".into());
    }
    let selected_key = selected_id().and_then(|id| {
        data()
            .as_ref()
            .and_then(|app| app.entries.get(id).map(|entry| entry.bookmark_key()))
    });
    let outcome = apply_tail_refresh(
        paths,
        data,
        status,
        new_errors,
        last_error_count,
        last_updated,
    )
    .await;
    if outcome.grew && follow_tail && !event_open {
        if let Some(app) = data() {
            if let Some(last) = app.entries.last() {
                selected_id.set(Some(last.id));
            }
        }
        follow_tick.set(follow_tick().wrapping_add(1));
        if view == AppView::Events {
            status.set("Following new events.".into());
        }
    } else {
        if let (Some(key), Some(app)) = (selected_key, data()) {
            if let Some(id) = app.entries.iter().position(|entry| entry.bookmark_key() == key) {
                selected_id.set(Some(id));
            }
        }
        if announce && !outcome.grew {
            status.set("No new events.".into());
        }
    }
}

fn resolve_tail_paths(
    app: &AppData,
    loaded_from_setup: bool,
    folder_tail: Option<(PathBuf, LogSetup)>,
) -> Vec<PathBuf> {
    if loaded_from_setup {
        return resolve_log_setup(&load_log_setup()).files;
    }
    if let Some((folder, setup)) = folder_tail {
        let source = crate::prefs::LogSource {
            id: "folder".into(),
            name: "folder".into(),
            path: folder.display().to_string(),
            enabled: true,
        };
        return preview_source(&source, &setup, chrono::Local::now().date_naive()).files;
    }
    expand_loaded_files(&app.files)
        .into_iter()
        .filter(|path| !is_mongo_path(path))
        .collect()
}

async fn apply_tail_refresh(
    paths: Vec<PathBuf>,
    data: &mut Signal<Option<AppData>>,
    status: &mut Signal<String>,
    new_errors: &mut Signal<usize>,
    last_error_count: &mut Signal<usize>,
    last_updated: &mut Signal<Option<chrono::DateTime<chrono::Utc>>>,
) -> TailOutcome {
    let Some(app) = data() else {
        return TailOutcome { grew: false };
    };
    let roots = app.roots.clone();
    let before = app.entries.len();
    let include_mongo = app.include_mongo;
    let stamps = app.stamps.clone();
    let existing = app.entries.clone();
    let paths: Vec<PathBuf> = paths
        .into_iter()
        .filter(|path| !is_mongo_path(path))
        .collect();
    let files_changed = if paths.is_empty() {
        false
    } else {
        let paths_for_check = paths.clone();
        let stamps_for_check = stamps.clone();
        tokio::task::spawn_blocking(move || {
            !loaded_sources_unchanged(&paths_for_check, &stamps_for_check)
        })
        .await
        .unwrap_or(true)
    };

    let mut mongo_ok = true;
    let mut mongo_new = Vec::new();
    let mut mongo_sources = Vec::new();
    if include_mongo {
        let setup = load_log_setup();
        let tz = load_ui_prefs().tz_offset_minutes;
        let mongo = tokio::task::spawn_blocking(move || {
            let mut mongo = tail_blackbox(&setup, tz, &existing);
            let known_ids: std::collections::HashSet<String> = existing
                .iter()
                .filter(|e| is_mongo_entry(e))
                .filter_map(mongo_document_id)
                .collect();
            mongo.entries.retain(|entry| {
                mongo_document_id(entry)
                    .map(|id| !known_ids.contains(&id))
                    .unwrap_or(true)
            });
            mongo
        })
            .await
            .unwrap_or_else(|e| crate::mongo::MongoLoadResult {
                errors: vec![format!("MongoDB tail task failed: {e}")],
                ..Default::default()
            });
        mongo_ok = mongo.errors.is_empty() || !mongo.entries.is_empty();
        mongo_new = mongo.entries;
        mongo_sources = mongo.sources;
    }

    if !files_changed && mongo_new.is_empty() {
        return TailOutcome { grew: false };
    }

    let Some(app) = data() else {
        return TailOutcome { grew: false };
    };
    let previous = IncrementalPrev {
        entries: app.entries.clone(),
        stamps: app.stamps.clone(),
    };
    let mongo_files: Vec<PathBuf> = app
        .files
        .iter()
        .filter(|p| is_mongo_path(p))
        .cloned()
        .collect();
    let mut result = if !files_changed {
        LoadResult {
            entries: app
                .entries
                .iter()
                .filter(|e| !is_mongo_entry(e))
                .cloned()
                .collect(),
            files: app
                .files
                .iter()
                .filter(|p| !is_mongo_path(p))
                .cloned()
                .collect(),
            skipped_lines: app.skipped_lines,
            skipped_samples: app.skipped_samples.clone(),
            errors: Vec::new(),
            duplicates: app.stamps.iter().map(|s| s.duplicates).sum(),
            stamps: app.stamps.clone(),
        }
    } else {
        tokio::task::spawn_blocking(move || load_paths_incremental(&paths, Some(&previous)))
            .await
            .unwrap_or_default()
    };
    let mut mongo_added = 0usize;
    if include_mongo {
        let mut merged_mongo: Vec<LogEntry> = app
            .entries
            .iter()
            .filter(|e| is_mongo_entry(e))
            .cloned()
            .collect();
        if !mongo_new.is_empty() {
            mongo_added = append_missing_trace_events(&mut merged_mongo, mongo_new);
            for path in mongo_sources {
                if !result.files.iter().any(|p| p == &path) {
                    result.files.push(path);
                }
            }
        }
        result.entries = merge_entries(result.entries, merged_mongo);
        for path in mongo_files {
            if !result.files.iter().any(|p| p == &path) {
                result.files.push(path);
            }
        }
    }
    let mut next_files = result.files.clone();
    let mut prev_files = app.files.clone();
    next_files.sort();
    prev_files.sort();
    let stamps_changed = result.stamps != app.stamps;
    if result.entries.len() == before && next_files == prev_files && mongo_added == 0 && !stamps_changed
    {
        return TailOutcome { grew: false };
    }
    if mongo_ok {
        last_updated.set(Some(chrono::Utc::now()));
    }
    let before_errors = app
        .entries
        .iter()
        .filter(|e| matches!(e.level.as_str(), "Error" | "Fatal"))
        .count();
    let after_errors = result
        .entries
        .iter()
        .filter(|e| matches!(e.level.as_str(), "Error" | "Fatal"))
        .count();
    if after_errors > before_errors {
        new_errors.with_mut(|n| *n += after_errors - before_errors);
        status.set(format!(
            "Tail: {} new error(s), {} event(s) loaded.",
            after_errors - before_errors,
            result.entries.len()
        ));
    }
    last_error_count.set(after_errors);
    let corr_index = Arc::new(stats::build_corr_index(&result.entries));
    let grid_columns = Arc::new(crate::grid_view::merge_serilog_columns(
        &app.grid_columns,
        &result.entries,
    ));
    let grew = result.entries.len() > before || next_files != prev_files;
    if mongo_added > 0 && after_errors <= before_errors {
        status.set(format!(
            "Blackbox data changed: {} new event(s), {} loaded.",
            mongo_added,
            result.entries.len()
        ));
    } else if grew && after_errors <= before_errors {
        status.set(format!(
            "Loaded {} event(s) from {} source(s) ({}).",
            result.entries.len(),
            result.files.len(),
            skipped_note(result.skipped_lines, result.duplicates)
        ));
    }
    data.set(Some(AppData {
        entries: Arc::new(result.entries),
        files: result.files,
        stamps: result.stamps,
        skipped_lines: result.skipped_lines,
        roots,
        corr_index,
        grid_columns,
        skipped_samples: result.skipped_samples,
        include_mongo,
        load_id: app.load_id,
    }));
    TailOutcome { grew }
}

fn format_last_updated(ts: chrono::DateTime<chrono::Utc>, tz_offset_minutes: i32) -> String {
    let offset = chrono::FixedOffset::east_opt(tz_offset_minutes * 60)
        .unwrap_or(chrono::FixedOffset::east_opt(0).unwrap());
    ts.with_timezone(&offset)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

fn maybe_redact(value: &str) -> String {
    if load_ui_prefs().redact_secrets {
        crate::redact::redact_text(value)
    } else {
        value.to_string()
    }
}

async fn export_clusters_csv(clusters: Vec<crate::clusters::ErrorCluster>, tz: i32) -> Option<String> {
    let dialog = rfd::AsyncFileDialog::new()
        .add_filter("CSV", &["csv"])
        .set_file_name("error-groups.csv");
    let handle = dialog.save_file().await?;
    let mut out = String::from("requests,events,trend,exception,message,frame,endpoints,affected,first,last,sql\n");
    for c in clusters {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            c.count,
            c.events,
            c.trend.label(),
            csv(&maybe_redact(&c.exception_type)),
            csv(&maybe_redact(&c.message)),
            csv(&c.frame),
            csv(&c.endpoints.iter().map(|(e, _)| e.as_str()).collect::<Vec<_>>().join("; ")),
            c.affected,
            csv(&crate::format::clock(c.first_ms, tz, true)),
            csv(&crate::format::clock(c.last_ms, tz, true)),
            c.sql
        ));
    }
    Some(match std::fs::write(handle.path(), out) {
        Ok(()) => format!("Saved {}", handle.path().display()),
        Err(e) => format!("Could not save the export: {e}"),
    })
}

async fn export_event_pdf(
    entries: Arc<Vec<LogEntry>>,
    corr_index: Arc<std::collections::HashMap<String, Vec<usize>>>,
    event_id: usize,
    mut status: Signal<String>,
) {
    let redact = load_ui_prefs().redact_secrets;
    let Some(report) = build_event_report(&entries, &corr_index, event_id, redact) else {
        status.set("Could not build the Event analysis PDF.".into());
        return;
    };
    status.set("Choose where to save the Event analysis PDF…".into());
    let dialog = rfd::AsyncFileDialog::new()
        .add_filter("PDF", &["pdf"])
        .set_file_name(&default_event_pdf_name(&report))
        .set_title("Export Event analysis PDF");
    let Some(handle) = dialog.save_file().await else {
        status.set("PDF export cancelled.".into());
        return;
    };
    let path = handle.path().to_path_buf();
    status.set("Writing Event analysis PDF…".into());
    let result = tokio::task::spawn_blocking(move || write_event_pdf(&path, &report).map(|_| path)).await;
    match result {
        Ok(Ok(saved)) => {
            status.set(format!("Event analysis PDF saved: {}", saved.display()));
            let _ = webbrowser::open(&saved.display().to_string());
        }
        Ok(Err(err)) => status.set(err),
        Err(err) => status.set(format!("PDF export failed: {err}")),
    }
}

async fn export_trace_csv(
    entries: Arc<Vec<LogEntry>>,
    corr_index: Arc<std::collections::HashMap<String, Vec<usize>>>,
    event_id: usize,
) {
    let Some(entry) = entries.get(event_id) else { return };
    let idxs = stats::related_indices_with_index(&entries, entry, Some(&corr_index));
    let dialog = rfd::AsyncFileDialog::new()
        .add_filter("CSV", &["csv"])
        .set_file_name("trace.csv");
    let Some(handle) = dialog.save_file().await else { return };
    let mut out = String::from("time,level,message,elapsed,path\n");
    for i in idxs {
        let e = &entries[i];
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            csv(&e.timestamp_display()),
            e.level.as_str(),
            csv(&maybe_redact(&e.message)),
            e.elapsed_ms().map(|v| v.to_string()).unwrap_or_default(),
            csv(&maybe_redact(e.request_path_base().unwrap_or("")))
        ));
    }
    let _ = std::fs::write(handle.path(), out);
}

fn csv(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[component]
fn FolderPeriodPicker(
    folder: PathBuf,
    on_cancel: EventHandler<()>,
    on_load: EventHandler<(Vec<PathBuf>, LogSetup)>,
) -> Element {
    let mut setup = use_signal(|| {
        let mut setup = load_log_setup();
        setup.period = crate::prefs::LoadPeriod::All;
        setup
    });
    let today = chrono::Local::now().date_naive();
    let period = setup().period;
    let date_value = setup()
        .load_date
        .clone()
        .unwrap_or_else(|| today.format("%Y-%m-%d").to_string());
    let last_n = setup().last_n_days_clamped();
    rsx! {
        div { class: "card folder-period",
            h2 { class: "section-title", "Which days should be loaded?" }
            p { class: "setup-path", "{folder.display()}" }
            select {
                class: "select",
                value: "{period.as_str()}",
                onchange: move |e| {
                    setup.with_mut(|s| {
                        s.period = crate::prefs::LoadPeriod::parse(&e.value());
                        if s.period == crate::prefs::LoadPeriod::Date && s.load_date.is_none() {
                            s.load_date = Some(today.format("%Y-%m-%d").to_string());
                        }
                    });
                },
                option { value: "all", "All days" }
                option { value: "latest_day", "Latest day" }
                option { value: "today", "Today" }
                option { value: "yesterday", "Yesterday" }
                option { value: "date", "Pick a date" }
                option { value: "last_days", "Last N days" }
            }
            if period == crate::prefs::LoadPeriod::Date {
                input {
                    class: "input",
                    r#type: "date",
                    value: "{date_value}",
                    onchange: move |e| setup.with_mut(|s| s.load_date = Some(e.value())),
                }
            }
            if period == crate::prefs::LoadPeriod::LastDays {
                input {
                    class: "input",
                    r#type: "number",
                    min: "1",
                    max: "31",
                    value: "{last_n}",
                    onchange: move |e| {
                        if let Ok(n) = e.value().parse::<u32>() {
                            setup.with_mut(|s| s.last_n_days = n.clamp(1, 31));
                        }
                    },
                }
            }
            button {
                class: "btn btn-primary",
                onclick: move |_| {
                    let source = crate::prefs::LogSource {
                        id: "folder".into(),
                        name: "folder".into(),
                        path: folder.display().to_string(),
                        enabled: true,
                    };
                    let snapshot = setup();
                    let preview = preview_source(&source, &snapshot, chrono::Local::now().date_naive());
                    on_load.call((preview.files, snapshot));
                },
                "Load"
            }
            button { class: "btn", onclick: move |_| on_cancel.call(()), "Cancel" }
        }
    }
}

#[component]
fn SkippedInspector(
    samples: Vec<crate::parse::SkippedLine>,
    on_close: EventHandler<()>,
) -> Element {
    rsx! {
        div { class: "card",
            div { class: "section-head",
                h2 { class: "section-title", "Skipped lines" }
                button { class: "btn", onclick: move |_| on_close.call(()), "Close" }
            }
            if samples.is_empty() {
                p { class: "muted", "Every line in this load was read, or no samples were kept." }
            } else {
                ul { class: "skipped-list",
                    for sample in samples {
                        li {
                            strong { "{sample.source_file}" }
                            pre { "{sample.text}" }
                        }
                    }
                }
            }
        }
    }
}

async fn apply_setup_load(
    data: &mut Signal<Option<AppData>>,
    selected_id: &mut Signal<Option<usize>>,
    status: &mut Signal<String>,
    loading: &mut Signal<bool>,
    loaded_from_setup: &mut Signal<bool>,
    folder_tail: &mut Signal<Option<(PathBuf, LogSetup)>>,
    fetched_trace: &mut Signal<Option<String>>,
    last_updated: &mut Signal<Option<chrono::DateTime<chrono::Utc>>>,
) {
    loading.set(true);
    status.set("Finding preset logs…".into());
    let setup = load_log_setup();
    let setup_for_files = setup.clone();
    let resolved = tokio::task::spawn_blocking(move || resolve_log_setup(&setup_for_files))
        .await
        .unwrap_or_else(|e| crate::sources::ResolvedLoad {
            errors: vec![format!("Preset scan failed: {e}")],
            summary: "Preset scan failed.".into(),
            ..Default::default()
        });
    let mongo_enabled = setup.mongo.enabled;
    if resolved.files.is_empty() && !mongo_enabled {
        data.set(None);
        selected_id.set(None);
        loaded_from_setup.set(false);
        folder_tail.set(None);
        fetched_trace.set(None);
        last_updated.set(None);
        loading.set(false);
        status.set(if resolved.summary.is_empty() {
            "No preset logs loaded.".into()
        } else {
            resolved.summary
        });
        return;
    }
    loaded_from_setup.set(true);
    folder_tail.set(None);
    status.set(format!("Loading {}…", resolved.summary));

    let paths = resolved.files.clone();
    let previous = data().map(|app| IncrementalPrev {
        entries: app.entries.clone(),
        stamps: app.stamps.clone(),
    });
    let tz = load_ui_prefs().tz_offset_minutes;
    let setup_for_mongo = setup.clone();
    let mut result = if paths.is_empty() {
        LoadResult::default()
    } else {
        tokio::task::spawn_blocking(move || load_paths_incremental(&paths, previous.as_ref()))
            .await
            .unwrap_or_else(|e| LoadResult {
                errors: vec![format!("Load task failed: {e}")],
                ..Default::default()
            })
    };

    if mongo_enabled {
        status.set("Reading BlackboxLogs from MongoDB…".into());
        let mongo = tokio::task::spawn_blocking(move || load_blackbox(&setup_for_mongo, tz))
            .await
            .unwrap_or_else(|e| crate::mongo::MongoLoadResult {
                errors: vec![format!("MongoDB load task failed: {e}")],
                ..Default::default()
            });
        result.entries = merge_entries(result.entries, mongo.entries);
        result.files.extend(mongo.sources);
        result.errors.extend(mongo.errors);
        if !mongo.summary.is_empty() {
            if resolved.summary.is_empty() || resolved.files.is_empty() {
                status.set(mongo.summary.clone());
            }
        }
    }

    result.errors.extend(resolved.errors);
    let file_count = result.files.len();
    let msg = if result.errors.is_empty() {
        format!(
            "Loaded {} event(s) from {} source(s) ({}).",
            result.entries.len(),
            file_count,
            skipped_note(result.skipped_lines, result.duplicates)
        )
    } else {
        format!(
            "Loaded {} event(s) from {} source(s); {} error(s): {}",
            result.entries.len(),
            file_count,
            result.errors.len(),
            result.errors.join("; ")
        )
    };
    status.set(msg);
    selected_id.set(None);
    fetched_trace.set(None);
    let corr_index = Arc::new(stats::build_corr_index(&result.entries));
    let grid_columns = Arc::new(crate::grid_view::discover_serilog_columns(&result.entries));
    data.set(Some(AppData {
        entries: Arc::new(result.entries),
        files: result.files,
        stamps: result.stamps,
        skipped_lines: result.skipped_lines,
        roots: resolved.files,
        corr_index,
        grid_columns,
        skipped_samples: result.skipped_samples,
        include_mongo: mongo_enabled,
        load_id: new_load_id(),
    }));
    last_updated.set(Some(chrono::Utc::now()));
    loading.set(false);
}

#[component]
fn Toolbar(
    loading: bool,
    status: String,
    last_updated: String,
    file_count: usize,
    page_title: String,
    has_presets: bool,
    preset_day: String,
    on_preset_day: EventHandler<String>,
    on_open_files: EventHandler<()>,
    on_open_folder: EventHandler<()>,
    on_load_presets: EventHandler<()>,
    on_reload: EventHandler<()>,
    on_refresh: EventHandler<()>,
    children: Element,
) -> Element {
    let today = chrono::Local::now().date_naive();
    let selected_day = chrono::NaiveDate::parse_from_str(&preset_day, "%Y-%m-%d").unwrap_or(today);
    let next_disabled = selected_day >= today;
    rsx! {
        header { class: if loading { "topbar loading" } else { "topbar" },
            div { class: "page-heading",
                h1 { class: "page-title", "{page_title}" }
                p { class: "page-desc", role: "status", title: "{status}",
                    span { class: "page-status", "{status}" }
                    if !last_updated.is_empty() {
                        span { class: "last-updated", "Updated {last_updated}" }
                    }
                }
            }
            if has_presets {
                PresetDayPicker {
                    date_value: preset_day.clone(),
                    disabled: loading,
                    next_disabled,
                    on_prev: move |_| {
                        let day = selected_day.pred_opt().unwrap_or(selected_day);
                        on_preset_day.call(day.format("%Y-%m-%d").to_string());
                    },
                    on_next: move |_| {
                        let day = selected_day.succ_opt().unwrap_or(selected_day);
                        if day > today {
                            return;
                        }
                        on_preset_day.call(day.format("%Y-%m-%d").to_string());
                    },
                    on_date: move |value: String| on_preset_day.call(value),
                }
            }
            {children}
            button {
                class: "btn",
                disabled: loading || file_count == 0,
                title: "Check files and BlackboxLogs for new events now",
                onclick: move |_| on_refresh.call(()),
                Icon { name: "refresh" }
                "Refresh"
            }
            Menu { label: "Open logs", icon: "folder", disabled: loading,
                button {
                    class: "menu-item",
                    disabled: !has_presets,
                    onclick: move |_| on_load_presets.call(()),
                    strong { "Load presets" }
                    span { "Folders and MongoDB saved in Setup" }
                }
                button { class: "menu-item", onclick: move |_| on_open_files.call(()),
                    strong { "Open files…" }
                    span { "Pick .json or .jsonl logs" }
                }
                button { class: "menu-item", onclick: move |_| on_open_folder.call(()),
                    strong { "Open folder…" }
                    span { "Load all days, or pick a period" }
                }
                button {
                    class: "menu-item",
                    disabled: file_count == 0,
                    onclick: move |_| on_reload.call(()),
                    strong { "Reload from source" }
                    span { "Read the current logs again" }
                }
            }
        }
    }
}

#[component]
fn NavItem(
    icon: &'static str,
    label: &'static str,
    active: bool,
    #[props(default)] disabled: bool,
    #[props(default)] badge: usize,
    #[props(default = "Error groups in the loaded logs")] badge_title: &'static str,
    on_click: EventHandler<()>,
) -> Element {
    rsx! {
        button {
            class: if active { "nav-item active" } else { "nav-item" },
            title: "{label}",
            disabled,
            "aria-current": if active { "page" } else { "false" },
            onclick: move |_| on_click.call(()),
            Icon { name: icon }
            span { class: "nav-text", "{label}" }
            if badge > 0 {
                span { class: "nav-badge", title: "{badge_title}", "{format_count(badge)}" }
            }
        }
    }
}

/// Map error-rate % onto CVSS-style severity bands (None → Critical).
fn rate_severity(pct: f64) -> (&'static str, &'static str) {
    if pct <= 0.0 {
        ("sev-none", "None")
    } else if pct < 40.0 {
        ("sev-low", "Low")
    } else if pct < 70.0 {
        ("sev-medium", "Medium")
    } else if pct < 90.0 {
        ("sev-high", "High")
    } else {
        ("sev-critical", "Critical")
    }
}

#[component]
fn StatusAndCompare(
    aggregates: Arc<Aggregates>,
    on_filter: EventHandler<LogFilters>,
) -> Element {
    let status = aggregates.status.clone();
    let cmp = aggregates.day_compare.clone();
    let has_yesterday = cmp.yesterday_events > 0;
    rsx! {
        div { class: "summary-split",
        div { class: "kpi-row kpi-status",
            KpiCard {
                label: "2xx success".to_string(),
                value: format_count(status.s2xx),
                class_name: "success".to_string(),
                title: "Filter Events to 2xx".to_string(),
                on_click: move |_| {
                    let mut f = LogFilters::default();
                    f.status_family = "2xx".into();
                    on_filter.call(f);
                },
            }
            KpiCard {
                label: "4xx client errors".to_string(),
                value: format_count(status.s4xx),
                class_name: "warning".to_string(),
                title: "Filter Events to 4xx".to_string(),
                on_click: move |_| {
                    let mut f = LogFilters::default();
                    f.status_family = "4xx".into();
                    on_filter.call(f);
                },
            }
            KpiCard {
                label: "5xx server errors".to_string(),
                value: format_count(status.s5xx),
                class_name: "error".to_string(),
                title: "Filter Events to 5xx".to_string(),
                on_click: move |_| {
                    let mut f = LogFilters::default();
                    f.status_family = "5xx".into();
                    on_filter.call(f);
                },
            }
            KpiCard {
                label: "Failed calls".to_string(),
                value: format_count(status.failed),
                class_name: "fatal".to_string(),
                title: "Filter Events to failed calls".to_string(),
                on_click: move |_| {
                    let mut f = LogFilters::default();
                    f.status_family = "failed".into();
                    on_filter.call(f);
                },
            }
        }
        div { class: "card compare-card",
            h3 { class: "chart-title", "Today vs yesterday" }
            table { class: "compare-table",
                thead {
                    tr {
                        th { "" }
                        th { title: "{cmp.today_label}", "Today" }
                        th { title: "{cmp.yesterday_label}", "Yesterday" }
                        th { "Change" }
                    }
                }
                tbody {
                    tr {
                        th { "Events" }
                        td { "{format_count(cmp.today_events)}" }
                        td { "{format_count(cmp.yesterday_events)}" }
                        td { class: "muted",
                            "{percent_change(cmp.today_events as f64, cmp.yesterday_events as f64)}"
                        }
                    }
                    tr {
                        th { "Error rate" }
                        td { "{cmp.today_error_rate:.1}%" }
                        td { "{cmp.yesterday_error_rate:.1}%" }
                        td { class: change_class(cmp.today_error_rate, cmp.yesterday_error_rate, has_yesterday),
                            if has_yesterday {
                                "{cmp.today_error_rate - cmp.yesterday_error_rate:+.1} pts"
                            } else {
                                "—"
                            }
                        }
                    }
                    tr {
                        th { "p95 latency" }
                        td { "{cmp.today_p95_ms:.0} ms" }
                        td { "{cmp.yesterday_p95_ms:.0} ms" }
                        td { class: change_class(cmp.today_p95_ms, cmp.yesterday_p95_ms, has_yesterday),
                            "{percent_change(cmp.today_p95_ms, cmp.yesterday_p95_ms)}"
                        }
                    }
                    tr {
                        th { "Top failing" }
                        td { colspan: "3", class: "compare-path", title: "Today: {cmp.today_top_failing} · Yesterday: {cmp.yesterday_top_failing}",
                            "{cmp.today_top_failing}"
                        }
                    }
                }
            }
        }
        }
    }
}

/// Signed change against a baseline, or a dash when there is no baseline.
fn percent_change(now: f64, before: f64) -> String {
    if before <= 0.0 {
        "—".into()
    } else {
        format!("{:+.0}%", (now - before) / before * 100.0)
    }
}

/// For metrics where higher is worse. Ignores changes too small to display.
fn change_class(now: f64, before: f64, has_baseline: bool) -> &'static str {
    if !has_baseline || (now - before).abs() < 0.05 {
        "muted"
    } else if now > before {
        "change-worse"
    } else {
        "change-better"
    }
}

#[component]
fn SummaryCallHeatmap(
    candles: Vec<crate::stats::LatencyCandle>,
    on_filter: EventHandler<LogFilters>,
) -> Element {
    rsx! {
        div { class: "card summary-heatmap-card",
            div { class: "chart-card-header",
                h3 { class: "chart-title", "All calls" }
                p { class: "chart-desc", "HTTP calls per 15 minutes across the loaded logs · click a cell to open Events · red marks failed calls" }
            }
            if candles.is_empty() {
                div { class: "muted summary-heatmap-empty", "No HTTP calls with timestamps in the loaded logs." }
            } else {
                CallHeatmapChart {
                    candles,
                    on_select: move |start_ms| {
                        on_filter.call(LogFilters::for_heatmap_cell(start_ms, None));
                    },
                }
            }
        }
    }
}

#[component]
fn Dashboard(aggregates: Arc<Aggregates>, on_filter: EventHandler<LogFilters>) -> Element {
    let l = &aggregates.levels;
    let rate = l.error_rate_pct();
    let (sev_css, sev_label) = rate_severity(rate);
    let total = l.total;
    let share = move |n: usize| {
        if total == 0 || n == 0 {
            String::new()
        } else {
            format!("{:.1}% of events", n as f64 / total as f64 * 100.0)
        }
    };
    rsx! {
        div { class: "kpi-row",
            KpiCard {
                label: "Total".to_string(),
                value: format_count(l.total),
                class_name: "".to_string(),
                title: "Open all events".to_string(),
                on_click: move |_| on_filter.call(LogFilters::default()),
            }
            KpiCard {
                label: "Information".to_string(),
                value: format_count(l.information),
                hint: share(l.information),
                class_name: "info".to_string(),
                title: "Filter Events to Information".to_string(),
                on_click: move |_| on_filter.call(LogFilters::for_level("Information")),
            }
            KpiCard {
                label: "Warning".to_string(),
                value: format_count(l.warning),
                hint: share(l.warning),
                class_name: "warning".to_string(),
                title: "Filter Events to Warning".to_string(),
                on_click: move |_| on_filter.call(LogFilters::for_level("Warning")),
            }
            KpiCard {
                label: "Error".to_string(),
                value: format_count(l.error),
                hint: share(l.error),
                class_name: "error".to_string(),
                title: "Filter Events to Error".to_string(),
                on_click: move |_| on_filter.call(LogFilters::for_level("Error")),
            }
            KpiCard {
                label: "Fatal".to_string(),
                value: format_count(l.fatal),
                hint: share(l.fatal),
                class_name: "fatal".to_string(),
                title: "Filter Events to Fatal".to_string(),
                on_click: move |_| on_filter.call(LogFilters::for_level("Fatal")),
            }
            SeverityCard {
                score: format!("{rate:.1}%"),
                label: sev_label.to_string(),
                class_name: sev_css.to_string(),
                on_click: move |_| on_filter.call(LogFilters::for_levels(&["Error", "Fatal"])),
            }
        }
    }
}

#[component]
fn KpiCard(
    label: String,
    value: String,
    class_name: String,
    title: String,
    #[props(default)] hint: String,
    on_click: EventHandler<()>,
) -> Element {
    let card_class = if class_name.is_empty() {
        "card kpi-card kpi-clickable".to_string()
    } else {
        format!("card kpi-card kpi-clickable {class_name}")
    };
    let value_class = if class_name.is_empty() {
        "card-value".to_string()
    } else {
        format!("card-value {class_name}")
    };
    rsx! {
        button {
            class: "{card_class}",
            title: "{title}",
            onclick: move |_| on_click.call(()),
            div { class: "card-label", "{label}" }
            div { class: "{value_class}", "{value}" }
            if !hint.is_empty() {
                div { class: "card-hint", "{hint}" }
            }
        }
    }
}

#[component]
fn SeverityCard(
    score: String,
    label: String,
    class_name: String,
    on_click: EventHandler<()>,
) -> Element {
    let card_class = format!("card kpi-card sev-card kpi-clickable {class_name}");
    rsx! {
        button {
            class: "{card_class}",
            title: "Filter Events to Error and Fatal",
            onclick: move |_| on_click.call(()),
            div { class: "sev-head",
                span { class: "sev-head-mark", "Error rate" }
            }
            div { class: "sev-score", "{score}" }
            div { class: "sev-label", "{label}" }
        }
    }
}

#[component]
fn Insights(
    aggregates: Arc<Aggregates>,
    on_open: EventHandler<usize>,
    on_filter: EventHandler<LogFilters>,
) -> Element {
    rsx! {
        div { class: "insights-grid",
            div { class: "card chart-card",
                div { class: "chart-card-header",
                    h3 { class: "chart-title", "Execution times" }
                    p { class: "chart-desc", "Average elapsed per call · click a bar to filter Events" }
                }
                div { class: "chart-card-body",
                    if aggregates.duration_samples.is_empty() {
                        div { class: "muted", "No Elapsed timings found (HTTP request logs usually include them)." }
                    } else {
                        MsBarList {
                            items: aggregates.duration_samples.clone(),
                            on_filter: move |name: String| on_filter.call(LogFilters::for_search(&name)),
                        }
                    }
                }
            }
            div { class: "card chart-card",
                div { class: "chart-card-header",
                    h3 { class: "chart-title", "Called the most" }
                    p { class: "chart-desc", "Click a path to filter Events" }
                }
                div { class: "chart-card-body",
                    BarList {
                        items: aggregates.top_paths.clone(),
                        accent: "info".to_string(),
                        on_filter: move |name: String| on_filter.call(LogFilters::for_path(&name)),
                    }
                }
            }
            div { class: "card chart-card",
                div { class: "chart-card-header",
                    h3 { class: "chart-title", "Error causes" }
                    p { class: "chart-desc", "Click to filter Events by cause" }
                }
                div { class: "chart-card-body",
                    BarList {
                        items: aggregates.top_errors.clone(),
                        accent: "err".to_string(),
                        on_filter: move |name: String| on_filter.call(LogFilters::for_search(&name)),
                    }
                }
            }
            div { class: "card chart-card",
                div { class: "chart-card-header",
                    h3 { class: "chart-title", "Slowest calls" }
                    p { class: "chart-desc", "Average elapsed per call · click to open the slowest instance" }
                }
                div { class: "chart-card-body",
                    SlowCallList {
                        items: aggregates.slowest_calls.clone(),
                        on_open,
                    }
                }
            }
            div { class: "card chart-card",
                div { class: "chart-card-header",
                    h3 { class: "chart-title", "Slowest paths (avg)" }
                    p { class: "chart-desc", "Click a path to filter Events" }
                }
                div { class: "chart-card-body",
                    MsBarList {
                        items: aggregates.slowest_paths.clone(),
                        on_filter: move |name: String| on_filter.call(LogFilters::for_path(&name)),
                    }
                }
            }
        }
    }
}

#[component]
fn SlowCallList(items: Vec<SlowCall>, on_open: EventHandler<usize>) -> Element {
    if items.is_empty() {
        return rsx! { div { class: "muted", "No timed calls." } };
    }
    let max = items.iter().map(|i| i.ms).fold(1.0_f64, f64::max);
    rsx! {
        div { class: "bar-list",
            for item in items.iter() {
                {
                    let pct = (item.ms / max) * 100.0;
                    let id = item.entry_id;
                    let label = item.label.clone();
                    let ms = format!(
                        "{:.0} ms · p50 {:.0} · p95 {:.0} · p99 {:.0}",
                        item.ms, item.p50_ms, item.p95_ms, item.p99_ms
                    );
                    let n = format!("n={}", item.count);
                    rsx! {
                        button {
                            class: "bar-row bar-row-avg clickable",
                            title: "Open slowest {label}",
                            onclick: move |_| on_open.call(id),
                            div { class: "bar-label", title: "{label}", "{label}" }
                            div { class: "bar-meta",
                                span { class: "bar-count-sub", title: "{item.count} timed calls", "{n}" }
                                span { class: "bar-count", "{ms}" }
                            }
                            div { class: "bar-track",
                                div { class: "bar-fill", style: "width: {pct}%;" }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn MsBarList(items: Vec<NamedMs>, on_filter: EventHandler<String>) -> Element {
    if items.is_empty() {
        return rsx! { div { class: "muted", "No path timings." } };
    }
    let max = items.iter().map(|i| i.ms).fold(1.0_f64, f64::max);
    rsx! {
        div { class: "bar-list",
            for item in items.iter() {
                {
                    let pct = (item.ms / max) * 100.0;
                    let path = item.name.clone();
                    let path_click = path.clone();
                    let n = format!("n={}", item.count);
                    let ms = format!("{:.0} ms", item.ms);
                    rsx! {
                        button {
                            class: "bar-row bar-row-avg clickable",
                            title: "Filter Events by {path}",
                            onclick: move |_| on_filter.call(path_click.clone()),
                            div { class: "bar-label", title: "{path}", "{path}" }
                            div { class: "bar-meta",
                                span { class: "bar-count-sub", title: "{item.count} timed calls", "{n}" }
                                span { class: "bar-count", "{ms}" }
                            }
                            div { class: "bar-track",
                                div { class: "bar-fill", style: "width: {pct}%;" }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn Charts(aggregates: Arc<Aggregates>, on_filter: EventHandler<LogFilters>) -> Element {
    rsx! {
        div { class: "charts-row",
            div { class: "card chart-card",
                div { class: "chart-card-header",
                    h3 { class: "chart-title", "Events over time" }
                    p { class: "chart-desc", "Click a level (legend or bar) to filter Events" }
                }
                div { class: "chart-card-body",
                    TimelineStackedBars {
                        buckets: aggregates.timeline.clone(),
                        on_filter,
                    }
                }
            }
            div { class: "card chart-card",
                div { class: "chart-card-header",
                    h3 { class: "chart-title", "Top message templates" }
                    p { class: "chart-desc", "Click a template to filter Events" }
                }
                div { class: "chart-card-body",
                    BarList {
                        items: aggregates.top_templates.clone(),
                        accent: "info".to_string(),
                        on_filter: move |name: String| on_filter.call(LogFilters::for_search(&name)),
                    }
                }
            }
            div { class: "card chart-card",
                div { class: "chart-card-header",
                    h3 { class: "chart-title", "Top SourceContext" }
                    p { class: "chart-desc", "Click a source to filter Events" }
                }
                div { class: "chart-card-body",
                    BarList {
                        items: aggregates.top_contexts.clone(),
                        accent: "".to_string(),
                        on_filter: move |name: String| {
                            on_filter.call(LogFilters::for_source_context(&name))
                        },
                    }
                }
            }
        }
    }
}

#[component]
fn TimelineStackedBars(
    buckets: Vec<TimelineBucket>,
    on_filter: EventHandler<LogFilters>,
) -> Element {
    if buckets.is_empty() {
        return rsx! { div { class: "muted", "No timestamped events in the loaded logs." } };
    }

    let information: usize = buckets.iter().map(|b| b.information).sum();
    let warning: usize = buckets.iter().map(|b| b.warning).sum();
    let error: usize = buckets.iter().map(|b| b.error).sum();
    let fatal: usize = buckets.iter().map(|b| b.fatal).sum();
    let other: usize = buckets.iter().map(|b| b.other).sum();
    let total = (information + warning + error + fatal + other).max(1);

    let pct = |n: usize| (n as f64 / total as f64) * 100.0;
    let fmt_pct = |n: usize| {
        let p = pct(n);
        if n == 0 {
            "0%".to_string()
        } else if p < 0.1 {
            "< 0.1%".to_string()
        } else {
            format!("{p:.1}%")
        }
    };

    let info_series: Vec<i32> = buckets.iter().map(|b| b.information as i32).collect();
    let warn_series: Vec<i32> = buckets.iter().map(|b| b.warning as i32).collect();
    let err_series: Vec<i32> = buckets.iter().map(|b| b.error as i32).collect();
    let fatal_series: Vec<i32> = buckets.iter().map(|b| b.fatal as i32).collect();
    let labels: Vec<&str> = buckets.iter().map(|b| b.label.as_str()).collect();

    // Stack bottom → top: Information, Warning, Error, Fatal (Critical on top)
    let json_values =
        serde_json::to_string(&[info_series, warn_series, err_series, fatal_series])
            .unwrap_or_default();
    let json_labels = serde_json::to_string(&labels).unwrap_or_default();
    let series_names =
        serde_json::to_string(&["Information", "Warning", "Error", "Fatal"]).unwrap_or_default();
    let series_colors = serde_json::to_string(&[
        "#3b9eff", // Information
        "#ffc107", // Warning / Medium
        "#ff6b6b", // Error
        "#ff1f1f", // Fatal / Critical
    ])
    .unwrap_or_default();

    rsx! {
        div { class: "sev-legend",
            SevLegendItem {
                class_name: "sev-fatal".to_string(),
                label: "Fatal".to_string(),
                count: fatal,
                pct: fmt_pct(fatal),
                on_click: move |_| on_filter.call(LogFilters::for_level("Fatal")),
            }
            SevLegendItem {
                class_name: "sev-error".to_string(),
                label: "Error".to_string(),
                count: error,
                pct: fmt_pct(error),
                on_click: move |_| on_filter.call(LogFilters::for_level("Error")),
            }
            SevLegendItem {
                class_name: "sev-warning".to_string(),
                label: "Warning".to_string(),
                count: warning,
                pct: fmt_pct(warning),
                on_click: move |_| on_filter.call(LogFilters::for_level("Warning")),
            }
            SevLegendItem {
                class_name: "sev-info".to_string(),
                label: "Information".to_string(),
                count: information,
                pct: fmt_pct(information),
                on_click: move |_| on_filter.call(LogFilters::for_level("Information")),
            }
            if other > 0 {
                SevLegendItem {
                    class_name: "sev-other".to_string(),
                    label: "Other".to_string(),
                    count: other,
                    pct: fmt_pct(other),
                    on_click: move |_| on_filter.call(LogFilters::default()),
                }
            }
        }
        BarChart {
            json_values,
            json_labels,
            series_names,
            series_colors,
            stacked: Some(true),
            show_yaxis: Some(true),
            show_grid: Some(true),
            class: "timeline-bars chart-clickable".to_string(),
            value_prefix: "".to_string(),
            click_kind: "timeline".to_string(),
        }
    }
}

#[component]
fn SevLegendItem(
    class_name: String,
    label: String,
    count: usize,
    pct: String,
    on_click: EventHandler<()>,
) -> Element {
    let count_label = format_count(count);
    rsx! {
        button {
            class: "sev-legend-item sev-legend-clickable {class_name}",
            title: "Filter Events to {label}",
            onclick: move |_| on_click.call(()),
            span { class: "sev-legend-dot" }
            span { class: "sev-legend-label", "{label}" }
            span { class: "sev-legend-count", "{count_label}" }
            span { class: "sev-legend-pct", "({pct})" }
        }
    }
}

fn build_summary_export(
    entries: &[LogEntry],
    indices: &[usize],
    files: &[PathBuf],
    aggregates: Aggregates,
) -> SummaryExport {
    let mut time_from: Option<String> = None;
    let mut time_to: Option<String> = None;
    for &i in indices {
        let Some(entry) = entries.get(i) else { continue };
        let Some(ts) = entry.timestamp else { continue };
        let label = ts.format("%Y-%m-%d %H:%M:%S").to_string();
        if time_from.is_none() {
            time_from = Some(label.clone());
        }
        time_to = Some(label);
    }
    let redact = load_ui_prefs().redact_secrets;
    let errors = indices
        .iter()
        .filter_map(|&i| entries.get(i))
        .filter(|entry| matches!(entry.level.as_str(), "Error" | "Fatal"))
        .map(|entry| {
            let mut report = error_report(entry);
            if redact {
                report.message = crate::redact::redact_text(&report.message);
                report.path = crate::redact::redact_text(&report.path);
                report.raw_json = crate::redact::redact_json_text(&report.raw_json);
                if let Some(ex) = report.exception.as_mut() {
                    *ex = crate::redact::redact_text(ex);
                }
            }
            report
        })
        .collect();
    SummaryExport {
        generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
        files: files
            .iter()
            .map(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_else(|| p.to_str().unwrap_or("?"))
                    .to_string()
            })
            .collect(),
        event_count: entries.len(),
        filtered_count: indices.len(),
        time_from,
        time_to,
        aggregates,
        errors,
    }
}

fn error_report(entry: &LogEntry) -> ErrorReport {
    let path = match (entry.request_method(), entry.request_path_base()) {
        (Some(method), Some(path)) => format!("{method} {path}"),
        (None, Some(path)) => path.to_string(),
        _ => String::new(),
    };
    ErrorReport {
        timestamp: entry.timestamp_display(),
        level: entry.level.as_str().to_string(),
        message: entry.message.clone(),
        path,
        status: entry
            .status_code()
            .map(|code| code.to_string())
            .unwrap_or_default(),
        trace_id: entry.correlation_id().unwrap_or("").to_string(),
        file: entry
            .source_file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_string(),
        exception: entry.exception.clone(),
        raw_json: entry.raw_pretty(),
    }
}

#[component]
fn BarList(
    items: Vec<NamedCount>,
    accent: String,
    on_filter: EventHandler<String>,
) -> Element {
    if items.is_empty() {
        return rsx! { div { class: "muted", "No data." } };
    }
    let max = items.iter().map(|i| i.count).max().unwrap_or(1).max(1) as f64;
    let _ = accent; // Radar ranking lists share one orange accent
    rsx! {
        div { class: "bar-list",
            for item in items.iter() {
                {
                    let pct = (item.count as f64 / max) * 100.0;
                    let count = format_count(item.count);
                    let name = item.name.clone();
                    let name_click = name.clone();
                    rsx! {
                        button {
                            class: "bar-row clickable",
                            title: "Filter Events by {name}",
                            onclick: move |_| on_filter.call(name_click.clone()),
                            div { class: "bar-label", title: "{name}", "{name}" }
                            div { class: "bar-count", "{count}" }
                            div { class: "bar-track",
                                div { class: "bar-fill", style: "width: {pct}%;" }
                            }
                        }
                    }
                }
            }
        }
    }
}


#[cfg(test)]
mod summary_tests {
    use super::*;

    #[test]
    fn percent_change_needs_a_baseline() {
        assert_eq!(percent_change(110.0, 100.0), "+10%");
        assert_eq!(percent_change(90.0, 100.0), "-10%");
        assert_eq!(percent_change(5.0, 0.0), "—");
    }

    #[test]
    fn change_class_treats_higher_as_worse() {
        assert_eq!(change_class(5.0, 4.0, true), "change-worse");
        assert_eq!(change_class(4.0, 5.0, true), "change-better");
        assert_eq!(change_class(4.0, 4.01, true), "muted");
        assert_eq!(change_class(4.0, 0.0, false), "muted");
    }
}
