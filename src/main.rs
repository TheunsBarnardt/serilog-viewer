mod analytics;
mod charts;
mod data_grid;
mod data_table;
mod detail;
mod export_pdf;
mod export_xlsx;
mod filter;
mod format;
mod grid_view;
mod json_view;
mod load;
#[cfg(test)]
mod load_tests;
mod model;
mod parse;
mod prefs;
mod setup;
mod sources;
mod stats;
mod watch;

use crate::analytics::AnalyticsPage;
use crate::charts::{BarChart, CallHeatmapChart};
use crate::detail::EventDetailPage;
use crate::export_pdf::{default_summary_pdf_name, write_summary_pdf, ErrorReport, SummaryExport};
use crate::filter::{filter_indices, LogFilters};
use serde_json::Value as JsonValue;
use crate::grid_view::SerilogDataGridPanel;
use crate::load::{load_paths, LoadResult};
use crate::model::LogEntry;
use crate::prefs::load_log_setup;
use crate::setup::SetupPage;
use crate::sources::resolve_log_setup;
use crate::stats::{compute, Aggregates, NamedCount, NamedMs, SlowCall, TimelineBucket};
use crate::watch::WatchPage;
use dioxus::prelude::*;
use std::path::PathBuf;
use std::sync::Arc;


#[derive(Clone, Copy, PartialEq, Eq)]
enum AppView {
    Overview,
    Events,
    EventDetail,
    Analytics,
    Watch,
    Setup,
}

const DEFAULT_DIR: &str = r"C:\Logs\wealth-online";

// Bundled into the binary so styles/scripts load under `cargo run` / CodeLLDB.
// (`asset!` only resolves after `dx` rewrites hashes into the exe.)
const MAIN_CSS: &str = include_str!("../assets/main.css");
const APEXCHARTS_JS: &str = include_str!("../assets/js/apexcharts.min.js");
const CHART_INIT_JS: &str = include_str!("../assets/js/chart_init.js");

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
                    &mut view,
                    &mut status,
                    &mut loading,
                    &mut loaded_from_setup,
                )
                .await;
            });
        }
    });

    // Indices only — never clone LogEntry (raw JSON) for the filtered set.
    let filtered_indices = use_memo(move || {
        let Some(app) = data() else {
            return Arc::new(Vec::<usize>::new());
        };
        Arc::new(filter_indices(&app.entries, &filters()))
    });

    let aggregates = use_memo(move || {
        let Some(app) = data() else {
            return Aggregates::default();
        };
        let indices = filtered_indices();
        let refs: Vec<&LogEntry> = indices.iter().map(|&i| &app.entries[i]).collect();
        compute(&refs)
    });

    // Warm the full index in the background after loading files. Don't re-index
    // on every keystroke in Events; build a filtered index when Analytics opens.
    let analytics = use_resource(move || {
        let entries = data.read().as_ref().map(|app| app.entries.clone());
        let indices = filtered_indices();
        async move {
            let Some(entries) = entries else {
                return Ok(stats::ApiAnalytics::default());
            };
            if indices.len() != entries.len() && view() != AppView::Analytics {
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
                view.set(AppView::Events);
            }
        });
    });

    let file_count = data().map(|d| d.files.len()).unwrap_or(0);
    let event_count = data().map(|d| d.entries.len()).unwrap_or(0);
    let filtered_count = filtered_indices().len();

    rsx! {
        document::Style { { MAIN_CSS } }
        document::Script { { APEXCHARTS_JS } }
        document::Script { { CHART_INIT_JS } }

        div { class: "app",
            aside { class: "sidebar",
                div { class: "brand",
                    div { class: "brand-mark", "SA" }
                    div { class: "brand-text",
                        span { class: "brand-title", "Serilog Analyzer" }
                        span { class: "brand-sub", "errors · slow calls · traces" }
                    }
                }
                div { class: "nav-label", "Workspace" }
                button {
                    class: if view() == AppView::Overview { "nav-item active" } else { "nav-item" },
                    onclick: move |_| view.set(AppView::Overview),
                    span { class: "nav-dot" }
                    "Summary"
                }
                button {
                    class: if view() == AppView::Events { "nav-item active" } else { "nav-item" },
                    onclick: move |_| view.set(AppView::Events),
                    span { class: "nav-dot" }
                    "Events"
                }
                button {
                    class: if view() == AppView::Analytics { "nav-item active" } else { "nav-item" },
                    onclick: move |_| view.set(AppView::Analytics),
                    span { class: "nav-dot" }
                    "Analytics"
                }
                button {
                    class: if view() == AppView::Watch { "nav-item active" } else { "nav-item" },
                    onclick: move |_| view.set(AppView::Watch),
                    span { class: "nav-dot" }
                    "Watch"
                }
                button {
                    class: if view() == AppView::Setup { "nav-item active" } else { "nav-item" },
                    onclick: move |_| view.set(AppView::Setup),
                    span { class: "nav-dot" }
                    "Setup"
                }
                button {
                    class: if view() == AppView::EventDetail { "nav-item active" } else { "nav-item" },
                    disabled: selected_id().is_none(),
                    onclick: move |_| {
                        if selected_id().is_some() {
                            view.set(AppView::EventDetail);
                        }
                    },
                    span { class: "nav-dot" }
                    "Event analysis"
                }
                div { class: "sidebar-foot",
                    "Local files only · no network upload"
                }
            }

            div { class: "main-col",
                Toolbar {
                    loading: loading(),
                    status: status(),
                    file_count,
                    event_count,
                    filtered_count,
                    page_title: match view() {
                        AppView::EventDetail => "Event analysis".to_string(),
                        AppView::Events => "Events".to_string(),
                        AppView::Analytics => "Analytics".to_string(),
                        AppView::Watch => "Watch".to_string(),
                        AppView::Setup => "Setup".to_string(),
                        AppView::Overview => "Summary".to_string(),
                    },
                    has_presets: {
                        let _ = prefs_tick();
                        load_log_setup().has_enabled_sources()
                    },
                    on_load_presets: move |_| {
                        spawn(async move {
                            apply_setup_load(
                                &mut data,
                                &mut selected_id,
                                &mut view,
                                &mut status,
                                &mut loading,
                                &mut loaded_from_setup,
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
                                .add_filter("Serilog JSON", &["json"])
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
                                apply_load(paths, &mut data, &mut selected_id, &mut view, &mut status, &mut loading).await;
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
                                apply_load(vec![path], &mut data, &mut selected_id, &mut view, &mut status, &mut loading).await;
                            } else {
                                loading.set(false);
                                status.set("Open cancelled.".into());
                            }
                        });
                    },
                    on_reload: move |_| {
                        if loaded_from_setup() {
                            spawn(async move {
                                apply_setup_load(
                                    &mut data,
                                    &mut selected_id,
                                    &mut view,
                                    &mut status,
                                    &mut loading,
                                    &mut loaded_from_setup,
                                )
                                .await;
                            });
                            return;
                        }
                        let Some(app) = data() else { return; };
                        let paths = app.files.clone();
                        if paths.is_empty() {
                            return;
                        }
                        spawn(async move {
                            loading.set(true);
                            apply_load(paths, &mut data, &mut selected_id, &mut view, &mut status, &mut loading).await;
                        });
                    },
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
                    if view() == AppView::Setup {
                        SetupPage {
                            loading: loading(),
                            last_dir,
                            on_load: move |_| {
                                spawn(async move {
                                    apply_setup_load(
                                        &mut data,
                                        &mut selected_id,
                                        &mut view,
                                        &mut status,
                                        &mut loading,
                                        &mut loaded_from_setup,
                                    )
                                    .await;
                                });
                            },
                            on_status: move |msg: String| status.set(msg),
                            on_changed: move |_| prefs_tick.set(prefs_tick() + 1),
                        }
                    } else if let Some(app) = data() {
                        match view() {
                            AppView::Setup => rsx! {},
                            AppView::Watch => rsx! {
                                WatchPage { entries: app.entries.clone() }
                            },
                            AppView::Analytics => rsx! {
                                AnalyticsPage {
                                    analytics,
                                    on_filter: move |f: LogFilters| {
                                        filters.set(f);
                                        view.set(AppView::Events);
                                    },
                                }
                            },
                            AppView::EventDetail => {
                                if let Some(id) = selected_id() {
                                    rsx! {
                                        EventDetailPage {
                                            entries: app.entries.clone(),
                                            event_id: id,
                                            on_back: move |_| view.set(AppView::Events),
                                            on_open: move |id| {
                                                selected_id.set(Some(id));
                                                view.set(AppView::EventDetail);
                                            },
                                        }
                                    }
                                } else {
                                    rsx! {
                                        div { class: "card empty-hero",
                                            h2 { "No event selected" }
                                            button {
                                                class: "btn btn-primary",
                                                onclick: move |_| view.set(AppView::Events),
                                                "Back to events"
                                            }
                                        }
                                    }
                                }
                            }
                            AppView::Events => rsx! {
                                SerilogDataGridPanel {
                                    entries: app.entries.clone(),
                                    indices: filtered_indices(),
                                    loaded_count: app.entries.len(),
                                    selected_id: selected_id(),
                                    filters: filters(),
                                    on_filters: move |f| {
                                        filters.set(f);
                                    },
                                    on_select: move |id| {
                                        selected_id.set(Some(id));
                                        view.set(AppView::EventDetail);
                                    },
                                    on_status: move |msg: String| {
                                        status.set(msg);
                                    },
                                }
                            },
                            AppView::Overview => {
                                let on_filter = move |f: LogFilters| {
                                    filters.set(f);
                                    view.set(AppView::Events);
                                };
                                let export_entries = app.entries.clone();
                                let export_files = app.files.clone();
                                let export_indices = filtered_indices();
                                let export_agg = aggregates();
                                rsx! {
                                    div { class: "section-head summary-head",
                                        div {
                                            h2 { class: "section-title", "Level summary" }
                                            p { class: "section-sub", "Click a card to open Events filtered by that level" }
                                        }
                                        button {
                                            class: "btn btn-primary",
                                            disabled: loading(),
                                            title: "Save a formatted PDF of this Summary",
                                            onclick: move |_| {
                                                let entries = export_entries.clone();
                                                let files = export_files.clone();
                                                let indices = export_indices.clone();
                                                let aggregates = export_agg.clone();
                                                spawn(async move {
                                                    status.set("Choose where to save the Summary PDF…".into());
                                                    let dialog = rfd::AsyncFileDialog::new()
                                                        .add_filter("PDF", &["pdf"])
                                                        .set_file_name(&default_summary_pdf_name())
                                                        .set_title("Export Summary PDF");
                                                    if let Some(handle) = dialog.save_file().await {
                                                        let path = handle.path().to_path_buf();
                                                        status.set("Writing Summary PDF…".into());
                                                        let report = build_summary_export(
                                                            &entries,
                                                            &indices,
                                                            &files,
                                                            aggregates,
                                                        );
                                                        let result = tokio::task::spawn_blocking(move || {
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
                                            "Export PDF"
                                        }
                                    }
                                    Dashboard {
                                        aggregates: aggregates(),
                                        on_filter,
                                    }

                                    SummaryCallHeatmap {
                                        candles: aggregates().call_candles.clone(),
                                        on_filter,
                                    }

                                    div { class: "section-head",
                                        h2 { class: "section-title", "Find the cause" }
                                        p { class: "section-sub", "Click a bar to open Events with that filter" }
                                    }
                                    Insights {
                                        aggregates: aggregates(),
                                        on_open: move |id| {
                                            selected_id.set(Some(id));
                                            view.set(AppView::EventDetail);
                                        },
                                        on_filter,
                                    }

                                    div { class: "section-head",
                                        h2 { class: "section-title", "Trends" }
                                        p { class: "section-sub", "Click a series or bar to open Events with that filter" }
                                    }
                                    Charts {
                                        aggregates: aggregates(),
                                        on_filter,
                                    }
                                }
                            }
                        }
                    } else {
                        div { class: "card empty-hero",
                            h2 { "No logs loaded yet" }
                            p {
                                "Open files, or save preset folders in Setup so the latest day loads automatically."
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
                                                &mut view,
                                                &mut status,
                                                &mut loading,
                                                &mut loaded_from_setup,
                                            )
                                            .await;
                                        });
                                    },
                                    "Load preset logs"
                                }
                            } else {
                                button {
                                    class: "btn",
                                    onclick: move |_| view.set(AppView::Setup),
                                    "Open Setup"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn apply_load(
    paths: Vec<PathBuf>,
    data: &mut Signal<Option<AppData>>,
    selected_id: &mut Signal<Option<usize>>,
    view: &mut Signal<AppView>,
    status: &mut Signal<String>,
    loading: &mut Signal<bool>,
) {
    status.set("Reading and parsing logs…".into());
    let result = tokio::task::spawn_blocking(move || load_paths(&paths))
        .await
        .unwrap_or_else(|e| LoadResult {
            errors: vec![format!("Load task failed: {e}")],
            ..Default::default()
        });
    let msg = if result.errors.is_empty() {
        format!(
            "Loaded {} event(s) from {} file(s) ({} skipped line(s)).",
            result.entries.len(),
            result.files.len(),
            result.skipped_lines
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
    view.set(AppView::Overview);
    data.set(Some(AppData {
        entries: Arc::new(result.entries),
        files: result.files,
    }));
    loading.set(false);
}

async fn apply_setup_load(
    data: &mut Signal<Option<AppData>>,
    selected_id: &mut Signal<Option<usize>>,
    view: &mut Signal<AppView>,
    status: &mut Signal<String>,
    loading: &mut Signal<bool>,
    loaded_from_setup: &mut Signal<bool>,
) {
    loading.set(true);
    status.set("Finding the latest logs in preset folders…".into());
    let setup = load_log_setup();
    let resolved = tokio::task::spawn_blocking(move || resolve_log_setup(&setup))
        .await
        .unwrap_or_else(|e| crate::sources::ResolvedLoad {
            errors: vec![format!("Preset scan failed: {e}")],
            summary: "Preset scan failed.".into(),
            ..Default::default()
        });
    if resolved.files.is_empty() {
        loading.set(false);
        status.set(resolved.summary);
        return;
    }
    loaded_from_setup.set(true);
    status.set(format!("Loading {}…", resolved.summary));
    apply_load(
        resolved.files,
        data,
        selected_id,
        view,
        status,
        loading,
    )
    .await;
    if !resolved.errors.is_empty() {
        let current = status();
        status.set(format!("{current} {}", resolved.errors.join("; ")));
    }
}

#[component]
fn Toolbar(
    loading: bool,
    status: String,
    file_count: usize,
    event_count: usize,
    filtered_count: usize,
    page_title: String,
    has_presets: bool,
    on_open_files: EventHandler<()>,
    on_open_folder: EventHandler<()>,
    on_load_presets: EventHandler<()>,
    on_reload: EventHandler<()>,
) -> Element {
    rsx! {
        header { class: "topbar",
            div { class: "page-heading",
                h1 { class: "page-title", "{page_title}" }
                p { class: "page-desc", "{status}" }
            }
            div { class: "stat-pills",
                span { class: "stat-pill", "files {file_count}" }
                span { class: "stat-pill", "events {event_count}" }
                span { class: "stat-pill", "filtered {filtered_count}" }
            }
            button {
                class: "btn btn-primary",
                disabled: loading || !has_presets,
                title: "Load the latest day or period from Setup folders",
                onclick: move |_| on_load_presets.call(()),
                "Load presets"
            }
            button { class: "btn", disabled: loading, onclick: move |_| on_open_files.call(()), "Open files" }
            button { class: "btn", disabled: loading, onclick: move |_| on_open_folder.call(()), "Open folder" }
            button { class: "btn", disabled: loading || file_count == 0, onclick: move |_| on_reload.call(()), "Reload" }
            if loading {
                span { class: "spinner", "" }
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
                div { class: "muted summary-heatmap-empty", "No HTTP calls with timestamps in the current filter." }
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
fn Dashboard(aggregates: Aggregates, on_filter: EventHandler<LogFilters>) -> Element {
    let l = &aggregates.levels;
    let rate = l.error_rate_pct();
    let (sev_css, sev_label) = rate_severity(rate);
    rsx! {
        div { class: "kpi-row",
            KpiCard {
                label: "Total".to_string(),
                value: l.total.to_string(),
                class_name: "".to_string(),
                title: "Open all events".to_string(),
                on_click: move |_| on_filter.call(LogFilters::default()),
            }
            KpiCard {
                label: "Information".to_string(),
                value: l.information.to_string(),
                class_name: "info".to_string(),
                title: "Filter Events to Information".to_string(),
                on_click: move |_| on_filter.call(LogFilters::for_level("Information")),
            }
            KpiCard {
                label: "Warning".to_string(),
                value: l.warning.to_string(),
                class_name: "warning".to_string(),
                title: "Filter Events to Warning".to_string(),
                on_click: move |_| on_filter.call(LogFilters::for_level("Warning")),
            }
            KpiCard {
                label: "Error".to_string(),
                value: l.error.to_string(),
                class_name: "error".to_string(),
                title: "Filter Events to Error".to_string(),
                on_click: move |_| on_filter.call(LogFilters::for_level("Error")),
            }
            KpiCard {
                label: "Fatal".to_string(),
                value: l.fatal.to_string(),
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
    aggregates: Aggregates,
    on_open: EventHandler<usize>,
    on_filter: EventHandler<LogFilters>,
) -> Element {
    let has_durations = !aggregates.duration_samples.is_empty();
    let labels: Vec<String> = aggregates
        .duration_samples
        .iter()
        .map(|(n, _)| n.clone())
        .collect();
    let values: Vec<f64> = aggregates
        .duration_samples
        .iter()
        .map(|(_, ms)| (*ms * 10.0).round() / 10.0)
        .collect();
    let json_values = serde_json::to_string(&values).unwrap_or_else(|_| "[]".into());
    let json_labels = serde_json::to_string(&labels).unwrap_or_else(|_| "[]".into());

    rsx! {
        div { class: "insights-grid",
            div { class: "card chart-card",
                div { class: "chart-card-header",
                    h3 { class: "chart-title", "Execution times" }
                    p { class: "chart-desc", "Click a bar to filter Events by that call" }
                }
                div { class: "chart-card-body",
                    if has_durations {
                        BarChart {
                            json_values,
                            json_labels,
                            show_yaxis: Some(true),
                            show_grid: Some(true),
                            value_prefix: "".to_string(),
                            class: "exec-chart chart-clickable".to_string(),
                            click_kind: "search".to_string(),
                        }
                    } else {
                        div { class: "muted", "No Elapsed timings found (HTTP request logs usually include them)." }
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
                    p { class: "chart-desc", "Click to open full analysis" }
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
                    let ms = format!("{:.1} ms", item.ms);
                    let status = item
                        .status
                        .map(|s| format!(" · {s}"))
                        .unwrap_or_default();
                    rsx! {
                        button {
                            class: "bar-row clickable",
                            onclick: move |_| on_open.call(id),
                            div { class: "bar-label", title: "{label}", "{label}{status}" }
                            div { class: "bar-count", "{ms}" }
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
fn Charts(aggregates: Aggregates, on_filter: EventHandler<LogFilters>) -> Element {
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
        return rsx! { div { class: "muted", "No timestamped events in the current filter." } };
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
        "#ff6600", // Error / High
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
    let errors = indices
        .iter()
        .filter_map(|&i| entries.get(i))
        .filter(|entry| matches!(entry.level.as_str(), "Error" | "Fatal"))
        .map(error_report)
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
        raw_json: serde_json::to_string_pretty(&entry.raw).unwrap_or_else(|_| entry.raw.to_string()),
    }
}

fn format_count(n: usize) -> String {
    let s = n.to_string();
    let mut grouped = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    grouped.chars().rev().collect()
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

