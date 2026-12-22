//! Area chart component adapted from [Rust/UI](https://rust-ui.com/charts/area-chart).
//! Renders a data-attribute host that `assets/js/chart_init.js` (ApexCharts) mounts into.

use chrono::Offset;
use dioxus::prelude::*;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChartCurve {
    #[default]
    Smooth,
    #[allow(dead_code)]
    Straight,
    #[allow(dead_code)]
    Stepline,
}

impl ChartCurve {
    #[must_use]
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smooth => "Smooth",
            Self::Straight => "Straight",
            Self::Stepline => "Stepline",
        }
    }
}

fn chart_fingerprint(values: &str, labels: &str, series: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    values.hash(&mut hasher);
    labels.hash(&mut hasher);
    series.hash(&mut hasher);
    hasher.finish()
}

/// Rust/UI BarChart — https://rust-ui.com/charts/bar-chart
#[component]
pub fn BarChart(
    json_values: String,
    json_labels: String,
    #[props(default)] class: String,
    #[props(default)] show_yaxis: Option<bool>,
    #[props(default)] show_grid: Option<bool>,
    #[props(default)] value_prefix: String,
    #[props(default)] series_names: String,
    #[props(default)] stacked: Option<bool>,
    #[props(default)] series_colors: String,
    /// When set, bar clicks dispatch `serilog-chart-click` (search | timeline | path | …).
    #[props(default)] click_kind: String,
) -> Element {
    let fingerprint = chart_fingerprint(
        &json_values,
        &json_labels,
        &format!("{series_names}|{stacked:?}|{series_colors}|{click_kind}"),
    );
    let chart_id = format!("BarChart-{fingerprint:x}");
    let class_name = if class.is_empty() {
        "bar-chart".to_string()
    } else {
        format!("bar-chart {class}")
    };

    rsx! {
        div {
            id: "{chart_id}",
            key: "{chart_id}",
            class: "{class_name}",
            "data-name": "BarChart",
            "data-chart-values": "{json_values}",
            "data-chart-labels": "{json_labels}",
            "data-chart-value-prefix": "{value_prefix}",
            "data-chart-series-names": "{series_names}",
            "data-chart-series-colors": "{series_colors}",
            "data-chart-click-kind": "{click_kind}",
            "data-chart-stacked": stacked
                .map(|s| if s { "true" } else { "false" })
                .unwrap_or(""),
            "data-chart-show-yaxis": show_yaxis
                .map(|y| if y { "true" } else { "false" })
                .unwrap_or(""),
            "data-chart-show-grid": show_grid
                .map(|g| if g { "true" } else { "false" })
                .unwrap_or(""),
        }
    }
}

/// Rust/UI AreaChart — https://rust-ui.com/charts/area-chart
#[component]
pub fn AreaChart(
    json_values: String,
    json_labels: String,
    #[props(default)] curve: ChartCurve,
    #[props(default)] class: String,
    #[props(default)] series_names: String,
    #[props(default)] stack_type: String,
    #[props(default)] gradient: Option<bool>,
    #[props(default)] show_yaxis: Option<bool>,
    #[props(default)] show_grid: Option<bool>,
) -> Element {
    let fingerprint = chart_fingerprint(&json_values, &json_labels, &series_names);
    let chart_id = format!("AreaChart-{fingerprint:x}");
    let class_name = if class.is_empty() {
        "area-chart".to_string()
    } else {
        format!("area-chart {class}")
    };

    rsx! {
        div {
            id: "{chart_id}",
            key: "{chart_id}",
            class: "{class_name}",
            "data-name": "AreaChart",
            "data-chart-curve": curve.as_str(),
            "data-chart-values": "{json_values}",
            "data-chart-labels": "{json_labels}",
            "data-chart-series-names": "{series_names}",
            "data-chart-stack-type": "{stack_type}",
            "data-chart-gradient": gradient
                .map(|g| if g { "true" } else { "false" })
                .unwrap_or(""),
            "data-chart-show-yaxis": show_yaxis
                .map(|y| if y { "true" } else { "false" })
                .unwrap_or(""),
            "data-chart-show-grid": show_grid
                .map(|g| if g { "true" } else { "false" })
                .unwrap_or(""),
        }
    }
}

/// Latency line chart with a 15-minute call heatmap.
#[component]
pub fn LatencyChart(
    json_values: String,
    endpoint: String,
    on_filter: EventHandler<crate::filter::LogFilters>,
) -> Element {
    let period = crate::stats::ANALYTICS_PERIOD_MINUTES;
    let fingerprint = chart_fingerprint(&json_values, "", "latency");
    let chart_id = format!("LatencyChart-{fingerprint:x}");
    let candles: Vec<crate::stats::LatencyCandle> =
        serde_json::from_str(&json_values).unwrap_or_default();
    let endpoint_key = endpoint.clone();

    rsx! {
        div {
            id: "{chart_id}",
            key: "{chart_id}",
            class: "latency-chart",
            "data-period-minutes": "{period}",
            CallHeatmapChart {
                candles,
                on_select: move |start_ms| {
                    on_filter.call(crate::filter::LogFilters::for_heatmap_cell(
                        start_ms,
                        Some(&endpoint_key),
                    ));
                },
            }
            div {
                id: "{chart_id}-latency",
                class: "latency-pane",
                "data-name": "LatencyChart",
                "data-chart-values": "{json_values}",
                "aria-label": "Minimum, average and maximum latency in milliseconds per {period} minutes",
            }
        }
    }
}

/// GitHub-style heatmap of calls per 15 minutes — https://www.shadcn.io/charts/heatmap
#[component]
pub fn CallHeatmapChart(
    candles: Vec<crate::stats::LatencyCandle>,
    on_select: EventHandler<i64>,
) -> Element {
    let period = crate::stats::ANALYTICS_PERIOD_MINUTES;
    let offset = chrono::Local::now().offset().fix();
    let heatmap = crate::stats::build_call_heatmap(&candles, offset);
    let mut hovered = use_signal(|| None::<String>);
    let mut hover_level = use_signal(|| None::<u8>);
    let y_step = if heatmap.rows > 8 { 2 } else { 1 };
    let detail = hovered().unwrap_or_else(|| {
        format!("Click a cell to open Events · one cell per {period} minutes")
    });

    rsx! {
        div { class: "calls-pane",
        div { class: "volume-heading",
            span { "Calls per {period} minutes" }
            div { class: "heatmap-legend",
                span { "Less" }
                for level in 0..5u8 {
                    span {
                        class: "heatmap-swatch",
                        "data-level": "{level}",
                        "data-active": if hover_level() == Some(level) { "true" } else { "false" },
                        onmouseenter: move |_| hover_level.set(Some(level)),
                        onmouseleave: move |_| hover_level.set(None),
                    }
                }
                span { "More" }
                span { class: "heatmap-fail-swatch", "Failed" }
            }
        }
        div {
            class: "volume-heatmap",
            "data-hover-level": hover_level().map(|level| level.to_string()).unwrap_or_default(),
            role: "group",
            "aria-label": "Calls per {period} minutes heatmap",
            div {
                class: if heatmap.rows == 1 {
                    "heatmap-grid single-row"
                } else {
                    "heatmap-grid"
                },
                style: "--heatmap-cols: {heatmap.cols}; --heatmap-rows: {heatmap.rows};",
                div { class: "heatmap-corner", style: "grid-row: 1; grid-column: 1;" }
                for (col, label) in heatmap.x_labels.iter().enumerate() {
                    div {
                        class: "heatmap-x-label",
                        style: "grid-row: 1; grid-column: {col + 2};",
                        "{label}"
                    }
                }
                for row in 0..heatmap.rows {
                    div {
                        class: "heatmap-y-label",
                        style: "grid-row: {row + 2}; grid-column: 1;",
                        if row % y_step == 0 { "{heatmap.y_labels[row]}" }
                    }
                    for col in 0..heatmap.cols {
                        if let Some(cell) = heatmap.cell(row, col) {
                            {
                                let label = cell.label.clone();
                                let level = cell.level;
                                let failed = cell.errors > 0;
                                let fail_pct = cell.fail_pct();
                                let start_ms = cell.start_ms;
                                let volume = cell.volume;
                                rsx! {
                                    button {
                                        class: "heatmap-cell",
                                        r#type: "button",
                                        style: "grid-row: {row + 2}; grid-column: {col + 2}; --fail-pct: {fail_pct}%;",
                                        "data-level": "{level}",
                                        "data-failed": if failed { "true" } else { "false" },
                                        title: "{label} · open Events",
                                        "aria-label": "{label}. Open Events",
                                        disabled: volume == 0,
                                        onclick: move |_| {
                                            if volume > 0 {
                                                on_select.call(start_ms);
                                            }
                                        },
                                        onmouseenter: move |_| {
                                            hovered.set(Some(label.clone()));
                                            hover_level.set(Some(level));
                                        },
                                        onmouseleave: move |_| {
                                            hovered.set(None);
                                            hover_level.set(None);
                                        },
                                    }
                                }
                            }
                        } else {
                            div {
                                class: "heatmap-cell heatmap-ghost",
                                style: "grid-row: {row + 2}; grid-column: {col + 2};",
                            }
                        }
                    }
                }
            }
            div { class: "heatmap-detail", "{detail}" }
        }
        }
    }
}
