//! Area chart component adapted from [Rust/UI](https://rust-ui.com/charts/area-chart).
//! Renders a data-attribute host that `assets/js/chart_init.js` (ApexCharts) mounts into.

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

/// Latency candles with an average area overlay and synchronized call volume.
#[component]
pub fn CandlestickChart(json_values: String) -> Element {
    let period = crate::stats::ANALYTICS_PERIOD_MINUTES;
    let fingerprint = chart_fingerprint(&json_values, "", "candlestick");
    let chart_id = format!("CandlestickChart-{fingerprint:x}");

    rsx! {
        div {
            id: "{chart_id}",
            key: "{chart_id}",
            class: "candlestick-chart",
            "data-period-minutes": "{period}",
            div {
                id: "{chart_id}-latency",
                class: "latency-pane",
                "data-name": "CandlestickChart",
                "data-chart-values": "{json_values}",
                "aria-label": "Minimum, average and maximum latency in milliseconds per {period} minutes",
            }
            div { class: "volume-heading", "Calls per {period} minutes · Empty periods hidden" }
            div {
                id: "{chart_id}-volume",
                class: "volume-pane",
                "data-name": "VolumeChart",
                "data-chart-values": "{json_values}",
            }
        }
    }
}
