//! API latency analytics (line chart + call heatmap).

use crate::charts::LatencyChart;
use crate::filter::LogFilters;
use crate::prefs::{load_ui_prefs, save_analytics_list_width, save_pinned_analytics_endpoints};
use crate::stats::{
    compute_endpoint_candles, AnalyticsRange, ApiAnalytics, ApiEndpointSummary,
    ANALYTICS_PERIOD_MINUTES,
};
use crate::ui::{format_count, Icon};
use dioxus::prelude::*;
use std::collections::HashSet;

type AnalyticsResource = Resource<Result<ApiAnalytics, tokio::task::JoinError>>;

const DEFAULT_LIST_WIDTH: i32 = 280;
const MIN_LIST_WIDTH: i32 = 180;
const MAX_LIST_WIDTH: i32 = 640;

#[component]
pub fn AnalyticsPage(
    analytics: AnalyticsResource,
    on_filter: EventHandler<LogFilters>,
) -> Element {
    let selected = use_signal(|| 0usize);
    let mut list_width = use_signal(|| {
        load_ui_prefs()
            .analytics_list_width
            .unwrap_or(DEFAULT_LIST_WIDTH)
            .clamp(MIN_LIST_WIDTH, MAX_LIST_WIDTH)
    });
    let pinned_keys = use_signal(|| load_ui_prefs().pinned_analytics_endpoints);
    // (start client X, start width px)
    let mut resize_drag = use_signal(|| None::<(f64, i32)>);

    if analytics.state().cloned() == UseResourceState::Pending {
        return rsx! {
            div { class: "analytics-empty", "Preparing API charts…" }
        };
    }
    let index = analytics.read();
    let Some(Ok(index)) = index.as_ref() else {
        return rsx! {
            div { class: "analytics-empty", "Could not prepare API charts. Reload the logs to retry." }
        };
    };
    let endpoints = &index.endpoints;
    let pins = pinned_keys();
    let pin_set: HashSet<&str> = pins.iter().map(String::as_str).collect();
    let pinned_rows: Vec<(usize, &ApiEndpointSummary)> = pins
        .iter()
        .filter_map(|key| {
            endpoints
                .iter()
                .enumerate()
                .find(|(_, ep)| ep.summary.key == *key)
                .map(|(i, ep)| (i, &ep.summary))
        })
        .collect();
    let unpinned_rows: Vec<(usize, &ApiEndpointSummary)> = endpoints
        .iter()
        .enumerate()
        .filter(|(_, ep)| !pin_set.contains(ep.summary.key.as_str()))
        .map(|(i, ep)| (i, &ep.summary))
        .collect();
    let show_pin_sep = !pinned_rows.is_empty() && !unpinned_rows.is_empty();
    let width = list_width();
    let resizing = resize_drag().is_some();
    let layout_class = if resizing {
        "analytics-layout analytics-resizing"
    } else {
        "analytics-layout"
    };
    rsx! {
        div {
            class: "{layout_class}",
            style: "--api-list-width: {width}px;",
            onmousemove: move |e| {
                let Some((start_x, start_w)) = resize_drag() else {
                    return;
                };
                let dx = e.client_coordinates().x - start_x;
                let new_w = (start_w as f64 + dx).round() as i32;
                list_width.set(new_w.clamp(MIN_LIST_WIDTH, MAX_LIST_WIDTH));
            },
            onmouseup: move |_| {
                if resize_drag().is_some() {
                    resize_drag.set(None);
                    save_analytics_list_width(list_width());
                }
            },
            onmouseleave: move |_| {
                if resize_drag().is_some() {
                    resize_drag.set(None);
                    save_analytics_list_width(list_width());
                }
            },
            aside { class: "api-list",
                div { class: "api-list-head",
                    span { class: "api-list-title", "API endpoints" }
                    span { class: "api-list-count", "{endpoints.len()}" }
                    button {
                        class: "btn btn-grid",
                        title: "Export every endpoint to CSV",
                        disabled: endpoints.is_empty(),
                        onclick: {
                            let rows = endpoints.to_vec();
                            move |_| {
                                let rows = rows.clone();
                                spawn(async move {
                                    export_analytics_table(rows).await;
                                });
                            }
                        },
                        Icon { name: "download" }
                        "Export"
                    }
                }
                if endpoints.is_empty() {
                    div { class: "api-list-empty",
                        "No timed HTTP calls in the loaded logs. Load logs that include RequestPath and Elapsed."
                    }
                } else {
                    div { class: "api-list-scroll",
                        for (i, summary) in pinned_rows.iter() {
                            ApiListRow {
                                key: "pin-{summary.key}",
                                endpoint: (*summary).clone(),
                                index: *i,
                                pinned: true,
                                selected,
                                pinned_keys,
                                on_filter,
                            }
                        }
                        if show_pin_sep {
                            div { class: "api-list-sep", role: "separator", "aria-label": "Pinned endpoints" }
                        }
                        for (i, summary) in unpinned_rows.iter() {
                            ApiListRow {
                                key: "row-{summary.key}",
                                endpoint: (*summary).clone(),
                                index: *i,
                                pinned: false,
                                selected,
                                pinned_keys,
                                on_filter,
                            }
                        }
                    }
                }
            }
            div {
                class: "analytics-resizer",
                title: "Drag to resize · double-click to reset",
                role: "separator",
                "aria-orientation": "vertical",
                "aria-label": "Resize endpoint list",
                onmousedown: move |e| {
                    e.prevent_default();
                    let x = e.client_coordinates().x;
                    resize_drag.set(Some((x, list_width())));
                },
                ondoubleclick: move |_| {
                    resize_drag.set(None);
                    list_width.set(DEFAULT_LIST_WIDTH);
                    save_analytics_list_width(DEFAULT_LIST_WIDTH);
                },
            }
            if !endpoints.is_empty() {
                EndpointChart { analytics, selected, on_filter }
            }
        }
    }
}

#[component]
fn EndpointChart(
    analytics: AnalyticsResource,
    selected: Signal<usize>,
    on_filter: EventHandler<LogFilters>,
) -> Element {
    let mut range = use_signal(|| AnalyticsRange::OneDay);
    let index = analytics.read();
    let Some(Ok(index)) = index.as_ref() else {
        return rsx! {};
    };
    let Some(endpoint) = index.endpoints.get(selected()) else {
        return rsx! {};
    };
    let key = &endpoint.summary.key;
    let filter_key = key.clone();
    let chart_key = key.clone();
    let (candles, stats) = compute_endpoint_candles(endpoint, range());
    let latest_avg = candles.last().map(|c| c.close).unwrap_or(stats.avg_ms);
    rsx! {
        div { class: "analytics-main",
            div { class: "analytics-header",
                div { class: "analytics-title-block",
                    h2 { class: "analytics-title", title: "{key}", "{key}" }
                    div { class: "analytics-actions",
                    button {
                        class: "btn api-filter-cta",
                        title: "Open Events filtered to this endpoint",
                        onclick: move |_| {
                            on_filter.call(LogFilters::for_endpoint(&filter_key));
                        },
                        FilterIcon {}
                        "View in Events"
                    }
                        button {
                            class: "btn api-filter-cta",
                            onclick: {
                                let key = key.clone();
                                let stats = stats.clone();
                                move |_| {
                                    let key = key.clone();
                                    let stats = stats.clone();
                                    spawn(async move {
                                        export_analytics_csv(key, stats).await;
                                    });
                                }
                            },
                            Icon { name: "download" }
                            "Export endpoint"
                        }
                    }
                }
                div { class: "analytics-price",
                    span { class: "analytics-price-value", "{latest_avg:.1}" }
                    span { class: "analytics-price-unit",
                        "ms · latest {ANALYTICS_PERIOD_MINUTES}m period"
                    }
                }
            }
            div { class: "analytics-chart-card",
                div { class: "analytics-chart-head",
                    div { class: "analytics-legend",
                        strong { "Latency (ms)" }
                        span { class: "latency-min", "Min" }
                        span { class: "latency-mean", "{ANALYTICS_PERIOD_MINUTES}m avg" }
                        span { class: "latency-max", "Max" }
                    }
                    div {
                        class: "analytics-range",
                        role: "group",
                        "aria-label": "Time range",
                        for r in AnalyticsRange::all() {
                            button {
                                class: "range-chip",
                                "aria-pressed": if range() == r { "true" } else { "false" },
                                onclick: move |_| {
                                    if range() != r {
                                        range.set(r);
                                    }
                                },
                                "{r.label()}"
                            }
                        }
                    }
                }
                if stats.call_count == 0 {
                    div { class: "analytics-chart-empty", "No samples in this time range." }
                } else {
                    LatencyChart {
                        candles,
                        endpoint: chart_key,
                        on_filter,
                    }
                }
            }
            div { class: "analytics-stats",
                AnalyticsStat { label: "Calls", value: format_count(stats.call_count) }
                AnalyticsStat {
                    label: "Avg latency",
                    value: format!("{:.1} ms", stats.avg_ms),
                }
                AnalyticsStat { label: "p95", value: format!("{:.1} ms", stats.p95_ms) }
                AnalyticsStat { label: "Error rate", value: format!("{:.1}%", stats.error_rate_pct) }
                AnalyticsStat { label: "Min", value: format!("{:.1} ms", stats.min_ms) }
                AnalyticsStat { label: "Max", value: format!("{:.1} ms", stats.max_ms) }
            }
        }
    }
}

#[component]
fn ApiListRow(
    endpoint: ApiEndpointSummary,
    index: usize,
    pinned: bool,
    mut selected: Signal<usize>,
    mut pinned_keys: Signal<Vec<String>>,
    on_filter: EventHandler<LogFilters>,
) -> Element {
    // Only redraw the two rows whose selection changed.
    let active = use_memo(move || selected() == index);
    let pin_key = endpoint.key.clone();
    let filter_key = endpoint.key.clone();
    let row_class = if active() {
        if pinned {
            "api-row active pinned"
        } else {
            "api-row active"
        }
    } else if pinned {
        "api-row pinned"
    } else {
        "api-row"
    };
    rsx! {
        div { class: "{row_class}",
            button {
                class: "api-row-main",
                onclick: move |_| {
                    if !active() {
                        selected.set(index);
                    }
                },
                div { class: "api-row-top",
                    span { class: "api-row-key", "{endpoint.key}" }
                    span { class: "api-row-avg", "{endpoint.avg_ms:.1} ms" }
                }
                div { class: "api-row-bottom",
                    Sparkline { points: endpoint.sparkline.clone() }
                    span { class: "api-row-vol", "{format_count(endpoint.call_count)} calls" }
                }
            }
            div { class: "api-row-actions",
                button {
                    class: "api-pin-btn",
                    title: "Open Events filtered to this call",
                    "aria-label": "Filter Events to this endpoint",
                    onclick: move |e| {
                        e.stop_propagation();
                        on_filter.call(LogFilters::for_endpoint(&filter_key));
                    },
                    FilterIcon {}
                }
                button {
                    class: if pinned { "api-pin-btn pinned" } else { "api-pin-btn" },
                    title: if pinned { "Unpin" } else { "Pin to top" },
                    "aria-label": if pinned { "Unpin endpoint" } else { "Pin endpoint to top" },
                    "aria-pressed": if pinned { "true" } else { "false" },
                    onclick: move |e| {
                        e.stop_propagation();
                        pinned_keys.with_mut(|keys| {
                            if pinned {
                                keys.retain(|k| k != &pin_key);
                            } else {
                                keys.retain(|k| k != &pin_key);
                                keys.insert(0, pin_key.clone());
                            }
                            save_pinned_analytics_endpoints(keys);
                        });
                    },
                    PinIcon { filled: pinned }
                }
            }
        }
    }
}

#[component]
fn PinIcon(filled: bool) -> Element {
    // Filled = pinned (click to unpin); outline = unpinned (click to pin).
    rsx! {
        svg {
            class: "api-pin-icon",
            view_box: "0 0 16 16",
            fill: if filled { "currentColor" } else { "none" },
            stroke: "currentColor",
            "stroke-width": "1.5",
            "stroke-linecap": "round",
            "stroke-linejoin": "round",
            "aria-hidden": "true",
            path {
                d: "M8.5 2.5 10 6l3.5.5-2.5 2.4.6 3.5L8 10.8 4.4 12.4l.6-3.5L2.5 6.5 6 6z",
            }
            line { x1: "8", y1: "11", x2: "8", y2: "14.5" }
        }
    }
}

#[component]
fn FilterIcon() -> Element {
    rsx! {
        svg {
            class: "api-pin-icon",
            view_box: "0 0 16 16",
            fill: "none",
            stroke: "currentColor",
            "stroke-width": "1.5",
            "stroke-linecap": "round",
            "stroke-linejoin": "round",
            "aria-hidden": "true",
            path { d: "M2.5 3.5h11L9.5 8.5v3.5L6.5 14V8.5z" }
        }
    }
}

#[component]
fn Sparkline(points: Vec<f64>) -> Element {
    if points.len() < 2 {
        return rsx! {
            svg {
                class: "api-spark",
                view_box: "0 0 64 20",
                "aria-hidden": "true",
            }
        };
    }
    let min = points.iter().cloned().fold(f64::INFINITY, f64::min);
    let max = points.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let span = (max - min).max(1.0);
    let w = 64.0_f64;
    let h = 20.0_f64;
    let n = (points.len() - 1) as f64;
    let mut d = String::new();
    for (i, p) in points.iter().enumerate() {
        let x = (i as f64 / n) * w;
        let y = h - ((p - min) / span) * (h - 2.0) - 1.0;
        if i == 0 {
            d.push_str(&format!("M{x:.2} {y:.2}"));
        } else {
            d.push_str(&format!(" L{x:.2} {y:.2}"));
        }
    }
    rsx! {
        svg {
            class: "api-spark",
            view_box: "0 0 64 20",
            "aria-hidden": "true",
            path {
                d: "{d}",
                fill: "none",
                stroke: "currentColor",
                "stroke-width": "1.5",
                "stroke-linecap": "round",
                "stroke-linejoin": "round",
            }
        }
    }
}

async fn export_analytics_table(rows: Vec<crate::stats::ApiEndpoint>) {
    let dialog = rfd::AsyncFileDialog::new()
        .add_filter("CSV", &["csv"])
        .set_file_name("analytics-endpoints.csv");
    let Some(handle) = dialog.save_file().await else {
        return;
    };
    let mut body = String::from("endpoint,calls,avg_ms,p95_ms,error_rate_pct,min_ms,max_ms\n");
    for row in rows {
        let (_, stats) = compute_endpoint_candles(&row, AnalyticsRange::All);
        body.push_str(&format!(
            "\"{}\",{},{:.2},{:.2},{:.2},{:.2},{:.2}\n",
            row.summary.key.replace('"', "\"\""),
            stats.call_count,
            stats.avg_ms,
            stats.p95_ms,
            stats.error_rate_pct,
            stats.min_ms,
            stats.max_ms
        ));
    }
    let _ = std::fs::write(handle.path(), body);
}

async fn export_analytics_csv(key: String, stats: crate::stats::ApiEndpointRangeStats) {
    let dialog = rfd::AsyncFileDialog::new()
        .add_filter("CSV", &["csv"])
        .set_file_name("analytics-endpoint.csv");
    let Some(handle) = dialog.save_file().await else {
        return;
    };
    let body = format!(
        "endpoint,calls,avg_ms,p95_ms,error_rate_pct,min_ms,max_ms\n\"{}\",{},{:.2},{:.2},{:.2},{:.2},{:.2}\n",
        key.replace('"', "\"\""),
        stats.call_count,
        stats.avg_ms,
        stats.p95_ms,
        stats.error_rate_pct,
        stats.min_ms,
        stats.max_ms
    );
    let _ = std::fs::write(handle.path(), body);
}

#[component]
fn AnalyticsStat(label: String, value: String) -> Element {
    rsx! {
        div { class: "analytics-stat",
            span { class: "analytics-stat-label", "{label}" }
            span { class: "analytics-stat-value", "{value}" }
        }
    }
}
