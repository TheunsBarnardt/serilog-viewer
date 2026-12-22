//! Serilog Data Grid view — all core fields + every Properties key.
//! Layout inspired by [Rust/UI Data Grid](https://rust-ui.com/docs/components/data-grid).

use crate::data_grid::{
    DataGridToolbar, Grid, GridBody, GridCell, GridCellContent, GridHeaderCell, GridRow,
    GridWrapper, SortDirection,
};
use crate::export_xlsx::{default_events_xlsx_name, write_events_xlsx};
use crate::filter::{matches_text, LogFilters};
use crate::model::{LogEntry, LogLevel};
use crate::prefs::{
    load_ui_prefs, reorder_columns, resolve_column_order, save_grid_prefs, swap_columns,
};
use dioxus::prelude::*;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

const CORE_COLUMNS: &[SerilogColumn] = &[
    SerilogColumn::Timestamp,
    SerilogColumn::Level,
    SerilogColumn::Message,
    SerilogColumn::MessageTemplate,
    SerilogColumn::Exception,
    SerilogColumn::TraceId,
    SerilogColumn::SpanId,
    SerilogColumn::SourceFile,
];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SerilogColumn {
    Timestamp,
    Level,
    Message,
    MessageTemplate,
    Exception,
    TraceId,
    SpanId,
    SourceFile,
    Property(String),
}

impl SerilogColumn {
    pub fn id(&self) -> String {
        match self {
            Self::Timestamp => "Timestamp".into(),
            Self::Level => "Level".into(),
            Self::Message => "Message".into(),
            Self::MessageTemplate => "MessageTemplate".into(),
            Self::Exception => "Exception".into(),
            Self::TraceId => "TraceId".into(),
            Self::SpanId => "SpanId".into(),
            Self::SourceFile => "SourceFile".into(),
            Self::Property(name) => format!("prop:{name}"),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Timestamp => "Timestamp".into(),
            Self::Level => "Level".into(),
            Self::Message => "Message".into(),
            Self::MessageTemplate => "MessageTemplate".into(),
            Self::Exception => "Exception".into(),
            Self::TraceId => "TraceId".into(),
            Self::SpanId => "SpanId".into(),
            Self::SourceFile => "SourceFile".into(),
            Self::Property(name) => name.clone(),
        }
    }

    pub fn width_px(&self) -> i32 {
        match self {
            Self::Timestamp => 190,
            Self::Level => 110,
            Self::Message => 320,
            Self::MessageTemplate => 280,
            Self::Exception => 260,
            Self::TraceId | Self::SpanId => 160,
            Self::SourceFile => 180,
            Self::Property(name) => match name.as_str() {
                "RequestPath" | "Path" | "Url" | "Uri" => 260,
                "SourceContext" => 280,
                "RequestMethod" | "Method" | "StatusCode" | "Elapsed" => 110,
                _ => 160,
            },
        }
    }

    pub fn pinned(&self) -> bool {
        matches!(self, Self::Timestamp | Self::Level)
    }

    /// True for RequestMethod / Method property columns (Postman-style badges).
    pub fn is_http_method(&self) -> bool {
        matches!(
            self,
            Self::Property(name)
                if matches!(
                    name.as_str(),
                    "RequestMethod" | "Method" | "ClientRequestMethod" | "HttpMethod"
                )
        )
    }

    /// True for StatusCode / Edge / Origin status property columns.
    pub fn is_http_status(&self) -> bool {
        matches!(
            self,
            Self::Property(name)
                if matches!(
                    name.as_str(),
                    "StatusCode"
                        | "EdgeResponseStatus"
                        | "EdgeStatus"
                        | "Edge"
                        | "OriginResponseStatus"
                        | "OriginStatus"
                        | "Origin"
                )
        )
    }

    pub fn cell_value(&self, entry: &LogEntry) -> String {
        match self {
            Self::Timestamp => entry.timestamp_display(),
            Self::Level => entry.level.as_str().to_string(),
            Self::Message => entry.message.clone(),
            Self::MessageTemplate => entry.message_template.clone(),
            Self::Exception => entry.exception.clone().unwrap_or_default(),
            Self::TraceId => entry.trace_id.clone().unwrap_or_default(),
            Self::SpanId => entry.span_id.clone().unwrap_or_default(),
            Self::SourceFile => entry
                .source_file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_else(|| entry.source_file.to_str().unwrap_or(""))
                .to_string(),
            Self::Property(name) => entry
                .properties
                .get(name)
                .map(format_json_value)
                .unwrap_or_default(),
        }
    }
}

/// Core Serilog fields first, then every distinct Properties key (sorted).
pub fn discover_serilog_columns(entries: &[LogEntry]) -> Vec<SerilogColumn> {
    let mut prop_keys = BTreeSet::new();
    for entry in entries {
        for key in entry.properties.keys() {
            prop_keys.insert(key.clone());
        }
    }

    let mut cols: Vec<SerilogColumn> = CORE_COLUMNS.to_vec();
    cols.extend(prop_keys.into_iter().map(SerilogColumn::Property));
    cols
}

fn format_json_value(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Postman-style HTTP method color class (`method-get`, `method-post`, …).
fn http_method_css_class(method: &str) -> &'static str {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" => "method-get",
        "POST" => "method-post",
        "PUT" => "method-put",
        "PATCH" => "method-patch",
        "DELETE" => "method-delete",
        "HEAD" => "method-head",
        "OPTIONS" => "method-options",
        _ => "method-other",
    }
}

/// HTTP status color class by family (`status-2xx`, `status-4xx`, …).
fn http_status_css_class(status: &str) -> &'static str {
    let code = status
        .trim()
        .parse::<i64>()
        .ok()
        .or_else(|| {
            status
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .ok()
        });
    match code {
        Some(c) if (100..200).contains(&c) => "status-1xx",
        Some(c) if (200..300).contains(&c) => "status-2xx",
        Some(c) if (300..400).contains(&c) => "status-3xx",
        Some(c) if (400..500).contains(&c) => "status-4xx",
        Some(c) if (500..600).contains(&c) => "status-5xx",
        _ => "status-other",
    }
}

fn default_column_order(columns: &[SerilogColumn]) -> Vec<String> {
    columns.iter().map(SerilogColumn::id).collect()
}

fn columns_in_order(all: &[SerilogColumn], order: &[String]) -> Vec<SerilogColumn> {
    let mut by_id: HashMap<String, SerilogColumn> =
        all.iter().map(|c| (c.id(), c.clone())).collect();
    order
        .iter()
        .filter_map(|id| by_id.remove(id))
        .collect()
}

fn sort_indices(
    entries: &[LogEntry],
    indices: &[usize],
    column: &SerilogColumn,
    direction: SortDirection,
) -> Vec<usize> {
    if direction == SortDirection::None {
        return indices.to_vec();
    }
    let mut sorted = indices.to_vec();
    sorted.sort_by(|&a, &b| {
        let left = column.cell_value(&entries[a]);
        let right = column.cell_value(&entries[b]);
        let ord = left.cmp(&right);
        match direction {
            SortDirection::Asc => ord,
            SortDirection::Desc => ord.reverse(),
            SortDirection::None => std::cmp::Ordering::Equal,
        }
    });
    sorted
}

fn apply_row_filters(
    entries: &[LogEntry],
    indices: &[usize],
    columns: &[SerilogColumn],
    row_filters: &HashMap<String, String>,
) -> Vec<usize> {
    if row_filters.values().all(|v| v.trim().is_empty()) {
        return indices.to_vec();
    }
    indices
        .iter()
        .copied()
        .filter(|&idx| {
            let entry = &entries[idx];
            columns.iter().all(|col| {
                let Some(pattern) = row_filters.get(&col.id()) else {
                    return true;
                };
                if pattern.trim().is_empty() {
                    return true;
                }
                matches_text(pattern, &col.cell_value(entry))
            })
        })
        .collect()
}

const MIN_COL_WIDTH: i32 = 64;
const MAX_COL_WIDTH: i32 = 900;

fn resolved_width(col: &SerilogColumn, widths: &HashMap<String, i32>) -> i32 {
    widths
        .get(&col.id())
        .copied()
        .unwrap_or_else(|| col.width_px())
        .clamp(MIN_COL_WIDTH, MAX_COL_WIDTH)
}

fn pinned_left(
    visible: &[SerilogColumn],
    target: &SerilogColumn,
    widths: &HashMap<String, i32>,
) -> i32 {
    let mut left = 0;
    for col in visible {
        if col == target {
            break;
        }
        if col.pinned() {
            left += resolved_width(col, widths);
        }
    }
    left
}

fn cell_style(col: &SerilogColumn, visible: &[SerilogColumn], widths: &HashMap<String, i32>) -> String {
    let width = resolved_width(col, widths);
    if col.pinned() {
        let left = pinned_left(visible, col, widths);
        format!("width:{width}px;min-width:{width}px;max-width:{width}px;left:{left}px;")
    } else {
        format!("width:{width}px;min-width:{width}px;max-width:{width}px;")
    }
}

#[component]
pub fn SerilogDataGridPanel(
    entries: Arc<Vec<LogEntry>>,
    indices: Arc<Vec<usize>>,
    loaded_count: usize,
    selected_id: Option<usize>,
    filters: LogFilters,
    on_filters: EventHandler<LogFilters>,
    on_select: EventHandler<usize>,
    on_status: EventHandler<String>,
) -> Element {
    let initial_prefs = use_hook(|| Arc::new(load_ui_prefs()));

    let all_columns = use_memo({
        let entries = entries.clone();
        move || Arc::new(discover_serilog_columns(&entries))
    });

    let mut column_order = use_signal({
        let entries = entries.clone();
        let prefs = initial_prefs.clone();
        move || {
            let cols = discover_serilog_columns(&entries);
            let available: HashSet<String> = cols.iter().map(SerilogColumn::id).collect();
            resolve_column_order(
                &available,
                prefs.visible_columns.as_deref(),
                default_column_order(&cols),
            )
        }
    });
    let mut sort_col = use_signal(|| None::<SerilogColumn>);
    let mut sort_dir = use_signal(SortDirection::default);
    let mut show_column_picker = use_signal(|| false);
    let mut row_filters = use_signal(HashMap::<String, String>::new);
    let mut col_widths = use_signal({
        let prefs = initial_prefs.clone();
        move || prefs.column_widths.clone()
    });
    // (column id, start client X, start width px)
    let mut resize_drag = use_signal(|| None::<(String, f64, i32)>);
    let mut column_drag = use_signal(|| None::<String>);
    // Suppress the synthetic click that often follows an HTML5 drag so sort
    // does not toggle after a reorder.
    let mut suppress_header_click = use_signal(|| false);
    let mut page_size = use_signal({
        let prefs = initial_prefs.clone();
        move || prefs.page_size
    }); // None = all
    let mut page = use_signal(|| 0usize);

    // Keep remembered order when new property columns appear; append unknowns,
    // reset only if nothing currently selected is available in this dataset.
    use_effect(move || {
        let cols = all_columns();
        let available: HashSet<String> = cols.iter().map(SerilogColumn::id).collect();
        column_order.with_mut(|order| {
            let next = if !order.iter().any(|id| available.contains(id)) {
                default_column_order(&cols)
            } else {
                resolve_column_order(
                    &available,
                    Some(order.as_slice()),
                    default_column_order(&cols),
                )
            };
            if *order != next {
                *order = next;
            }
        });
    });

    let widths = col_widths();

    let visible_columns = columns_in_order(&all_columns(), &column_order());

    // Recompute every render from current props — do not capture indices in a memo
    // (that froze the first unfiltered set and made level filters appear broken).
    let display_indices = {
        let filtered = apply_row_filters(&entries, &indices, &visible_columns, &row_filters());
        match (sort_col(), sort_dir()) {
            (Some(ref c), dir) if dir != SortDirection::None => {
                Arc::new(sort_indices(&entries, &filtered, c, dir))
            }
            _ => Arc::new(filtered),
        }
    };

    let matching = display_indices.len();
    let size_opt = page_size();
    let page_len = size_opt.unwrap_or(matching.max(1)).max(1);
    let page_count = if matching == 0 {
        1
    } else {
        matching.div_ceil(page_len)
    };
    let current_page = page().min(page_count.saturating_sub(1));
    let page_start = current_page.saturating_mul(page_len);
    let page_end = (page_start + page_len).min(matching);
    let page_indices = if matching == 0 {
        &[][..]
    } else {
        &display_indices[page_start..page_end]
    };
    let range_label = if matching == 0 {
        "0–0".to_string()
    } else {
        format!("{}–{}", page_start + 1, page_end)
    };

    let colcount = visible_columns.len() as i32;
    let rowcount = page_indices.len() as i32 + 2; // header + filter row
    let property_count = all_columns()
        .iter()
        .filter(|c| matches!(c, SerilogColumn::Property(_)))
        .count();

    let grid_template = visible_columns
        .iter()
        .map(|c| format!("{}px", resolved_width(c, &widths)))
        .collect::<Vec<_>>()
        .join(" ");

    let row_filters_active = row_filters()
        .values()
        .any(|v| !v.trim().is_empty());
    let drill_summary = filters.drill_summary();
    let resizing = resize_drag().is_some();
    let wrapper_class = if resizing {
        "dg-events dg-col-resizing".to_string()
    } else {
        "dg-events".to_string()
    };

    let export_entries = entries.clone();
    let export_indices = display_indices.clone();
    let export_columns = visible_columns.clone();

    rsx! {
        div { class: "panel card events-panel dg-panel",
            div { class: "panel-header",
                span { "Events" }
                span { class: "muted",
                    "{range_label} of {matching} · {loaded_count} loaded · {property_count} property column(s)"
                }
            }

            if let Some(summary) = drill_summary.clone() {
                div { class: "events-drill-filter",
                    span { class: "events-drill-label", "Active filter" }
                    span { class: "events-drill-summary", title: "{summary}", "{summary}" }
                    button {
                        class: "btn btn-grid",
                        onclick: move |_| {
                            page.set(0);
                            row_filters.set(HashMap::new());
                            on_filters.call(LogFilters::default());
                        },
                        "Clear filter"
                    }
                }
            }

            div { class: "events-filter dg-level-filter",
                div { class: "level-toggles",
                    for level in LogLevel::all_known() {
                        {
                            let name = level.as_str().to_string();
                            let active = filters.levels.contains(&name);
                            let class = if active {
                                format!("badge level-filter-btn active {}", level.css_class())
                            } else {
                                format!("badge level-filter-btn {}", level.css_class())
                            };
                            let name_click = name.clone();
                            let current = filters.clone();
                            rsx! {
                                button {
                                    class: "{class}",
                                    onclick: move |_| {
                                        let mut next = current.clone();
                                        if next.levels.contains(&name_click) {
                                            next.levels.remove(&name_click);
                                        } else {
                                            next.levels.insert(name_click.clone());
                                        }
                                        page.set(0);
                                        on_filters.call(next);
                                    },
                                    "{name}"
                                }
                            }
                        }
                    }
                }
                DataGridToolbar { class: "dg-toolbar-inline".to_string(),
                    button {
                        class: "btn btn-grid",
                        onclick: move |_| {
                            let next = default_column_order(&all_columns());
                            column_order.set(next.clone());
                            save_grid_prefs(&next, page_size(), &col_widths());
                        },
                        "Show all"
                    }
                    button {
                        class: "btn btn-grid",
                        onclick: move |_| {
                            let next: Vec<String> =
                                CORE_COLUMNS.iter().map(SerilogColumn::id).collect();
                            column_order.set(next.clone());
                            save_grid_prefs(&next, page_size(), &col_widths());
                        },
                        "Core only"
                    }
                    button {
                        class: if show_column_picker() { "btn btn-grid btn-primary" } else { "btn btn-grid" },
                        onclick: move |_| {
                            show_column_picker.with_mut(|v| *v = !*v);
                        },
                        "Columns ({colcount})"
                    }
                    if row_filters_active {
                        button {
                            class: "btn btn-grid",
                            onclick: move |_| {
                                row_filters.set(HashMap::new());
                                page.set(0);
                            },
                            "Clear row filters"
                        }
                    }
                    button {
                        class: "btn btn-grid btn-primary",
                        title: "Export the current Events rows and visible columns to Excel",
                        disabled: matching == 0,
                        onclick: move |_| {
                            let entries = export_entries.clone();
                            let indices = export_indices.clone();
                            let columns = export_columns.clone();
                            spawn(async move {
                                on_status.call("Choose where to save the Events Excel file…".into());
                                let dialog = rfd::AsyncFileDialog::new()
                                    .add_filter("Excel", &["xlsx"])
                                    .set_file_name(&default_events_xlsx_name())
                                    .set_title("Export Events to Excel");
                                if let Some(handle) = dialog.save_file().await {
                                    let path = handle.path().to_path_buf();
                                    on_status.call("Writing Events Excel file…".into());
                                    let result = tokio::task::spawn_blocking(move || {
                                        write_events_xlsx(&path, &entries, &indices, &columns)
                                            .map(|_| path)
                                    })
                                    .await;
                                    match result {
                                        Ok(Ok(saved)) => {
                                            on_status.call(format!(
                                                "Events Excel saved: {}",
                                                saved.display()
                                            ));
                                            let _ = webbrowser::open(&saved.display().to_string());
                                        }
                                        Ok(Err(err)) => on_status.call(err),
                                        Err(err) => {
                                            on_status.call(format!("Excel export failed: {err}"))
                                        }
                                    }
                                } else {
                                    on_status.call("Excel export cancelled.".into());
                                }
                            });
                        },
                        "Export Excel"
                    }
                }
            }

            if show_column_picker() {
                {
                    let order = column_order();
                    let order_set: HashSet<String> = order.iter().cloned().collect();
                    let hidden: Vec<SerilogColumn> = all_columns()
                        .iter()
                        .filter(|c| !order_set.contains(&c.id()))
                        .cloned()
                        .collect();
                    let ordered_cols = columns_in_order(&all_columns(), &order);
                    rsx! {
                        div { class: "dg-column-picker",
                            p { class: "dg-column-picker-hint muted",
                                "Drag headers to reorder · use ← → here, or toggle visibility"
                            }
                            for (idx, col) in ordered_cols.iter().enumerate() {
                                {
                                    let id = col.id();
                                    let label = col.label();
                                    let id_toggle = id.clone();
                                    let id_left = id.clone();
                                    let id_right = id.clone();
                                    let neighbor_left =
                                        idx.checked_sub(1).map(|i| ordered_cols[i].id());
                                    let neighbor_right =
                                        ordered_cols.get(idx + 1).map(SerilogColumn::id);
                                    let can_left = neighbor_left.is_some();
                                    let can_right = neighbor_right.is_some();
                                    rsx! {
                                        div {
                                            key: "{id}",
                                            class: "dg-col-chip active dg-col-chip-row",
                                            label { class: "dg-col-chip-check",
                                                input {
                                                    type: "checkbox",
                                                    checked: true,
                                                    onchange: move |_| {
                                                        column_order.with_mut(|order| {
                                                            if order.len() > 1 {
                                                                order.retain(|x| x != &id_toggle);
                                                            }
                                                        });
                                                        save_grid_prefs(
                                                            &column_order(),
                                                            page_size(),
                                                            &col_widths(),
                                                        );
                                                    },
                                                }
                                                span { "{label}" }
                                            }
                                            div { class: "dg-col-move",
                                                button {
                                                    r#type: "button",
                                                    class: "btn btn-grid dg-col-move-btn",
                                                    disabled: !can_left,
                                                    title: "Move left",
                                                    onclick: move |e| {
                                                        e.stop_propagation();
                                                        if let Some(other) = neighbor_left.clone() {
                                                            column_order.with_mut(|order| {
                                                                swap_columns(order, &id_left, &other);
                                                            });
                                                            save_grid_prefs(
                                                                &column_order(),
                                                                page_size(),
                                                                &col_widths(),
                                                            );
                                                        }
                                                    },
                                                    "←"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "btn btn-grid dg-col-move-btn",
                                                    disabled: !can_right,
                                                    title: "Move right",
                                                    onclick: move |e| {
                                                        e.stop_propagation();
                                                        if let Some(other) = neighbor_right.clone() {
                                                            column_order.with_mut(|order| {
                                                                swap_columns(order, &id_right, &other);
                                                            });
                                                            save_grid_prefs(
                                                                &column_order(),
                                                                page_size(),
                                                                &col_widths(),
                                                            );
                                                        }
                                                    },
                                                    "→"
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            for col in hidden.iter() {
                                {
                                    let id = col.id();
                                    let label = col.label();
                                    let id_toggle = id.clone();
                                    rsx! {
                                        label {
                                            key: "{id}",
                                            class: "dg-col-chip",
                                            input {
                                                type: "checkbox",
                                                checked: false,
                                                onchange: move |_| {
                                                    column_order.with_mut(|order| {
                                                        if !order.iter().any(|x| x == &id_toggle) {
                                                            order.push(id_toggle.clone());
                                                        }
                                                    });
                                                    save_grid_prefs(
                                                        &column_order(),
                                                        page_size(),
                                                        &col_widths(),
                                                    );
                                                },
                                            }
                                            span { "{label}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            div {
                class: "{wrapper_class}",
                onmousemove: move |e| {
                    let Some((id, start_x, start_w)) = resize_drag() else {
                        return;
                    };
                    let dx = e.client_coordinates().x - start_x;
                    let new_w = (start_w as f64 + dx).round() as i32;
                    let new_w = new_w.clamp(MIN_COL_WIDTH, MAX_COL_WIDTH);
                    col_widths.with_mut(|map| {
                        map.insert(id, new_w);
                    });
                },
                onmouseup: move |_| {
                    if resize_drag().is_some() {
                        resize_drag.set(None);
                        save_grid_prefs(&column_order(), page_size(), &col_widths());
                    }
                },
                onmouseleave: move |_| {
                    if resize_drag().is_some() {
                        resize_drag.set(None);
                        save_grid_prefs(&column_order(), page_size(), &col_widths());
                    }
                },
                GridWrapper { class: "".to_string(),
                    Grid {
                        class: "dg-events-grid".to_string(),
                        style: format!("--dg-template: {grid_template};"),
                        rowcount,
                        colcount,
                        GridRow { class: "dg-header-row".to_string(),
                            for col in visible_columns.iter() {
                                {
                                    let col = col.clone();
                                    let col_id = col.id();
                                    let drag_from = col_id.clone();
                                    let drop_on = col_id.clone();
                                    let pinned = col.pinned();
                                    let label = col.label();
                                    let active = sort_col().as_ref() == Some(&col);
                                    let dragging = column_drag().as_deref() == Some(col_id.as_str());
                                    let dir = if active { sort_dir() } else { SortDirection::None };
                                    let indicator = dir.indicator();
                                    let aria = dir.aria_sort();
                                    let width = resolved_width(&col, &widths);
                                    let style = cell_style(&col, &visible_columns, &widths);
                                    let resize_id = col_id.clone();
                                    let reset_id = col_id.clone();
                                    let header_class = if dragging {
                                        "dg-sortable dg-col-dragging".to_string()
                                    } else {
                                        "dg-sortable dg-col-draggable".to_string()
                                    };
                                    rsx! {
                                        GridHeaderCell {
                                            key: "{col_id}",
                                            class: "{header_class}",
                                            pinned,
                                            style,
                                            draggable: true,
                                            ondragstart: move |_| {
                                                if resize_drag().is_some() {
                                                    return;
                                                }
                                                suppress_header_click.set(false);
                                                column_drag.set(Some(drag_from.clone()));
                                            },
                                            ondragover: move |e: DragEvent| {
                                                e.prevent_default();
                                            },
                                            ondrop: move |e: DragEvent| {
                                                e.prevent_default();
                                                let Some(from) = column_drag() else {
                                                    return;
                                                };
                                                column_order.with_mut(|order| {
                                                    reorder_columns(order, &from, &drop_on);
                                                });
                                                column_drag.set(None);
                                                suppress_header_click.set(true);
                                                save_grid_prefs(
                                                    &column_order(),
                                                    page_size(),
                                                    &col_widths(),
                                                );
                                            },
                                            ondragend: move |_| {
                                                if column_drag().is_some() {
                                                    // Drag cancelled or dropped without landing —
                                                    // still suppress the trailing click.
                                                    suppress_header_click.set(true);
                                                }
                                                column_drag.set(None);
                                            },
                                            button {
                                                class: "dg-sort-btn",
                                                title: "Click to sort · drag header to reorder",
                                                "aria-sort": aria,
                                                onclick: move |_| {
                                                    if resize_drag().is_some() || column_drag().is_some() {
                                                        return;
                                                    }
                                                    if suppress_header_click() {
                                                        suppress_header_click.set(false);
                                                        return;
                                                    }
                                                    if sort_col().as_ref() == Some(&col) {
                                                        let next = sort_dir().cycle();
                                                        sort_dir.set(next);
                                                        if next == SortDirection::None {
                                                            sort_col.set(None);
                                                        }
                                                    } else {
                                                        sort_col.set(Some(col.clone()));
                                                        sort_dir.set(SortDirection::Asc);
                                                    }
                                                },
                                                span { "{label}" }
                                                span { class: if active { "dg-sort-ind active" } else { "dg-sort-ind" }, "{indicator}" }
                                            }
                                            div {
                                                class: "dg-col-resizer",
                                                title: "Drag to resize · double-click to reset",
                                                onmousedown: move |e| {
                                                    e.stop_propagation();
                                                    let x = e.client_coordinates().x;
                                                    resize_drag.set(Some((resize_id.clone(), x, width)));
                                                },
                                                ondoubleclick: move |e| {
                                                    e.stop_propagation();
                                                    resize_drag.set(None);
                                                    col_widths.with_mut(|map| {
                                                        map.remove(&reset_id);
                                                    });
                                                    save_grid_prefs(
                                                        &column_order(),
                                                        page_size(),
                                                        &col_widths(),
                                                    );
                                                },
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        GridRow { class: "dg-filter-row".to_string(),
                            for col in visible_columns.iter() {
                                {
                                    let col = col.clone();
                                    let id = col.id();
                                    let pinned = col.pinned();
                                    let style = cell_style(&col, &visible_columns, &widths);
                                    let value = row_filters()
                                        .get(&id)
                                        .cloned()
                                        .unwrap_or_default();
                                    let id_key = id.clone();
                                    rsx! {
                                        GridHeaderCell {
                                            class: "dg-filter-cell".to_string(),
                                            pinned,
                                            style,
                                            input {
                                                class: "input input-col-filter",
                                                placeholder: "Filter…",
                                                title: "Column filter — supports * and ?",
                                                value: "{value}",
                                                oninput: move |e| {
                                                    let text = e.value();
                                                    row_filters.with_mut(|map| {
                                                        if text.trim().is_empty() {
                                                            map.remove(&id_key);
                                                        } else {
                                                            map.insert(id_key.clone(), text);
                                                        }
                                                    });
                                                },
                                                onclick: move |e| e.stop_propagation(),
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        GridBody {
                            if matching == 0 {
                                div { class: "dg-empty", "No events match this filter." }
                            } else {
                                for &idx in page_indices.iter() {
                                    {
                                        let entry = &entries[idx];
                                        let id = entry.id;
                                        let selected = selected_id == Some(id);
                                        let data_state = if selected {
                                            "selected".to_string()
                                        } else {
                                            String::new()
                                        };
                                        let cols = visible_columns.clone();
                                        rsx! {
                                            GridRow {
                                                data_state,
                                                onclick: move |_| on_select.call(id),
                                                for col in cols.into_iter() {
                                                    {
                                                        let pinned = col.pinned();
                                                        let value = col.cell_value(entry);
                                                        let title = value.clone();
                                                        let style = cell_style(&col, &visible_columns, &widths);
                                                        let level_badge = matches!(col, SerilogColumn::Level);
                                                        let method_badge = col.is_http_method() && !value.is_empty();
                                                        let status_badge = col.is_http_status() && !value.is_empty();
                                                        let badge_class = if level_badge {
                                                            format!("badge {}", entry.level.css_class())
                                                        } else if method_badge {
                                                            format!("badge method {}", http_method_css_class(&value))
                                                        } else if status_badge {
                                                            format!(
                                                                "badge status {}",
                                                                http_status_css_class(&value)
                                                            )
                                                        } else {
                                                            String::new()
                                                        };
                                                        let badge_text = if level_badge {
                                                            entry.level.as_str().to_string()
                                                        } else if method_badge {
                                                            value.to_uppercase()
                                                        } else if status_badge {
                                                            value.clone()
                                                        } else {
                                                            String::new()
                                                        };
                                                        rsx! {
                                                            GridCell {
                                                                pinned,
                                                                style,
                                                                title,
                                                                if level_badge || method_badge || status_badge {
                                                                    span { class: "{badge_class}", "{badge_text}" }
                                                                } else {
                                                                    GridCellContent { "{value}" }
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
                        }
                    }
                }
            }

            div { class: "dg-pager",
                div { class: "dg-pager-size",
                    span { class: "muted", "Rows" }
                    for &size in &[50usize, 100, 200] {
                        {
                            let selected = page_size() == Some(size);
                            rsx! {
                                button {
                                    class: if selected { "btn btn-grid btn-primary" } else { "btn btn-grid" },
                                    onclick: move |_| {
                                        page_size.set(Some(size));
                                        page.set(0);
                                        save_grid_prefs(&column_order(), Some(size), &col_widths());
                                    },
                                    "{size}"
                                }
                            }
                        }
                    }
                    {
                        let selected = page_size().is_none();
                        rsx! {
                            button {
                                class: if selected { "btn btn-grid btn-primary" } else { "btn btn-grid" },
                                onclick: move |_| {
                                    page_size.set(None);
                                    page.set(0);
                                    save_grid_prefs(&column_order(), None, &col_widths());
                                },
                                "All"
                            }
                        }
                    }
                }
                div { class: "dg-pager-nav",
                    span { class: "muted", "{range_label} of {matching}" }
                    button {
                        class: "btn btn-grid",
                        disabled: current_page == 0,
                        onclick: move |_| {
                            page.with_mut(|p| *p = p.saturating_sub(1));
                        },
                        "Prev"
                    }
                    span { class: "dg-pager-page",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LogLevel;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn entry_with_props(props: BTreeMap<String, Value>) -> LogEntry {
        LogEntry {
            id: 0,
            timestamp: None,
            level: LogLevel::Information,
            message_template: "t".into(),
            message: "m".into(),
            exception: None,
            properties: props,
            trace_id: None,
            span_id: None,
            source_file: PathBuf::from("a.json"),
            raw: json!({}),
        }
    }

    #[test]
    fn discovers_core_and_property_columns() {
        let mut props = BTreeMap::new();
        props.insert("RequestMethod".into(), json!("GET"));
        props.insert("StatusCode".into(), json!(200));
        let cols = discover_serilog_columns(&[entry_with_props(props)]);
        assert!(cols.iter().any(|c| matches!(c, SerilogColumn::Timestamp)));
        assert!(
            cols.iter()
                .any(|c| matches!(c, SerilogColumn::Property(n) if n == "RequestMethod"))
        );
        assert!(
            cols.iter()
                .any(|c| matches!(c, SerilogColumn::Property(n) if n == "StatusCode"))
        );
    }

    #[test]
    fn row_filters_match_message() {
        let mut a = entry_with_props(BTreeMap::new());
        a.id = 0;
        a.message = "Hosting failed to start".into();
        let mut b = entry_with_props(BTreeMap::new());
        b.id = 1;
        b.message = "User logged in.".into();
        let entries = vec![a, b];
        let cols = vec![SerilogColumn::Message];
        let mut filters = HashMap::new();
        filters.insert("Message".into(), "*host*fail*".into());
        let out = apply_row_filters(&entries, &[0, 1], &cols, &filters);
        assert_eq!(out, vec![0]);
    }
}
