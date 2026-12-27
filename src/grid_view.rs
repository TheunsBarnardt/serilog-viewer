//! Serilog Data Grid view — all core fields + every Properties key.
//! Layout inspired by [Rust/UI Data Grid](https://rust-ui.com/docs/components/data-grid).

use crate::data_grid::{
    DataGridToolbar, Grid, GridBody, GridHeaderCell, GridRow, GridWrapper, SortDirection,
};
use crate::export_xlsx::{default_events_xlsx_name, write_events_xlsx};
use crate::filter::{LogFilters, TextPattern};
use crate::model::{LogEntry, LogLevel};
use crate::json_view::split_search_hits;
use crate::prefs::{
    load_ui_prefs, reorder_columns, resolve_column_order, save_grid_prefs, swap_columns, SavedFilters,
    SavedView,
};
use crate::query::Query;
use crate::redact::redact_text;
use crate::ui::{format_count, Icon};
use dioxus::prelude::*;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Compare loaded buffers by identity so grid memos can react to prop changes
/// without cloning or deep-comparing every event on each render.
#[derive(Clone)]
struct Shared<T: ?Sized>(Arc<T>);

impl<T: ?Sized> PartialEq for Shared<T> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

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

    pub fn cmp_entries(&self, left: &LogEntry, right: &LogEntry) -> std::cmp::Ordering {
        match self {
            Self::Timestamp => left.timestamp.cmp(&right.timestamp),
            Self::Level => left.level.rank().cmp(&right.level.rank()),
            Self::Message => left.message.cmp(&right.message),
            Self::MessageTemplate => left.message_template.cmp(&right.message_template),
            Self::Exception => left
                .exception
                .as_deref()
                .unwrap_or("")
                .cmp(right.exception.as_deref().unwrap_or("")),
            Self::TraceId => left
                .trace_id
                .as_deref()
                .unwrap_or("")
                .cmp(right.trace_id.as_deref().unwrap_or("")),
            Self::SpanId => left
                .span_id
                .as_deref()
                .unwrap_or("")
                .cmp(right.span_id.as_deref().unwrap_or("")),
            Self::SourceFile => left.source_path().cmp(right.source_path()),
            Self::Property(name) => cmp_property(left, right, name),
        }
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
            Self::SourceFile => entry.source_label(),
            Self::Property(name) => entry
                .properties
                .get(name)
                .map(format_json_value)
                .unwrap_or_default(),
        }
    }
}

/// Keep the current column list when new events do not add property keys.
pub fn merge_serilog_columns(existing: &[SerilogColumn], entries: &[LogEntry]) -> Vec<SerilogColumn> {
    let mut known: BTreeSet<String> = existing
        .iter()
        .filter_map(|col| match col {
            SerilogColumn::Property(name) => Some(name.clone()),
            _ => None,
        })
        .collect();
    let mut extra = Vec::new();
    for entry in entries {
        for key in entry.properties.keys() {
            if known.insert(key.clone()) {
                extra.push(key.clone());
            }
        }
    }
    if extra.is_empty() {
        return existing.to_vec();
    }
    extra.sort();
    let mut cols = existing.to_vec();
    cols.extend(extra.into_iter().map(SerilogColumn::Property));
    cols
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
pub(crate) fn http_method_css_class(method: &str) -> &'static str {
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
pub(crate) fn http_status_css_class(status: &str) -> &'static str {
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

fn cmp_property(left: &LogEntry, right: &LogEntry, name: &str) -> std::cmp::Ordering {
    let lv = left.properties.get(name);
    let rv = right.properties.get(name);
    match (lv, rv) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (Some(a), Some(b)) => {
            if let (Some(na), Some(nb)) = (json_f64(a), json_f64(b)) {
                na.partial_cmp(&nb).unwrap_or(std::cmp::Ordering::Equal)
            } else {
                format_json_value(a).cmp(&format_json_value(b))
            }
        }
    }
}

fn json_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// Keep only indices that still point at a loaded event. A date change or
/// reload can shrink the list while the grid still holds the previous rows.
pub(crate) fn indices_in_range(entries_len: usize, indices: Arc<Vec<usize>>) -> Arc<Vec<usize>> {
    if indices.iter().all(|&idx| idx < entries_len) {
        indices
    } else {
        Arc::new(
            indices
                .iter()
                .copied()
                .filter(|&idx| idx < entries_len)
                .collect(),
        )
    }
}

pub(crate) fn sort_indices(
    entries: &[LogEntry],
    indices: &[usize],
    column: &SerilogColumn,
    direction: SortDirection,
) -> Vec<usize> {
    let mut sorted: Vec<usize> = indices
        .iter()
        .copied()
        .filter(|&idx| idx < entries.len())
        .collect();
    if direction == SortDirection::None {
        return sorted;
    }
    sorted.sort_by(|&a, &b| {
        let ord = column.cmp_entries(&entries[a], &entries[b]);
        match direction {
            SortDirection::Asc => ord,
            SortDirection::Desc => ord.reverse(),
            SortDirection::None => std::cmp::Ordering::Equal,
        }
    });
    sorted
}

pub(crate) fn apply_row_filters(
    entries: &[LogEntry],
    indices: &[usize],
    columns: &[SerilogColumn],
    row_filters: &HashMap<String, String>,
) -> Vec<usize> {
    if row_filters.values().all(|v| v.trim().is_empty()) {
        return indices.to_vec();
    }
    let prepared: Vec<(SerilogColumn, TextPattern)> = columns
        .iter()
        .filter_map(|col| {
            let pattern = row_filters.get(&col.id())?;
            if pattern.trim().is_empty() {
                None
            } else {
                Some((col.clone(), TextPattern::parse(pattern)))
            }
        })
        .collect();
    indices
        .iter()
        .copied()
        .filter(|&idx| {
            let Some(entry) = entries.get(idx) else {
                return false;
            };
            prepared
                .iter()
                .all(|(col, pattern)| pattern.is_match(&col.cell_value(entry)))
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

fn column_styles(visible: &[SerilogColumn], widths: &HashMap<String, i32>) -> Vec<String> {
    visible
        .iter()
        .enumerate()
        .map(|(i, col)| format!("{}grid-column:{};", cell_style(col, visible, widths), i + 1))
        .collect()
}

/// Columns that should be in the DOM: every pinned column, plus unpinned
/// columns that overlap the horizontal viewport.
fn rendered_column_indices(
    visible: &[SerilogColumn],
    widths: &HashMap<String, i32>,
    scroll_left: f64,
    viewport: f64,
) -> Vec<usize> {
    let view_start = (scroll_left - 280.0).max(0.0);
    let view_end = scroll_left + viewport.max(960.0) + 280.0;
    let mut x = 0.0;
    let mut out = Vec::with_capacity(visible.len());
    for (i, col) in visible.iter().enumerate() {
        let width = resolved_width(col, widths) as f64;
        let start = x;
        let end = x + width;
        x = end;
        if col.pinned() || (end >= view_start && start <= view_end) {
            out.push(i);
        }
    }
    if out.is_empty() {
        (0..visible.len()).collect()
    } else {
        out
    }
}

#[component]
pub fn SerilogDataGridPanel(
    entries: Arc<Vec<LogEntry>>,
    columns: Arc<Vec<SerilogColumn>>,
    indices: Arc<Vec<usize>>,
    loaded_count: usize,
    selected_id: Option<usize>,
    filters: LogFilters,
    redact: bool,
    saved_views: Vec<SavedView>,
    on_filters: EventHandler<LogFilters>,
    on_select: EventHandler<usize>,
    on_open_trace: EventHandler<usize>,
    on_save_view: EventHandler<String>,
    on_toggle_bookmark: EventHandler<usize>,
    on_status: EventHandler<String>,
    follow_tick: u32,
) -> Element {
    let initial_prefs = use_hook(|| Arc::new(load_ui_prefs()));

    // Props are not reactive on their own. Subscribe by Arc identity so a new
    // column list or filtered index set actually recomputes the grid.
    let columns_dep = Shared(columns.clone());
    let all_columns = use_memo(use_reactive((&columns_dep,), move |(columns,)| columns.0));

    let mut column_order = use_signal({
        let cols = all_columns();
        let prefs = initial_prefs.clone();
        move || {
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
    let mut row_filters_input = use_signal(HashMap::<String, String>::new);
    let mut row_filters = use_signal(HashMap::<String, String>::new);
    use_effect(move || {
        let pending = row_filters_input();
        spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            if row_filters_input() == pending {
                row_filters.set(pending);
            }
        });
    });
    let mut col_widths = use_signal({
        let prefs = initial_prefs.clone();
        move || prefs.column_widths.clone()
    });
    // (column id, start client X, start width px)
    let mut resize_drag = use_signal(|| None::<(String, f64, i32, i32)>);
    let mut column_drag = use_signal(|| None::<String>);
    // Suppress the synthetic click that often follows an HTML5 drag so sort
    // does not toggle after a reorder.
    let mut suppress_header_click = use_signal(|| false);
    let mut page_size = use_signal({
        let prefs = initial_prefs.clone();
        move || prefs.page_size
    }); // None = all
    let mut page = use_signal(|| 0usize);
    let mut cell_menu = use_signal(|| None::<(usize, String, String)>);
    let view_name = use_signal(String::new);
    let mut show_filters = use_signal(|| false);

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

    let widths = {
        let mut widths = col_widths();
        if let Some((id, _, _, preview_w)) = resize_drag() {
            widths.insert(id, preview_w);
        }
        widths
    };

    let visible_columns = columns_in_order(&all_columns(), &column_order());

    let entries_dep = Shared(entries.clone());
    let indices_dep = Shared(indices.clone());
    let display_indices = use_memo(use_reactive(
        (&entries_dep, &indices_dep),
        move |(entries, indices)| {
            let entries = entries.0;
            let indices = indices_in_range(entries.len(), indices.0);
            let filters_now = row_filters();
            let sort_now = sort_col();
            let dir_now = sort_dir();
            let cols = columns_in_order(&all_columns(), &column_order());
            let no_row_filters = filters_now.values().all(|v| v.trim().is_empty());
            let unsorted = sort_now.is_none() || dir_now == SortDirection::None;
            if no_row_filters && unsorted {
                return indices;
            }
            let filtered = if no_row_filters {
                (*indices).clone()
            } else {
                apply_row_filters(&entries, &indices, &cols, &filters_now)
            };
            match (sort_now, dir_now) {
                (Some(ref c), dir) if dir != SortDirection::None => {
                    Arc::new(sort_indices(&entries, &filtered, c, dir))
                }
                _ => Arc::new(filtered),
            }
        },
    ));
    let display_indices = display_indices();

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

    const ROW_PX: f64 = 34.4;
    let mut scroll_top = use_signal(|| 0.0f64);
    let mut scroll_left = use_signal(|| 0.0f64);
    use_effect(move || {
        if follow_tick == 0 {
            return;
        }
        let last = page_count.saturating_sub(1);
        if *page.peek() != last {
            page.set(last);
        }
        let rows_on_page = if page_size.peek().is_none() {
            matching
        } else {
            page_size.peek().unwrap_or(matching).min(matching)
        };
        scroll_top.set((rows_on_page as f64 * ROW_PX).max(0.0));
        let _ = document::eval(
            "const el = document.querySelector('.dg-events'); if (el) el.scrollTop = el.scrollHeight;",
        );
    });
    let virtualize = page_size().is_none() && page_indices.len() > 80;
    let virt_start = if virtualize {
        ((scroll_top() / ROW_PX) as usize).saturating_sub(10)
    } else {
        0
    };
    let virt_count = if virtualize { 40 } else { page_indices.len() };
    let virt_end = (virt_start + virt_count).min(page_indices.len());
    let visible_rows = if page_indices.is_empty() {
        &[][..]
    } else {
        &page_indices[virt_start.min(page_indices.len())..virt_end]
    };
    let pad_top = virt_start as f64 * ROW_PX;
    let pad_bottom = page_indices.len().saturating_sub(virt_end) as f64 * ROW_PX;
    let cell_styles = column_styles(&visible_columns, &widths);
    let rendered_cols = rendered_column_indices(&visible_columns, &widths, scroll_left(), 1600.0);
    let page_cells: Vec<Vec<String>> = visible_rows
        .iter()
        .map(|&idx| {
            let Some(entry) = entries.get(idx) else {
                return vec![String::new(); rendered_cols.len()];
            };
            rendered_cols
                .iter()
                .map(|&col_i| {
                    let value = visible_columns[col_i].cell_value(entry);
                    if redact {
                        redact_text(&value)
                    } else {
                        value
                    }
                })
                .collect()
        })
        .collect();
    let range_label = if matching == 0 {
        "0–0".to_string()
    } else {
        format!("{}–{}", page_start + 1, page_end)
    };

    let colcount = visible_columns.len() as i32;
    let rowcount = page_indices.len() as i32 + 2; // header + filter row
    let grid_template = visible_columns
        .iter()
        .map(|c| format!("{}px", resolved_width(c, &widths)))
        .collect::<Vec<_>>()
        .join(" ");

    let row_filters_active = row_filters()
        .values()
        .any(|v| !v.trim().is_empty());
    let filtered = filters.drill_summary().is_some() || row_filters_active;
    let advanced_count = advanced_filter_count(&filters);
    let query_error = Query::parse(&filters.query).err();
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
            div { class: "events-toolbar",
                div { class: "search-box",
                    Icon { name: "search" }
                    input {
                        id: "events-search",
                        class: "input",
                        r#type: "search",
                        placeholder: "Search message, properties, exception",
                        title: "Supports * and ? wildcards. Press / to focus",
                        "aria-label": "Search events",
                        value: "{filters.search}",
                        oninput: {
                            let mut next = filters.clone();
                            move |e: FormEvent| { next.search = e.value(); on_filters.call(next.clone()); }
                        },
                    }
                }
                div { class: "level-toggles", role: "group", "aria-label": "Levels",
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
                                    title: if active { "Hide {name}" } else { "Show {name}" },
                                    "aria-pressed": if active { "true" } else { "false" },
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
                        class: if show_filters() { "btn btn-grid is-on" } else { "btn btn-grid" },
                        "aria-expanded": if show_filters() { "true" } else { "false" },
                        onclick: move |_| show_filters.toggle(),
                        Icon { name: "filter" }
                        "More filters"
                        if advanced_count > 0 {
                            span { class: "btn-count", "{advanced_count}" }
                        }
                    }
                    button {
                        class: if show_column_picker() { "btn btn-grid is-on" } else { "btn btn-grid" },
                        "aria-expanded": if show_column_picker() { "true" } else { "false" },
                        onclick: move |_| show_column_picker.toggle(),
                        Icon { name: "columns" }
                        "Columns ({colcount})"
                    }
                    button {
                        class: "btn btn-grid",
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
                        Icon { name: "download" }
                        "Export Excel"
                    }
                }
            }

            if show_filters() {
                AdvancedFilters {
                    filters: filters.clone(),
                    view_name,
                    on_filters,
                    on_save_view,
                }
            }

            EventsQuickBar {
                filters: filters.clone(),
                saved_views: saved_views.clone(),
                selected_id,
                on_filters,
                on_toggle_bookmark,
            }

            if let Some(err) = query_error {
                div { class: "events-query-error", role: "alert", "Check the query: {err}" }
            }

            if filtered {
                div { class: "events-drill-filter",
                    span { class: "events-drill-label", "{format_count(matching)} of {format_count(loaded_count)}" }
                    FilterChips {
                        filters: filters.clone(),
                        row_filters: row_filters(),
                        on_filters,
                        on_clear_row: move |id: String| {
                            row_filters.with_mut(|m| { m.remove(&id); });
                            row_filters_input.with_mut(|m| { m.remove(&id); });
                        },
                    }
                    button {
                        class: "btn btn-grid",
                        onclick: move |_| {
                            page.set(0);
                            row_filters.set(HashMap::new());
                            row_filters_input.set(HashMap::new());
                            on_filters.call(LogFilters::default());
                        },
                        "Clear all"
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
                            div { class: "dg-column-picker-hint muted",
                                span { "Tick to show. Use the arrows here or drag a header to reorder." }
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
                onscroll: move |e| {
                    let next_top = e.scroll_top();
                    let next_left = e.scroll_left();
                    if page_size.peek().is_none() && (scroll_top() - next_top).abs() >= 1.0 {
                        scroll_top.set(next_top);
                    }
                    if (scroll_left() - next_left).abs() >= 8.0 {
                        scroll_left.set(next_left);
                    }
                },
                onmousemove: move |e| {
                    let Some((id, start_x, start_w, _)) = resize_drag() else {
                        return;
                    };
                    let dx = e.client_coordinates().x - start_x;
                    let new_w = (start_w as f64 + dx).round() as i32;
                    let new_w = new_w.clamp(MIN_COL_WIDTH, MAX_COL_WIDTH);
                    resize_drag.set(Some((id, start_x, start_w, new_w)));
                },
                onmouseup: move |_| {
                    if let Some((id, _, _, width)) = resize_drag() {
                        col_widths.with_mut(|map| {
                            map.insert(id, width);
                        });
                        resize_drag.set(None);
                        save_grid_prefs(&column_order(), page_size(), &col_widths());
                    }
                },
                onmouseleave: move |_| {
                    if let Some((id, _, _, width)) = resize_drag() {
                        col_widths.with_mut(|map| {
                            map.insert(id, width);
                        });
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
                            for &col_i in rendered_cols.iter() {
                                {
                                    let col = visible_columns[col_i].clone();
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
                                    let style = cell_styles[col_i].clone();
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
                                                    resize_drag.set(Some((resize_id.clone(), x, width, width)));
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
                            for &col_i in rendered_cols.iter() {
                                {
                                    let col = visible_columns[col_i].clone();
                                    let id = col.id();
                                    let pinned = col.pinned();
                                    let style = cell_styles[col_i].clone();
                                    let value = row_filters_input()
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
                                                    row_filters_input.with_mut(|map| {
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
                                div { class: "dg-empty",
                                    strong { "No events match these filters" }
                                    span { "Remove a filter above, or clear them all." }
                                }
                            } else {
                                if pad_top > 0.0 {
                                    div { class: "dg-virt-pad", style: "height: {pad_top}px;" }
                                }
                                for (row_i, &idx) in visible_rows.iter().enumerate() {
                                    {
                                        let Some(entry) = entries.get(idx) else {
                                            return rsx! {};
                                        };
                                        let id = entry.id;
                                        let selected = selected_id == Some(id);
                                        let data_state = if selected {
                                            "selected".to_string()
                                        } else {
                                            String::new()
                                        };
                                        let cells = page_cells[row_i].clone();
                                        let cols = rendered_cols.clone();
                                        let styles = cell_styles.clone();
                                        let search = filters.search.clone();
                                        rsx! {
                                            GridRow {
                                                class: format!("lvl-{}", entry.level.css_class()),
                                                data_state,
                                                onclick: move |_| on_select.call(id),
                                                for (slot, &col_i) in cols.iter().enumerate() {
                                                    {
                                                        let col = &visible_columns[col_i];
                                                        let pinned = col.pinned();
                                                        let value = cells[slot].clone();
                                                        let title = value.clone();
                                                        let style = styles[col_i].clone();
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
                                                        let col_id = col.id();
                                                        let menu_value = value.clone();
                                                        let needle = search.clone();
                                                        let trace_click = matches!(col, SerilogColumn::TraceId)
                                                            || matches!(col, SerilogColumn::Property(name) if name == "RequestId" || name == "TraceId");
                                                        let cell_class = if pinned {
                                                            "dg-cell dg-pinned"
                                                        } else {
                                                            "dg-cell"
                                                        };
                                                        rsx! {
                                                            div {
                                                                class: "{cell_class}",
                                                                style: "{style}",
                                                                title: "{title}",
                                                                role: "gridcell",
                                                                "data-name": "GridCell",
                                                                onclick: move |evt: MouseEvent| {
                                                                    if trace_click {
                                                                        evt.stop_propagation();
                                                                        on_open_trace.call(id);
                                                                    }
                                                                },
                                                                oncontextmenu: move |evt: MouseEvent| {
                                                                    evt.prevent_default();
                                                                    cell_menu.set(Some((id, col_id.clone(), menu_value.clone())));
                                                                },
                                                                if level_badge || method_badge || status_badge {
                                                                    span { class: "{badge_class}", "{badge_text}" }
                                                                } else if needle.is_empty() {
                                                                    span { class: "dg-cell-content", "{value}" }
                                                                } else {
                                                                    span { class: "dg-cell-content",
                                                                        HighlightText { text: value.clone(), needle }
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
                                if pad_bottom > 0.0 {
                                    div { class: "dg-virt-pad", style: "height: {pad_bottom}px;" }
                                }
                            }
                        }
                    }
                }
            }

            if let Some((row_id, col_id, value)) = cell_menu() {
                div { class: "cell-menu card",
                    p { class: "cell-menu-value", title: "{value}", "{value}" }
                    button {
                        class: "btn btn-grid",
                        onclick: {
                            let col_id = col_id.clone();
                            let value = value.clone();
                            let current = filters.clone();
                            move |_| {
                                let mut next = current.clone();
                                apply_cell_filter(&mut next, &col_id, &value);
                                on_filters.call(next);
                                cell_menu.set(None);
                            }
                        },
                        "Filter to this value"
                    }
                    button {
                        class: "btn btn-grid",
                        onclick: move |_| {
                            on_toggle_bookmark.call(row_id);
                            cell_menu.set(None);
                        },
                        "Bookmark event"
                    }
                    button {
                        class: "btn btn-grid",
                        onclick: move |_| cell_menu.set(None),
                        "Close"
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
                                    class: if selected { "btn btn-grid is-on" } else { "btn btn-grid" },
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
                                class: if selected { "btn btn-grid is-on" } else { "btn btn-grid" },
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
                    span { class: "muted", "{range_label} of {format_count(matching)}" }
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

fn apply_cell_filter(filters: &mut LogFilters, col_id: &str, value: &str) {
    match col_id {
        "Level" => {
            filters.levels.clear();
            filters.levels.insert(value.to_string());
        }
        "Message" | "MessageTemplate" | "Exception" => filters.search = value.to_string(),
        "TraceId" | "SpanId" => filters.correlation_id = value.to_string(),
        "prop:SourceContext" => filters.source_context = value.to_string(),
        "prop:RequestPath" | "prop:Path" => filters.columns.path = value.to_string(),
        "prop:RequestMethod" | "prop:Method" => filters.columns.method = value.to_string(),
        "prop:StatusCode" => filters.columns.edge = value.to_string(),
        other if other.starts_with("prop:") => {
            filters.property_key = other.trim_start_matches("prop:").to_string();
            filters.property_value = value.to_string();
        }
        _ => filters.search = value.to_string(),
    }
}

#[component]
pub fn HighlightText(text: String, needle: String) -> Element {
    let parts = split_search_hits(&text, &needle);
    if parts.iter().all(|(hit, _)| !hit) {
        return rsx! { "{text}" };
    }
    rsx! {
        span {
            for (hit, slice) in parts {
                if hit {
                    mark { class: "hit", "{slice}" }
                } else {
                    "{slice}"
                }
            }
        }
    }
}

#[component]
fn FilterChips(
    filters: LogFilters,
    row_filters: HashMap<String, String>,
    on_filters: EventHandler<LogFilters>,
    on_clear_row: EventHandler<String>,
) -> Element {
    rsx! {
        div { class: "filter-chips",
            if filters.levels.is_empty() {
                Chip { label: "Level: none".to_string(), on_remove: {
                    let mut next = filters.clone();
                    move |_| {
                        next.levels = LogFilters::default().levels;
                        on_filters.call(next.clone());
                    }
                }}
            } else if filters.levels.len() < crate::model::LogLevel::all_known().len() {
                Chip { label: format!("Level: {}", {
                    let mut lv: Vec<_> = filters.levels.iter().cloned().collect();
                    lv.sort();
                    lv.join(", ")
                }), on_remove: {
                    let mut next = filters.clone();
                    move |_| {
                        next.levels = LogFilters::default().levels;
                        on_filters.call(next.clone());
                    }
                }}
            }
            if !filters.search.trim().is_empty() {
                Chip { label: format!("Search: {}", filters.search), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.search.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.source_context.trim().is_empty() {
                Chip { label: format!("Source: {}", filters.source_context), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.source_context.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.date_from.trim().is_empty() || !filters.date_to.trim().is_empty() {
                Chip { label: format!("Date: {} → {}",
                    if filters.date_from.trim().is_empty() { "…" } else { filters.date_from.trim() },
                    if filters.date_to.trim().is_empty() { "…" } else { filters.date_to.trim() }
                ), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.date_from.clear(); next.date_to.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.property_key.trim().is_empty() {
                Chip { label: format!("Property: {}={}", filters.property_key, filters.property_value), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.property_key.clear(); next.property_value.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.tod_from.trim().is_empty() || !filters.tod_to.trim().is_empty() {
                Chip { label: format!("Time: {}–{}",
                    if filters.tod_from.trim().is_empty() { "…" } else { filters.tod_from.trim() },
                    if filters.tod_to.trim().is_empty() { "…" } else { filters.tod_to.trim() }
                ), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.tod_from.clear(); next.tod_to.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.query.trim().is_empty() {
                Chip { label: format!("Query: {}", filters.query), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.query.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.status_family.trim().is_empty() {
                Chip { label: format!("Status: {}", filters.status_family), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.status_family.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.correlation_id.trim().is_empty() {
                Chip { label: format!("Trace: {}", filters.correlation_id), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.correlation_id.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.collection.trim().is_empty() {
                Chip { label: format!("Collection: {}", filters.collection), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.collection.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.tenant_id.trim().is_empty() {
                Chip { label: format!("TenantId: {}", filters.tenant_id), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.tenant_id.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.user_id.trim().is_empty() {
                Chip { label: format!("UserId: {}", filters.user_id), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.user_id.clear(); on_filters.call(next.clone()); }
                }}
            }
            if let Some(events) = &filters.events {
                Chip { label: events.label.clone(), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.events = None; on_filters.call(next.clone()); }
                }}
            }
            if filters.bookmarked_only {
                Chip { label: "Bookmarks".to_string(), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.bookmarked_only = false; on_filters.call(next.clone()); }
                }}
            }
            if !filters.columns.method.trim().is_empty() {
                Chip { label: format!("Method: {}", filters.columns.method), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.columns.method.clear(); on_filters.call(next.clone()); }
                }}
            }
            if !filters.columns.path.trim().is_empty() {
                Chip { label: format!("Path: {}", filters.columns.path), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.columns.path.clear(); on_filters.call(next.clone()); }
                }}
            }
            if let Some(label) = crate::filter::period_label(filters.time_from_ms, filters.time_to_ms) {
                Chip { label, on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.time_from_ms = None; next.time_to_ms = None; on_filters.call(next.clone()); }
                }}
            }
            if !filters.columns.edge.trim().is_empty() {
                Chip { label: format!("Status: {}", filters.columns.edge), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.columns.edge.clear(); on_filters.call(next.clone()); }
                }}
            }
            if filters.http_calls {
                Chip { label: "HTTP calls".to_string(), on_remove: {
                    let mut next = filters.clone();
                    move |_| { next.http_calls = false; on_filters.call(next.clone()); }
                }}
            }
            for (id, value) in row_filters.into_iter().filter(|(_, v)| !v.trim().is_empty()) {
                Chip { label: format!("{id}: {value}"), on_remove: {
                    let id = id.clone();
                    move |_| on_clear_row.call(id.clone())
                }}
            }
        }
    }
}

#[component]
fn Chip(label: String, on_remove: EventHandler<()>) -> Element {
    rsx! {
        button {
            class: "filter-chip",
            title: "Remove filter: {label}",
            onclick: move |_| on_remove.call(()),
            span { class: "filter-chip-text", "{label}" }
            span { "aria-hidden": "true", "×" }
        }
    }
}

/// Filters hidden behind "More filters", so its button can show how many are set.
fn advanced_filter_count(filters: &LogFilters) -> usize {
    [
        &filters.query,
        &filters.date_from,
        &filters.date_to,
        &filters.tod_from,
        &filters.tod_to,
        &filters.source_context,
        &filters.property_key,
        &filters.tenant_id,
        &filters.user_id,
        &filters.collection,
    ]
    .iter()
    .filter(|value| !value.trim().is_empty())
    .count()
}

#[component]
fn FilterField(
    label: &'static str,
    kind: &'static str,
    placeholder: &'static str,
    class: &'static str,
    value: String,
    on_input: EventHandler<String>,
) -> Element {
    rsx! {
        label { class: "filter-field {class}",
            span { "{label}" }
            input {
                class: "input",
                r#type: "{kind}",
                placeholder: "{placeholder}",
                value: "{value}",
                oninput: move |e| on_input.call(e.value()),
            }
        }
    }
}

#[component]
fn AdvancedFilters(
    filters: LogFilters,
    mut view_name: Signal<String>,
    on_filters: EventHandler<LogFilters>,
    on_save_view: EventHandler<String>,
) -> Element {
    rsx! {
        div { class: "events-advanced",
            div { class: "filter-grid",
                FilterField {
                    label: "Query", kind: "text", placeholder: "Level = Error and Elapsed > 1000", class: "wide",
                    value: filters.query.clone(),
                    on_input: {
                        let mut next = filters.clone();
                        move |v: String| { next.query = v; on_filters.call(next.clone()); }
                    },
                }
                FilterField {
                    label: "From date", kind: "date", placeholder: "", class: "",
                    value: filters.date_from.clone(),
                    on_input: {
                        let mut next = filters.clone();
                        move |v: String| { next.date_from = v; on_filters.call(next.clone()); }
                    },
                }
                FilterField {
                    label: "To date", kind: "date", placeholder: "", class: "",
                    value: filters.date_to.clone(),
                    on_input: {
                        let mut next = filters.clone();
                        move |v: String| { next.date_to = v; on_filters.call(next.clone()); }
                    },
                }
                FilterField {
                    label: "From time", kind: "time", placeholder: "", class: "",
                    value: filters.tod_from.clone(),
                    on_input: {
                        let mut next = filters.clone();
                        move |v: String| { next.tod_from = v; on_filters.call(next.clone()); }
                    },
                }
                FilterField {
                    label: "To time", kind: "time", placeholder: "", class: "",
                    value: filters.tod_to.clone(),
                    on_input: {
                        let mut next = filters.clone();
                        move |v: String| { next.tod_to = v; on_filters.call(next.clone()); }
                    },
                }
                FilterField {
                    label: "Source context", kind: "text", placeholder: "Wealth.Api", class: "",
                    value: filters.source_context.clone(),
                    on_input: {
                        let mut next = filters.clone();
                        move |v: String| { next.source_context = v; on_filters.call(next.clone()); }
                    },
                }
                FilterField {
                    label: "Property name", kind: "text", placeholder: "MachineName", class: "",
                    value: filters.property_key.clone(),
                    on_input: {
                        let mut next = filters.clone();
                        move |v: String| { next.property_key = v; on_filters.call(next.clone()); }
                    },
                }
                FilterField {
                    label: "Property value", kind: "text", placeholder: "WEB-01", class: "",
                    value: filters.property_value.clone(),
                    on_input: {
                        let mut next = filters.clone();
                        move |v: String| { next.property_value = v; on_filters.call(next.clone()); }
                    },
                }
                FilterField {
                    label: "Tenant ID", kind: "text", placeholder: "", class: "",
                    value: filters.tenant_id.clone(),
                    on_input: {
                        let mut next = filters.clone();
                        move |v: String| { next.tenant_id = v; on_filters.call(next.clone()); }
                    },
                }
                FilterField {
                    label: "User ID", kind: "text", placeholder: "", class: "",
                    value: filters.user_id.clone(),
                    on_input: {
                        let mut next = filters.clone();
                        move |v: String| { next.user_id = v; on_filters.call(next.clone()); }
                    },
                }
            }
            div { class: "filter-row",
                span { class: "filter-row-label", "Blackbox collection" }
                for name in crate::prefs::BLACKBOX_COLLECTIONS.iter().copied() {
                    {
                        let active = filters.collection == name;
                        let mut next = filters.clone();
                        rsx! {
                            button {
                                class: if active { "btn btn-grid is-on" } else { "btn btn-grid" },
                                "aria-pressed": if active { "true" } else { "false" },
                                onclick: move |_| {
                                    if next.collection == name {
                                        next.collection.clear();
                                    } else {
                                        next.collection = name.to_string();
                                    }
                                    on_filters.call(next.clone());
                                },
                                "{name}"
                            }
                        }
                    }
                }
            }
            div { class: "filter-row",
                span { class: "filter-row-label", "Save as view" }
                input {
                    class: "input",
                    placeholder: "View name",
                    "aria-label": "View name",
                    value: "{view_name}",
                    oninput: move |e| view_name.set(e.value()),
                }
                button {
                    class: "btn btn-grid",
                    disabled: view_name().trim().is_empty(),
                    onclick: move |_| {
                        let name = view_name().trim().to_string();
                        if !name.is_empty() {
                            on_save_view.call(name);
                            view_name.set(String::new());
                        }
                    },
                    "Save view"
                }
            }
        }
    }
}

#[component]
fn EventsQuickBar(
    filters: LogFilters,
    saved_views: Vec<SavedView>,
    selected_id: Option<usize>,
    on_filters: EventHandler<LogFilters>,
    on_toggle_bookmark: EventHandler<usize>,
) -> Element {
    let current = filters.clone();
    rsx! {
        div { class: "events-quick",
            span { class: "filter-row-label", "HTTP status" }
            for family in ["2xx", "4xx", "5xx", "failed"] {
                {
                    let active = filters.status_family == family;
                    let mut next = current.clone();
                    rsx! {
                        button {
                            class: if active { "btn btn-grid is-on" } else { "btn btn-grid" },
                            "aria-pressed": if active { "true" } else { "false" },
                            onclick: move |_| {
                                if next.status_family == family {
                                    next.status_family.clear();
                                } else {
                                    next.status_family = family.to_string();
                                }
                                on_filters.call(next.clone());
                            },
                            "{family}"
                        }
                    }
                }
            }
            span { class: "quick-sep" }
            button {
                class: if filters.bookmarked_only { "btn btn-grid is-on" } else { "btn btn-grid" },
                "aria-pressed": if filters.bookmarked_only { "true" } else { "false" },
                onclick: {
                    let mut next = current.clone();
                    move |_| {
                        next.bookmarked_only = !next.bookmarked_only;
                        on_filters.call(next.clone());
                    }
                },
                Icon { name: "bookmark" }
                "Bookmarks"
            }
            if let Some(id) = selected_id {
                button {
                    class: "btn btn-grid",
                    title: "Add or remove a bookmark on the selected event (B)",
                    onclick: move |_| on_toggle_bookmark.call(id),
                    "Bookmark selected"
                }
            }
            if !saved_views.is_empty() {
                span { class: "quick-sep" }
                span { class: "filter-row-label", "Views" }
                for view in saved_views {
                    {
                        let saved = view.clone();
                        let mut next = current.clone();
                        rsx! {
                            button {
                                class: "btn btn-grid",
                                title: "Apply saved view",
                                onclick: move |_| {
                                    apply_saved_filters(&mut next, &saved.filters);
                                    on_filters.call(next.clone());
                                },
                                "{view.name}"
                            }
                        }
                    }
                }
            }
        }
    }
}

fn apply_saved_filters(filters: &mut LogFilters, saved: &SavedFilters) {
    filters.search = saved.search.clone();
    filters.source_context = saved.source_context.clone();
    filters.date_from = saved.date_from.clone();
    filters.date_to = saved.date_to.clone();
    filters.property_key = saved.property_key.clone();
    filters.property_value = saved.property_value.clone();
    filters.query = saved.query.clone();
    filters.status_family = saved.status_family.clone();
    filters.tod_from = saved.tod_from.clone();
    filters.tod_to = saved.tod_to.clone();
    if !saved.levels.is_empty() {
        filters.levels = saved.levels.iter().cloned().collect();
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
        let mut entry = LogEntry::test_entry(0, LogLevel::Information, "m");
        entry.message_template = "t".into();
        entry.properties = props;
        entry.source_file = std::sync::Arc::new(PathBuf::from("a.json"));
        entry.fill_cached_fields();
        entry
    }

    #[test]
    fn merge_columns_keeps_existing_when_no_new_keys() {
        let mut props = BTreeMap::new();
        props.insert("RequestMethod".into(), json!("GET"));
        let entry = entry_with_props(props);
        let existing = discover_serilog_columns(&[entry.clone()]);
        let merged = merge_serilog_columns(&existing, &[entry]);
        assert_eq!(existing, merged);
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

    #[test]
    fn stale_indices_from_a_larger_load_are_dropped() {
        let indices = Arc::new(vec![0, 2, 7600]);
        let kept = indices_in_range(2659, indices);
        assert_eq!(&*kept, &[0, 2]);
    }

    #[test]
    fn row_filters_skip_indices_past_the_loaded_events() {
        let mut a = entry_with_props(BTreeMap::new());
        a.id = 0;
        a.message = "Hosting failed to start".into();
        let entries = vec![a];
        let cols = vec![SerilogColumn::Message];
        let mut filters = HashMap::new();
        filters.insert("Message".into(), "*host*".into());
        let out = apply_row_filters(&entries, &[0, 7600], &cols, &filters);
        assert_eq!(out, vec![0]);
    }
}
