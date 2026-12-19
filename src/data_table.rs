//! Data table components adapted from [Rust/UI](https://rust-ui.com/docs/components/data-table).
//! Re-exports of the Table primitives (same as upstream `data_table.rs`).

use dioxus::prelude::*;

fn merge_class(base: &str, extra: Option<&str>) -> String {
    match extra.map(str::trim).filter(|s| !s.is_empty()) {
        Some(extra) => format!("{base} {extra}"),
        None => base.to_string(),
    }
}

/// Scrollable bordered shell around a data table.
#[component]
pub fn DataTableWrapper(#[props(default)] class: String, children: Element) -> Element {
    let class = merge_class("dt-wrapper", Some(class.as_str()));
    rsx! {
        div {
            "data-name": "DataTableWrapper",
            class: "{class}",
            {children}
        }
    }
}

#[component]
pub fn DataTable(#[props(default)] class: String, children: Element) -> Element {
    let class = merge_class("dt-table", Some(class.as_str()));
    rsx! {
        table { class: "{class}", {children} }
    }
}

#[component]
pub fn DataTableHeader(#[props(default)] class: String, children: Element) -> Element {
    let class = merge_class("dt-thead", Some(class.as_str()));
    rsx! {
        thead { class: "{class}", {children} }
    }
}

#[component]
pub fn DataTableBody(#[props(default)] class: String, children: Element) -> Element {
    let class = merge_class("dt-tbody", Some(class.as_str()));
    rsx! {
        tbody { class: "{class}", {children} }
    }
}

#[component]
pub fn DataTableRow(
    #[props(default)] class: String,
    #[props(default)] data_state: String,
    #[props(default)] onclick: Option<EventHandler<MouseEvent>>,
    children: Element,
) -> Element {
    let class = merge_class("dt-row", Some(class.as_str()));
    let state = if data_state.is_empty() {
        None
    } else {
        Some(data_state)
    };
    rsx! {
        tr {
            class: "{class}",
            "data-state": state,
            onclick: move |evt| {
                if let Some(handler) = onclick.as_ref() {
                    handler.call(evt);
                }
            },
            {children}
        }
    }
}

#[component]
pub fn DataTableHead(#[props(default)] class: String, children: Element) -> Element {
    let class = merge_class("dt-th", Some(class.as_str()));
    rsx! {
        th { class: "{class}", {children} }
    }
}

#[component]
pub fn DataTableCell(
    #[props(default)] class: String,
    #[props(default)] title: String,
    #[props(default)] colspan: Option<u32>,
    children: Element,
) -> Element {
    let class = merge_class("dt-td", Some(class.as_str()));
    let title_attr = if title.is_empty() { None } else { Some(title) };
    rsx! {
        td {
            class: "{class}",
            title: title_attr,
            colspan: colspan,
            {children}
        }
    }
}

#[component]
pub fn DataTableCaption(#[props(default)] class: String, children: Element) -> Element {
    let class = merge_class("dt-caption", Some(class.as_str()));
    rsx! {
        caption { class: "{class}", {children} }
    }
}
