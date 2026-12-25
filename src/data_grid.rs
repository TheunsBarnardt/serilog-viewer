//! Data grid primitives adapted from [Rust/UI Data Grid](https://rust-ui.com/docs/components/data-grid).

use dioxus::prelude::*;

fn merge_class(base: &str, extra: Option<&str>) -> String {
    match extra.map(str::trim).filter(|s| !s.is_empty()) {
        Some(extra) => format!("{base} {extra}"),
        None => base.to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortDirection {
    #[default]
    None,
    Asc,
    Desc,
}

impl SortDirection {
    pub fn cycle(self) -> Self {
        match self {
            Self::None => Self::Asc,
            Self::Asc => Self::Desc,
            Self::Desc => Self::None,
        }
    }

    pub fn aria_sort(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Asc => "ascending",
            Self::Desc => "descending",
        }
    }

    pub fn indicator(self) -> &'static str {
        match self {
            Self::None => "↕",
            Self::Asc => "↑",
            Self::Desc => "↓",
        }
    }
}

#[component]
pub fn GridWrapper(#[props(default)] class: String, children: Element) -> Element {
    let class = merge_class("dg-wrapper", Some(class.as_str()));
    rsx! {
        div {
            "data-name": "GridWrapper",
            class: "{class}",
            {children}
        }
    }
}

#[component]
pub fn DataGridToolbar(#[props(default)] class: String, children: Element) -> Element {
    let class = merge_class("dg-toolbar", Some(class.as_str()));
    rsx! {
        div {
            "data-name": "DataGridToolbar",
            class: "{class}",
            {children}
        }
    }
}

#[component]
pub fn Grid(
    #[props(default)] class: String,
    #[props(default)] style: String,
    #[props(default)] rowcount: i32,
    #[props(default)] colcount: i32,
    children: Element,
) -> Element {
    let class = merge_class("dg-grid", Some(class.as_str()));
    rsx! {
        div {
            "data-name": "Grid",
            role: "grid",
            class: "{class}",
            style: if style.is_empty() { None } else { Some(style) },
            "aria-rowcount": rowcount,
            "aria-colcount": colcount,
            {children}
        }
    }
}

#[component]
pub fn GridBody(#[props(default)] class: String, children: Element) -> Element {
    let class = merge_class("dg-body", Some(class.as_str()));
    rsx! {
        div {
            "data-name": "GridBody",
            role: "rowgroup",
            class: "{class}",
            {children}
        }
    }
}

#[component]
pub fn GridRow(
    #[props(default)] class: String,
    #[props(default)] data_state: String,
    #[props(default)] onclick: Option<EventHandler<MouseEvent>>,
    children: Element,
) -> Element {
    let class = merge_class("dg-row", Some(class.as_str()));
    let state = if data_state.is_empty() {
        None
    } else {
        Some(data_state)
    };
    rsx! {
        div {
            "data-name": "GridRow",
            role: "row",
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
pub fn GridHeaderCell(
    #[props(default)] class: String,
    #[props(default)] style: String,
    #[props(default)] pinned: bool,
    #[props(default)] draggable: bool,
    #[props(default)] ondragstart: Option<EventHandler<DragEvent>>,
    #[props(default)] ondragover: Option<EventHandler<DragEvent>>,
    #[props(default)] ondrop: Option<EventHandler<DragEvent>>,
    #[props(default)] ondragend: Option<EventHandler<DragEvent>>,
    children: Element,
) -> Element {
    let class = merge_class(
        if pinned {
            "dg-header-cell dg-pinned"
        } else {
            "dg-header-cell"
        },
        Some(class.as_str()),
    );
    rsx! {
        div {
            "data-name": "GridHeaderCell",
            role: "columnheader",
            class: "{class}",
            style: if style.is_empty() { None } else { Some(style) },
            draggable: draggable,
            ondragstart: move |evt| {
                if let Some(handler) = ondragstart.as_ref() {
                    handler.call(evt);
                }
            },
            ondragover: move |evt| {
                if let Some(handler) = ondragover.as_ref() {
                    handler.call(evt);
                }
            },
            ondrop: move |evt| {
                if let Some(handler) = ondrop.as_ref() {
                    handler.call(evt);
                }
            },
            ondragend: move |evt| {
                if let Some(handler) = ondragend.as_ref() {
                    handler.call(evt);
                }
            },
            {children}
        }
    }
}

#[component]
pub fn GridCell(
    #[props(default)] class: String,
    #[props(default)] style: String,
    #[props(default)] title: String,
    #[props(default)] pinned: bool,
    #[props(default)] onclick: Option<EventHandler<MouseEvent>>,
    #[props(default)] oncontextmenu: Option<EventHandler<MouseEvent>>,
    children: Element,
) -> Element {
    let class = merge_class(
        if pinned {
            "dg-cell dg-pinned"
        } else {
            "dg-cell"
        },
        Some(class.as_str()),
    );
    let title_attr = if title.is_empty() { None } else { Some(title) };
    rsx! {
        div {
            "data-name": "GridCell",
            role: "gridcell",
            class: "{class}",
            style: if style.is_empty() { None } else { Some(style) },
            title: title_attr,
            onclick: move |evt| {
                if let Some(handler) = onclick.as_ref() {
                    handler.call(evt);
                }
            },
            oncontextmenu: move |evt| {
                if let Some(handler) = oncontextmenu.as_ref() {
                    handler.call(evt);
                }
            },
            {children}
        }
    }
}

#[component]
pub fn GridCellContent(#[props(default)] class: String, children: Element) -> Element {
    let class = merge_class("dg-cell-content", Some(class.as_str()));
    rsx! {
        span {
            "data-name": "GridCellContent",
            class: "{class}",
            {children}
        }
    }
}
