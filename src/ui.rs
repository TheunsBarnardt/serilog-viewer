//! Small shared UI pieces: inline icons, dropdown menu, clipboard.

use dioxus::prelude::*;

/// Stroke icon on a 24px grid. Unknown names render an empty icon.
#[component]
pub fn Icon(name: &'static str) -> Element {
    let d = match name {
        "summary" => "M4 4h6v8H4zM14 4h6v4h-6zM14 12h6v8h-6zM4 16h6v4H4z",
        "events" => "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
        "errors" => "M12 4 2.5 20h19zM12 10v4M12 17h.01",
        "investigate" => "M12 3l7.5 3v5.5c0 4.6-3.1 7.8-7.5 9.5-4.4-1.7-7.5-4.9-7.5-9.5V6zM12 8.5v4M12 15.5h.01",
        "rules" => "M4 6l1.5 1.5L8 5M11 6h9M4 12l1.5 1.5L8 11M11 12h9M4 18l1.5 1.5L8 17M11 18h9",
        "risks" => "M12 3l8 4.5v9L12 21l-8-4.5v-9zM12 8v5M12 16h.01",
        "analytics" => "M4 4v16h16M8 15l4-5 3 3 5-7",
        "watch" => "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
        "setup" => "M4 7h9M19 7h1M4 17h1M11 17h9M16 4.5v5M8 14.5v5",
        "detail" => "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l4.5 4.5M11 8v6M8 11h6",
        "search" => "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l4.5 4.5",
        "refresh" => "M20 11a8 8 0 0 0-14.5-4L4 8.5M4 4v4.5h4.5M4 13a8 8 0 0 0 14.5 4l1.5-1.5M20 20v-4.5h-4.5",
        "folder" => "M3 6h6l2 2.5h10V19H3z",
        "filter" => "M3 5h18l-7 8.5V20l-4-2v-4.5z",
        "columns" => "M4 5h16v14H4zM9.5 5v14M14.5 5v14",
        "download" => "M12 4v11M7 10.5l5 5 5-5M4 20h16",
        "latest" => "M12 4v11M7 10.5l5 5 5-5M6 20h12",
        "copy" => "M9 9h11v11H9zM5 15H4V4h11v1",
        "bookmark" => "M6 4h12v16l-6-4.5L6 20z",
        "chevron-down" => "M6 9l6 6 6-6",
        "chevron-left" => "M15 6l-6 6 6 6",
        "chevron-right" => "M9 6l6 6-6 6",
        "close" => "M18 6 6 18M6 6l12 12",
        "maximize" => "M9 3H5a2 2 0 0 0-2 2v4M15 3h4a2 2 0 0 1 2 2v4M9 21H5a2 2 0 0 1-2-2v-4M15 21h4a2 2 0 0 0 2-2v-4",
        "restore" => "M8 3v5H3M16 3v5h5M8 21v-5H3M16 21v-5h5",
        _ => "",
    };
    rsx! {
        svg {
            class: "icon",
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            "stroke-width": "1.8",
            "stroke-linecap": "round",
            "stroke-linejoin": "round",
            "aria-hidden": "true",
            path { d: "{d}" }
        }
    }
}

/// Button that opens a panel. Any click inside the panel closes it, unless the
/// child stops propagation (see [`MenuStay`]).
#[component]
pub fn Menu(
    label: String,
    icon: &'static str,
    #[props(default)] title: String,
    #[props(default)] disabled: bool,
    children: Element,
) -> Element {
    let mut open = use_signal(|| false);
    rsx! {
        div {
            class: "menu",
            onkeydown: move |e| {
                if e.key() == Key::Escape {
                    open.set(false);
                }
            },
            button {
                r#type: "button",
                class: if open() { "btn is-on" } else { "btn" },
                title: "{title}",
                disabled,
                "aria-haspopup": "true",
                "aria-expanded": if open() { "true" } else { "false" },
                onclick: move |_| open.toggle(),
                Icon { name: icon }
                "{label}"
                Icon { name: "chevron-down" }
            }
            if open() {
                div { class: "menu-backdrop", onclick: move |_| open.set(false) }
                div { class: "menu-panel", onclick: move |_| open.set(false), {children} }
            }
        }
    }
}

/// Pulsing placeholder shown while content is still loading.
///
/// Matches the Rust/UI Skeleton: a rounded muted block with a pulse animation.
#[component]
pub fn Skeleton(#[props(into, optional)] class: Option<String>) -> Element {
    let extra = class.unwrap_or_default();
    let class = if extra.is_empty() {
        "skeleton".to_string()
    } else {
        format!("skeleton {extra}")
    };
    rsx! {
        div { class: "{class}", "aria-hidden": "true" }
    }
}

/// Summary-style placeholder for a date change or a full log load.
#[component]
pub fn LoadPageSkeleton(table: bool) -> Element {
    rsx! {
        div {
            class: "load-skeleton",
            role: "status",
            "aria-busy": "true",
            "aria-live": "polite",
            span { class: "sr-only",
                if table { "Loading events…" } else { "Loading logs…" }
            }
            if table {
                div { class: "card load-skeleton-card",
                    div { class: "load-skeleton-table-head",
                        Skeleton { class: "skeleton-h-4 skeleton-w-24" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-32" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-20" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-28 load-skeleton-ml-auto" }
                    }
                    for _ in 0..10 {
                        div { class: "load-skeleton-table-row",
                            Skeleton { class: "skeleton-h-4 skeleton-w-24" }
                            Skeleton { class: "skeleton-h-4 skeleton-w-32" }
                            Skeleton { class: "skeleton-h-4 skeleton-w-20" }
                            Skeleton { class: "skeleton-h-4 skeleton-w-16 load-skeleton-ml-auto" }
                        }
                    }
                }
            } else {
                div { class: "load-skeleton-head",
                    Skeleton { class: "skeleton-h-4 skeleton-w-32" }
                    Skeleton { class: "skeleton-h-3 skeleton-w-56" }
                }
                div { class: "kpi-row",
                    for _ in 0..6 {
                        div { class: "card kpi-card load-skeleton-kpi",
                            Skeleton { class: "skeleton-h-3 skeleton-w-16" }
                            Skeleton { class: "skeleton-h-8 skeleton-w-24" }
                            Skeleton { class: "skeleton-h-3 skeleton-w-20" }
                        }
                    }
                }
                div { class: "summary-split",
                    div { class: "card load-skeleton-card",
                        Skeleton { class: "skeleton-h-4 skeleton-w-28" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-full" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-3-4" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-1-2" }
                    }
                    div { class: "card load-skeleton-card",
                        Skeleton { class: "skeleton-h-4 skeleton-w-24" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-full" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-3-4" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-4-5" }
                    }
                }
                div { class: "card load-skeleton-card",
                    Skeleton { class: "skeleton-h-4 skeleton-w-32" }
                    Skeleton { class: "skeleton-h-32 skeleton-w-full skeleton-rounded-xl" }
                }
                div { class: "card load-skeleton-card",
                    div { class: "load-skeleton-table-head",
                        Skeleton { class: "skeleton-h-4 skeleton-w-24" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-32" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-20" }
                        Skeleton { class: "skeleton-h-4 skeleton-w-28 load-skeleton-ml-auto" }
                    }
                    for _ in 0..5 {
                        div { class: "load-skeleton-table-row",
                            Skeleton { class: "skeleton-h-4 skeleton-w-24" }
                            Skeleton { class: "skeleton-h-4 skeleton-w-32" }
                            Skeleton { class: "skeleton-h-4 skeleton-w-20" }
                            Skeleton { class: "skeleton-h-4 skeleton-w-16 load-skeleton-ml-auto" }
                        }
                    }
                }
            }
        }
    }
}

/// Menu row that keeps the panel open when used (toggles, selects).
#[component]
pub fn MenuStay(children: Element) -> Element {
    rsx! {
        div { class: "menu-stay", onclick: move |e| e.stop_propagation(), {children} }
    }
}

#[derive(Clone, Copy)]
struct DialogCtx {
    on_close: EventHandler<()>,
}

/// Rust/UI dialog root. The panel is shown while `open` is true.
#[component]
pub fn Dialog(open: bool, on_close: EventHandler<()>, children: Element) -> Element {
    provide_context(DialogCtx { on_close });
    if !open {
        return rsx! {};
    }
    rsx! {
        div { class: "dialog-root", "data-name": "__Dialog", {children} }
    }
}

/// Centered dialog panel with backdrop, close button, and Escape handling.
#[component]
pub fn DialogContent(
    #[props(into, optional)] class: Option<String>,
    #[props(default = true)] show_close_button: bool,
    #[props(default = true)] close_on_backdrop_click: bool,
    #[props(default = false)] maximized: bool,
    #[props(optional)] on_toggle_maximize: Option<EventHandler<()>>,
    children: Element,
) -> Element {
    let ctx = use_context::<DialogCtx>();
    let extra = class.unwrap_or_default();
    let mut panel_class = if extra.is_empty() {
        "dialog-content".to_string()
    } else {
        format!("dialog-content {extra}")
    };
    if maximized {
        panel_class.push_str(" is-max");
    }
    if on_toggle_maximize.is_some() {
        panel_class.push_str(" has-maximize");
    }
    let maximize_title = if maximized {
        "Restore dialog size"
    } else {
        "Maximize to see the calls better"
    };
    let maximize_label = if maximized {
        "Restore dialog size"
    } else {
        "Maximize dialog"
    };
    let maximize_icon = if maximized { "restore" } else { "maximize" };
    rsx! {
        div {
            class: "dialog-backdrop",
            "data-name": "DialogBackdrop",
            onclick: move |_| {
                if close_on_backdrop_click {
                    ctx.on_close.call(());
                }
            },
        }
        div {
            class: "{panel_class}",
            "data-name": "DialogContent",
            role: "dialog",
            "aria-modal": "true",
            tabindex: "-1",
            onclick: move |e| e.stop_propagation(),
            onkeydown: move |e| {
                if e.key() == Key::Escape {
                    e.prevent_default();
                    spawn(async move {
                        let mut eval = document::eval(
                            "dioxus.send(!!document.querySelector('.step-drawer'))",
                        );
                        let drawer_open = matches!(eval.recv::<bool>().await, Ok(true));
                        if drawer_open {
                            let _ = document::eval(
                                "document.querySelector('.step-drawer-close')?.click()",
                            );
                        } else {
                            ctx.on_close.call(());
                        }
                    });
                }
            },
            if let Some(on_toggle) = on_toggle_maximize {
                button {
                    r#type: "button",
                    class: "dialog-maximize",
                    title: "{maximize_title}",
                    aria_label: "{maximize_label}",
                    onclick: move |_| on_toggle.call(()),
                    Icon { name: maximize_icon }
                }
            }
            if show_close_button {
                button {
                    r#type: "button",
                    class: "dialog-close",
                    aria_label: "Close dialog",
                    onclick: move |_| ctx.on_close.call(()),
                    Icon { name: "close" }
                }
            }
            {children}
        }
    }
}

#[component]
pub fn DialogClose(#[props(into, optional)] class: Option<String>, children: Element) -> Element {
    let ctx = use_context::<DialogCtx>();
    let extra = class.unwrap_or_default();
    rsx! {
        button {
            r#type: "button",
            class: if extra.is_empty() { "btn".to_string() } else { format!("btn {extra}") },
            aria_label: "Close dialog",
            onclick: move |_| ctx.on_close.call(()),
            {children}
        }
    }
}

#[component]
pub fn DialogHeader(#[props(into, optional)] class: Option<String>, children: Element) -> Element {
    let extra = class.unwrap_or_default();
    rsx! {
        div { class: if extra.is_empty() { "dialog-header".to_string() } else { format!("dialog-header {extra}") }, {children} }
    }
}

#[component]
pub fn DialogTitle(#[props(into, optional)] class: Option<String>, children: Element) -> Element {
    let extra = class.unwrap_or_default();
    rsx! {
        h3 { class: if extra.is_empty() { "dialog-title".to_string() } else { format!("dialog-title {extra}") }, {children} }
    }
}

#[component]
pub fn DialogDescription(
    #[props(into, optional)] class: Option<String>,
    children: Element,
) -> Element {
    let extra = class.unwrap_or_default();
    rsx! {
        p { class: if extra.is_empty() { "dialog-description".to_string() } else { format!("dialog-description {extra}") }, {children} }
    }
}

#[component]
pub fn DialogBody(#[props(into, optional)] class: Option<String>, children: Element) -> Element {
    let extra = class.unwrap_or_default();
    rsx! {
        div { class: if extra.is_empty() { "dialog-body".to_string() } else { format!("dialog-body {extra}") }, {children} }
    }
}

#[component]
pub fn DialogFooter(#[props(into, optional)] class: Option<String>, children: Element) -> Element {
    let extra = class.unwrap_or_default();
    rsx! {
        footer { class: if extra.is_empty() { "dialog-footer".to_string() } else { format!("dialog-footer {extra}") }, {children} }
    }
}

/// Copy text to the clipboard.
///
/// The WebView origin is not a secure context, so `navigator.clipboard` is
/// undefined there. Fall back to a temporary textarea and `execCommand`.
pub fn copy_text(text: &str) {
    let literal = js_string(text);
    let _ = document::eval(&format!(
        r#"
        const text = {literal};
        const legacy = () => {{
          const el = document.createElement('textarea');
          el.value = text;
          el.style.cssText = 'position:fixed;top:0;left:0;opacity:0';
          document.body.appendChild(el);
          el.select();
          document.execCommand('copy');
          el.remove();
        }};
        if (navigator.clipboard) navigator.clipboard.writeText(text).catch(legacy); else legacy();
        "#
    ));
}

/// JSON strings are valid JS string literals, including newlines and quotes.
fn js_string(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into())
}

/// `1234567` → `1,234,567`.
pub fn format_count(n: usize) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_string_escapes_newlines_and_quotes() {
        let out = js_string("Boom: 'x' \"y\"\r\n   at C:\\app");
        assert!(!out.contains('\n') && !out.contains('\r'));
        assert_eq!(out, r#""Boom: 'x' \"y\"\r\n   at C:\\app""#);
    }

    #[test]
    fn format_count_groups_thousands() {
        assert_eq!(format_count(7), "7");
        assert_eq!(format_count(3845), "3,845");
        assert_eq!(format_count(1234567), "1,234,567");
    }
}
