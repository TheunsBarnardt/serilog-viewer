//! Preset log-folder setup: save paths and load the latest day or period.

use crate::prefs::{
    load_log_setup, new_log_source_id, save_log_setup, LoadPeriod, LogSetup, LogSource,
};
use crate::sources::{detect_log_folders, file_names, resolve_log_setup, SourcePreview};
use crate::ui::Icon;
use chrono::{Local, NaiveDate};
use dioxus::prelude::*;
use std::path::PathBuf;

const DETECT_ROOT: &str = r"C:\Logs";

#[component]
pub fn SetupPage(
    loading: bool,
    prefs_tick: u32,
    last_dir: Signal<PathBuf>,
    on_load: EventHandler<()>,
    on_status: EventHandler<String>,
    on_changed: EventHandler<()>,
) -> Element {
    let mut setup = use_signal(load_log_setup);
    let today = Local::now().date_naive();
    let mut preview = use_signal(crate::sources::ResolvedLoad::default);
    let mut last_listing_key = use_signal(String::new);
    use_effect(move || {
        let _ = prefs_tick;
        let latest = load_log_setup();
        if setup.peek().clone() != latest {
            setup.set(latest);
        }
    });
    use_effect(move || {
        let setup_now = setup();
        let key = setup_listing_key(&setup_now);
        if last_listing_key.peek().as_str() == key {
            return;
        }
        last_listing_key.set(key);
        spawn(async move {
            let resolved = tokio::task::spawn_blocking(move || resolve_log_setup(&setup_now))
                .await
                .unwrap_or_default();
            preview.set(resolved);
        });
    });
    let preview = preview();
    let enabled_count = setup().sources.iter().filter(|s| s.enabled).count();
    let can_load = enabled_count > 0 && !preview.files.is_empty() && !loading;
    let decrypt_key = setup().decrypt_key.clone();
    let period = setup().period;
    let selected_day = setup().selected_day(today);
    let date_value = selected_day.format("%Y-%m-%d").to_string();
    let last_n = setup().last_n_days_clamped();
    let next_disabled = selected_day >= today;

    rsx! {
        div { class: "setup-page",
            div { class: "section-head summary-head",
                div {
                    h2 { class: "section-title", "Log folders" }
                    p { class: "section-sub",
                        "Save each log folder once. The viewer then loads the latest day, a previous date, or another period from every enabled path."
                    }
                }
                button {
                    class: "btn btn-primary",
                    disabled: !can_load,
                    onclick: move |_| on_load.call(()),
                    "Load preset logs"
                }
            }

            if setup().sources.is_empty() {
                div { class: "card empty-hero setup-empty",
                    h2 { "No preset folders yet" }
                    p { "Add each service log folder. After that, Load preset logs picks the latest day automatically." }
                    span { class: "empty-path", "Example: C:\\Logs\\wealth-online" }
                }
            } else {
                div { class: "setup-list",
                    for source in setup().sources.iter().cloned() {
                        {
                            let id = source.id.clone();
                            let preview_row = preview
                                .previews
                                .iter()
                                .find(|row| row.source_id == source.id)
                                .cloned()
                                .unwrap_or_else(|| SourcePreview {
                                    source_id: source.id.clone(),
                                    files: Vec::new(),
                                    day_label: if source.enabled {
                                        "Scanning…".into()
                                    } else {
                                        "Disabled".into()
                                    },
                                    error: None,
                                });
                            let files_label = if !source.enabled {
                                "Disabled".to_string()
                            } else if let Some(err) = &preview_row.error {
                                err.clone()
                            } else {
                                format!(
                                    "{} · {}",
                                    preview_row.day_label,
                                    file_names(&preview_row.files)
                                )
                            };
                            let enabled = source.enabled;
                            let name = source.name.clone();
                            let path = source.path.clone();
                            let id_toggle = id.clone();
                            let id_button = id.clone();
                            let id_name = id.clone();
                            let id_remove = id.clone();
                            let enable_label = if enabled { "Enabled" } else { "Disabled" };
                            let toggle_label = if enabled { "Disable" } else { "Enable" };
                            rsx! {
                                div {
                                    key: "{id}",
                                    class: if enabled { "card setup-row" } else { "card setup-row disabled" },
                                    label {
                                        class: "watch-check setup-enable",
                                        title: if enabled {
                                            "Disable this folder. It stays saved and can be enabled again."
                                        } else {
                                            "Enable this folder so preset loads include it again."
                                        },
                                        input {
                                            r#type: "checkbox",
                                            checked: enabled,
                                            "aria-label": "Include {name} when loading preset logs",
                                            onclick: move |e| {
                                                e.prevent_default();
                                                set_source_enabled(
                                                    &mut setup,
                                                    &id_toggle,
                                                    !enabled,
                                                    on_changed,
                                                    on_load,
                                                );
                                            },
                                        }
                                        span { class: if enabled { "setup-enable-label" } else { "setup-enable-label off" },
                                            "{enable_label}"
                                        }
                                    }
                                    div { class: "setup-row-main",
                                        input {
                                            class: "input setup-name",
                                            value: "{name}",
                                            onchange: move |e| {
                                                let value = e.value();
                                                setup.with_mut(|s| {
                                                    if let Some(item) = s.sources.iter_mut().find(|x| x.id == id_name) {
                                                        item.name = value;
                                                    }
                                                });
                                                save_log_setup(&setup());
                                            },
                                        }
                                        div { class: "setup-path", title: "{path}", "{path}" }
                                        div {
                                            class: if preview_row.error.is_some() && enabled {
                                                "setup-files error"
                                            } else {
                                                "setup-files"
                                            },
                                            "{files_label}"
                                        }
                                    }
                                    div { class: "setup-row-actions",
                                        button {
                                            class: "btn",
                                            title: if enabled {
                                                "Stop loading this folder without removing it"
                                            } else {
                                                "Load this folder again"
                                            },
                                            onclick: move |_| {
                                                set_source_enabled(
                                                    &mut setup,
                                                    &id_button,
                                                    !enabled,
                                                    on_changed,
                                                    on_load,
                                                );
                                            },
                                            "{toggle_label}"
                                        }
                                        button {
                                            class: "btn watch-danger",
                                            onclick: move |_| {
                                                setup.with_mut(|s| s.sources.retain(|x| x.id != id_remove));
                                                save_log_setup(&setup());
                                                on_changed.call(());
                                                on_load.call(());
                                            },
                                            "Remove"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "setup-toolbar",
                button {
                    class: "btn",
                    disabled: loading,
                    onclick: move |_| {
                        spawn(async move {
                            on_status.call("Choose a log folder…".into());
                            let dir = last_dir();
                            let mut dialog = rfd::AsyncFileDialog::new()
                                .set_title("Add preset log folder");
                            if dir.exists() {
                                dialog = dialog.set_directory(&dir);
                            }
                            if let Some(handle) = dialog.pick_folder().await {
                                let path = handle.path().to_path_buf();
                                last_dir.set(path.clone());
                                add_source(&mut setup, path);
                                on_changed.call(());
                                on_status.call("Preset folder saved.".into());
                            } else {
                                on_status.call("Add folder cancelled.".into());
                            }
                        });
                    },
                    "Add folder"
                }
                button {
                    class: "btn",
                    disabled: loading,
                    title: "Add each folder under C:\\Logs that contains JSON logs",
                    onclick: move |_| {
                        let added = add_detected(&mut setup, PathBuf::from(DETECT_ROOT).as_path());
                        if added == 0 {
                            on_status.call(format!("No new log folders found under {DETECT_ROOT}."));
                        } else {
                            on_changed.call(());
                            on_status.call(format!("Added {added} folder(s) from {DETECT_ROOT}."));
                        }
                    },
                    "Detect C:\\Logs folders"
                }
            }

            h2 { class: "section-title setup-heading", "What to load" }
            div { class: "card setup-options",
                label { class: "watch-check",
                    input {
                        r#type: "checkbox",
                        checked: setup().auto_load,
                        onchange: move |e| {
                            setup.with_mut(|s| s.auto_load = e.checked());
                            save_log_setup(&setup());
                            on_changed.call(());
                        },
                    }
                    "Load these folders automatically when the app starts"
                }

                div { class: "setup-period-row",
                    label { class: "setup-field",
                        span { "Period" }
                        select {
                            class: "select",
                            value: "{period.as_str()}",
                            disabled: loading,
                            onchange: move |e| {
                                setup.with_mut(|s| {
                                    s.period = LoadPeriod::parse(&e.value());
                                    if s.period == LoadPeriod::Date && s.load_date.is_none() {
                                        s.load_date = Some(today.format("%Y-%m-%d").to_string());
                                    }
                                    if s.period == LoadPeriod::Yesterday {
                                        let day = today.pred_opt().unwrap_or(today);
                                        s.load_date = Some(day.format("%Y-%m-%d").to_string());
                                    }
                                    if s.period == LoadPeriod::Today {
                                        s.load_date = Some(today.format("%Y-%m-%d").to_string());
                                    }
                                });
                                save_log_setup(&setup());
                                on_changed.call(());
                                on_load.call(());
                            },
                            option { value: "latest_day", "Latest day in each folder" }
                            option { value: "today", "Today" }
                            option { value: "yesterday", "Yesterday" }
                            option { value: "date", "Pick a date" }
                            option { value: "last_days", "Last N days" }
                            option { value: "all", "All days" }
                        }
                    }
                    label { class: "setup-field",
                        span { "Date" }
                        PresetDayPicker {
                            date_value: date_value.clone(),
                            disabled: loading,
                            next_disabled,
                            on_prev: move |_| {
                                let day = selected_day.pred_opt().unwrap_or(selected_day);
                                apply_setup_day(&mut setup, day, today, on_changed, on_load);
                            },
                            on_next: move |_| {
                                let day = selected_day.succ_opt().unwrap_or(selected_day);
                                if day > today {
                                    return;
                                }
                                apply_setup_day(&mut setup, day, today, on_changed, on_load);
                            },
                            on_date: move |value: String| {
                                let Some(day) = NaiveDate::parse_from_str(&value, "%Y-%m-%d").ok() else {
                                    return;
                                };
                                apply_setup_day(&mut setup, day, today, on_changed, on_load);
                            },
                        }
                    }
                    if period == LoadPeriod::LastDays {
                        label { class: "setup-field",
                            span { "Days" }
                            input {
                                class: "input setup-days-input",
                                r#type: "number",
                                min: "1",
                                max: "31",
                                value: "{last_n}",
                                disabled: loading,
                                onchange: move |e| {
                                    if let Ok(n) = e.value().parse::<u32>() {
                                        setup.with_mut(|s| s.last_n_days = n.clamp(1, 31));
                                        save_log_setup(&setup());
                                        on_changed.call(());
                                        on_load.call(());
                                    }
                                },
                            }
                        }
                    }
                }
                p { class: "setup-preview-line muted",
                    "{preview.summary}"
                }
                p { class: "muted",
                    "Timezone and secret redaction are under Options in the toolbar. Tail checks loaded files every 30s and only reads new events."
                }
            }

            div {
                h2 { class: "section-title setup-heading", "Encrypted logs" }
                p { class: "section-sub",
                    "Blackbox log files keep bodies, headers, SQL and errors encrypted. Paste the same Base64 key as Blackbox__Encryption__Key to read them. The key stays on this PC."
                }
            }
            div { class: "card setup-options",
                div { class: "setup-period-row",
                    label { class: "setup-field setup-field-wide",
                        span { "Decrypt key" }
                        input {
                            class: "input",
                            r#type: "password",
                            value: "{decrypt_key}",
                            disabled: loading,
                            onchange: move |e| {
                                setup.with_mut(|s| s.decrypt_key = e.value().trim().to_string());
                                save_log_setup(&setup());
                                on_changed.call(());
                                if setup().has_enabled_sources() {
                                    on_load.call(());
                                }
                            },
                        }
                    }
                }
            }
        }
    }
}

fn apply_setup_day(
    setup: &mut Signal<LogSetup>,
    day: NaiveDate,
    today: NaiveDate,
    on_changed: EventHandler<()>,
    on_load: EventHandler<()>,
) {
    if setup().is_selected_day(day, today) {
        return;
    }
    setup.with_mut(|s| s.set_selected_day(day, today));
    save_log_setup(&setup());
    on_changed.call(());
    on_load.call(());
}

/// Previous / next day buttons around a calendar date for preset loads.
#[component]
pub fn PresetDayPicker(
    date_value: String,
    disabled: bool,
    next_disabled: bool,
    on_prev: EventHandler<()>,
    on_next: EventHandler<()>,
    on_date: EventHandler<String>,
) -> Element {
    rsx! {
        div { class: "preset-day",
            button {
                class: "btn",
                r#type: "button",
                disabled,
                title: "Load the previous day",
                "aria-label": "Load the previous day",
                onclick: move |_| on_prev.call(()),
                Icon { name: "chevron-left" }
            }
            input {
                class: "input preset-day-input",
                r#type: "date",
                value: "{date_value}",
                disabled,
                title: "Load preset logs for this date",
                onchange: move |e| on_date.call(e.value()),
            }
            button {
                class: "btn",
                r#type: "button",
                disabled: disabled || next_disabled,
                title: "Load the next day",
                "aria-label": "Load the next day",
                onclick: move |_| on_next.call(()),
                Icon { name: "chevron-right" }
            }
        }
    }
}

fn set_source_enabled(
    setup: &mut Signal<LogSetup>,
    id: &str,
    enabled: bool,
    on_changed: EventHandler<()>,
    on_load: EventHandler<()>,
) {
    let mut changed = false;
    setup.with_mut(|s| {
        if let Some(item) = s.sources.iter_mut().find(|x| x.id == id) {
            if item.enabled != enabled {
                item.enabled = enabled;
                changed = true;
            }
        }
    });
    if !changed {
        return;
    }
    save_log_setup(&setup());
    on_changed.call(());
    on_load.call(());
}

fn add_source(setup: &mut Signal<LogSetup>, path: PathBuf) {
    let path_text = path.display().to_string();
    setup.with_mut(|s| {
        if s.sources
            .iter()
            .any(|item| paths_equal(&item.path, &path_text))
        {
            return;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("logs")
            .to_string();
        s.sources.push(LogSource {
            id: new_log_source_id(),
            name,
            path: path_text,
            enabled: true,
        });
    });
    save_log_setup(&setup());
}

fn add_detected(setup: &mut Signal<LogSetup>, root: &std::path::Path) -> usize {
    let found = detect_log_folders(root);
    let mut added = 0usize;
    setup.with_mut(|s| {
        for (name, path) in found {
            let path_text = path.display().to_string();
            if s.sources
                .iter()
                .any(|item| paths_equal(&item.path, &path_text))
            {
                continue;
            }
            s.sources.push(LogSource {
                id: format!("{}-{added}", new_log_source_id()),
                name,
                path: path_text,
                enabled: true,
            });
            added += 1;
        }
    });
    if added > 0 {
        save_log_setup(&setup());
    }
    added
}

fn paths_equal(a: &str, b: &str) -> bool {
    a.replace('/', "\\")
        .eq_ignore_ascii_case(&b.replace('/', "\\"))
}

fn setup_listing_key(setup: &crate::prefs::LogSetup) -> String {
    let sources = setup
        .sources
        .iter()
        .map(|s| format!("{}:{}:{}", s.id, s.enabled, s.path))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{sources}|{}|{}|{}",
        setup.period.as_str(),
        setup.load_date.as_deref().unwrap_or(""),
        setup.last_n_days
    )
}
