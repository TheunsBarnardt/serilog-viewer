//! Preset log-folder setup: save paths and load the latest day or period.

use crate::prefs::{
    load_log_setup, new_log_source_id, save_log_setup, LoadPeriod, LogSetup, LogSource,
};
use crate::sources::{detect_log_folders, file_names, preview_source, resolve_log_setup};
use chrono::Local;
use dioxus::prelude::*;
use std::path::PathBuf;

const DETECT_ROOT: &str = r"C:\Logs";

#[component]
pub fn SetupPage(
    loading: bool,
    last_dir: Signal<PathBuf>,
    on_load: EventHandler<()>,
    on_status: EventHandler<String>,
    on_changed: EventHandler<()>,
) -> Element {
    let mut setup = use_signal(load_log_setup);
    let today = Local::now().date_naive();
    let preview = resolve_log_setup(&setup());
    let enabled_count = setup().sources.iter().filter(|s| s.enabled).count();
    let can_load = enabled_count > 0 && !preview.files.is_empty() && !loading;
    let period = setup().period;
    let date_value = setup()
        .load_date
        .clone()
        .unwrap_or_else(|| today.format("%Y-%m-%d").to_string());
    let last_n = setup().last_n_days_clamped();

    rsx! {
        div { class: "setup-page",
            div { class: "section-head summary-head",
                div {
                    h2 { class: "section-title", "Log folders" }
                    p { class: "section-sub",
                        "Save each log folder once. The viewer then loads the latest day or period from every enabled path."
                    }
                }
                button {
                    class: "btn btn-primary",
                    disabled: !can_load,
                    onclick: move |_| on_load.call(()),
                    "Load preset logs"
                }
            }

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
                            onchange: move |e| {
                                setup.with_mut(|s| {
                                    s.period = LoadPeriod::parse(&e.value());
                                    if s.period == LoadPeriod::Date && s.load_date.is_none() {
                                        s.load_date = Some(today.format("%Y-%m-%d").to_string());
                                    }
                                });
                                save_log_setup(&setup());
                                on_changed.call(());
                            },
                            option { value: "latest_day", "Latest day in each folder" }
                            option { value: "today", "Today" }
                            option { value: "yesterday", "Yesterday" }
                            option { value: "date", "Pick a date" }
                            option { value: "last_days", "Last N days" }
                        }
                    }
                    if period == LoadPeriod::Date {
                        label { class: "setup-field",
                            span { "Date" }
                            input {
                                class: "input",
                                r#type: "date",
                                value: "{date_value}",
                                onchange: move |e| {
                                    setup.with_mut(|s| s.load_date = Some(e.value()));
                                    save_log_setup(&setup());
                                    on_changed.call(());
                                },
                            }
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
                                onchange: move |e| {
                                    if let Ok(n) = e.value().parse::<u32>() {
                                        setup.with_mut(|s| s.last_n_days = n.clamp(1, 31));
                                        save_log_setup(&setup());
                                        on_changed.call(());
                                    }
                                },
                            }
                        }
                    }
                }
                p { class: "setup-preview-line muted",
                    "{preview.summary}"
                }
            }

            div { class: "setup-toolbar",
                button {
                    class: "btn btn-primary",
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
                            let preview_row = preview_source(&source, &setup(), today);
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
                            let id_name = id.clone();
                            let id_remove = id.clone();
                            rsx! {
                                div {
                                    key: "{id}",
                                    class: if enabled { "card setup-row" } else { "card setup-row disabled" },
                                    label { class: "watch-check setup-enable",
                                        input {
                                            r#type: "checkbox",
                                            checked: enabled,
                                            onchange: move |e| {
                                                let checked = e.checked();
                                                setup.with_mut(|s| {
                                                    if let Some(item) = s.sources.iter_mut().find(|x| x.id == id_toggle) {
                                                        item.enabled = checked;
                                                    }
                                                });
                                                save_log_setup(&setup());
                                                on_changed.call(());
                                            },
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
                                    button {
                                        class: "btn watch-danger",
                                        onclick: move |_| {
                                            setup.with_mut(|s| s.sources.retain(|x| x.id != id_remove));
                                            save_log_setup(&setup());
                                            on_changed.call(());
                                            on_status.call("Preset folder removed.".into());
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
    }
}

fn add_source(setup: &mut Signal<LogSetup>, path: PathBuf) {
    let path_text = path.display().to_string();
    setup.with_mut(|s| {
        if s.sources.iter().any(|item| paths_equal(&item.path, &path_text)) {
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
            if s.sources.iter().any(|item| paths_equal(&item.path, &path_text)) {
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
    a.replace('/', "\\").eq_ignore_ascii_case(&b.replace('/', "\\"))
}
