//! Known risks page: security problems that are already public (CVEs), but only the ones in the
//! packages and .NET versions of the user's own apps.

use crate::cve::{
    add_folders, add_remote_from as save_remote_app, load_saved, long_day, look_up, read_app, save,
    App, CheckedApp, Kind, Report, Risk, Saved, Severity, Urgency,
};
use crate::investigate_view::Advised;
use crate::packages::{
    branches, deploy_branch, parse_remote_from, remote_branches, remote_branches_cached,
    remote_is_azure, AppPackages, Branch,
};
use crate::risks_report::{default_risks_pdf_name, write_risks_pdf, RisksExport};
use crate::ui::{copy_text, format_count, Icon};
use dioxus::prelude::*;
use std::path::PathBuf;

const GROUPS: [(Urgency, &str, &str); 3] = [
    (
        Urgency::First,
        "Fix first",
        "Already used in attacks, critical, or without security updates.",
    ),
    (
        Urgency::Next,
        "Fix next",
        "Serious, but not known to be used in attacks.",
    ),
    (
        Urgency::Later,
        "Fix with the next update",
        "Medium and low problems.",
    ),
];

/// Lives in the app, so a check goes on while another page is open.
#[derive(Clone, Copy, PartialEq)]
pub struct RisksState {
    saved: Signal<Saved>,
    /// What the running check is doing now.
    busy: Signal<Option<String>>,
    open: Signal<Option<String>>,
    /// Show only this app.
    only: Signal<Option<String>>,
    /// The status line of the app. A handler of the page would be gone when a check ends later.
    status: Signal<String>,
}

pub fn use_risks_state(status: Signal<String>) -> RisksState {
    RisksState {
        saved: use_signal(load_saved),
        busy: use_signal(|| None),
        open: use_signal(|| None),
        only: use_signal(|| None),
        status,
    }
}

impl RisksState {
    /// Number of risks to fix first, for the menu.
    pub fn fix_first(&self) -> usize {
        let saved = self.saved.read();
        let risks = saved.report.iter().flat_map(|r| &r.risks);
        risks.filter(|r| r.urgency() == Urgency::First).count()
    }

    fn change_apps(mut self, change: impl FnOnce(&mut Vec<App>)) {
        change(&mut self.saved.write().apps);
        let saved = save(&self.saved.peek());
        if let Err(e) = saved {
            self.status.set(e);
        }
    }

    fn check(mut self) {
        if self.busy.peek().is_some() {
            return;
        }
        let apps = self.saved.peek().apps.clone();
        self.busy.set(Some("Starting…".into()));
        // Not tied to this page, so it also finishes when the user opens another one.
        dioxus::core::spawn_forever(async move {
            let count = apps.len();
            self.busy.set(Some(format!("Reading {count} apps…")));
            let mut set = tokio::task::JoinSet::new();
            for (n, app) in apps.into_iter().enumerate() {
                set.spawn_blocking(move || (n, read_app(&app)));
            }
            let mut slots: Vec<Option<(CheckedApp, AppPackages)>> =
                (0..count).map(|_| None).collect();
            let mut done = 0;
            while let Some(joined) = set.join_next().await {
                done += 1;
                self.busy
                    .set(Some(format!("Reading apps ({done} of {count})…")));
                if let Ok((n, pair)) = joined {
                    if let Some(slot) = slots.get_mut(n) {
                        *slot = Some(pair);
                    }
                }
            }
            let read: Vec<_> = slots.into_iter().flatten().collect();
            self.busy
                .set(Some("Comparing with the lists of known problems…".into()));
            let report = tokio::task::spawn_blocking(move || look_up(read)).await;
            self.busy.set(None);
            let Ok(report) = report else {
                self.status
                    .set("The check stopped because of an error.".into());
                return;
            };
            let message = format!("Known risks checked: {} found.", report.risks.len());
            self.saved.write().report = Some(report);
            let saved = save(&self.saved.peek());
            self.status.set(saved.err().unwrap_or(message));
        });
    }
}

#[component]
pub fn RisksPage(state: RisksState, tz_offset: i32) -> Element {
    let RisksState {
        saved,
        busy,
        mut only,
        mut status,
        ..
    } = state;
    let Saved { apps, report } = saved();
    let running = busy().is_some();
    let names: Vec<String> = apps.iter().map(App::name).collect();
    let no_apps = apps.is_empty();
    let chosen = only().filter(|name| names.contains(name));
    let changed = report
        .as_ref()
        .is_some_and(|r| !r.apps.iter().map(|a| &a.app).eq(apps.iter()));
    let shown: Vec<Risk> = report
        .iter()
        .flat_map(|r| &r.risks)
        .filter(|r| {
            let used_by = |name: &String| r.uses.iter().any(|u| u.app == *name);
            chosen.as_ref().is_none_or(used_by)
        })
        .cloned()
        .collect();
    let mut source = use_signal(|| "devops".to_string());
    let mut remote = use_signal(String::new);
    let add = move |_| {
        spawn(async move {
            let picked = rfd::AsyncFileDialog::new()
                .set_title("Choose the source folders of your apps")
                .pick_folders()
                .await;
            let Some(picked) = picked else { return };
            let folders: Vec<PathBuf> = picked.iter().map(|f| f.path().to_path_buf()).collect();
            let mut next = state.saved.peek().apps.clone();
            let next = tokio::task::spawn_blocking(move || {
                add_folders(&mut next, &folders);
                next
            });
            if let Ok(next) = next.await {
                state.change_apps(|apps| *apps = next);
            }
        });
    };
    let add_remote_app = move |_| {
        add_remote_from(state, source().clone(), remote().trim().to_string(), remote);
    };
    let list = shown.clone();
    let copy = move |_| {
        copy_text(&as_text(&list));
        status.set("List copied.".into());
    };
    let can_export = report.is_some();
    let export = {
        let report = report.clone();
        let risks = shown.clone();
        let only_app = chosen.clone();
        move |_| {
            let Some(report) = report.clone() else { return };
            let export = RisksExport {
                generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
                checked_at: checked_at(&report, tz_offset),
                only_app: only_app.clone(),
                changed,
                report,
                risks: risks.clone(),
            };
            spawn(async move {
                let picked = rfd::AsyncFileDialog::new()
                    .add_filter("PDF", &["pdf"])
                    .set_file_name(&default_risks_pdf_name())
                    .save_file()
                    .await;
                let Some(file) = picked else { return };
                let path = file.path().to_path_buf();
                status.set("Writing the PDF…".into());
                let result = tokio::task::spawn_blocking(move || {
                    write_risks_pdf(&path, &export).map(|_| path)
                })
                .await
                .unwrap_or_else(|e| Err(format!("Export failed: {e}")));
                status.set(match result {
                    Ok(path) => format!("Saved {}", path.display()),
                    Err(e) => e,
                });
            });
        }
    };

    rsx! {
        div { class: "rules-page",
            div { class: "section-head summary-head rules-bar",
                div {
                    h2 { class: "section-title", "Known security problems in your apps" }
                    p { class: "section-sub", role: "status",
                        if let Some(text) = busy() {
                            "{text}"
                        } else if let Some(r) = &report {
                            "Last checked {checked_at(r, tz_offset)}. New problems are published every day, so check again before each release."
                        } else {
                            "Add your apps, then choose Check now."
                        }
                    }
                }
                div { class: "inv-tools",
                    if names.len() > 1 && report.is_some() {
                        select {
                            class: "select",
                            "aria-label": "Show the risks of",
                            onchange: move |e| only.set(Some(e.value()).filter(|v| !v.is_empty())),
                            option { value: "", selected: chosen.is_none(), "All apps" }
                            for name in names {
                                option { key: "{name}", value: "{name}", selected: chosen.as_ref() == Some(&name), "{name}" }
                            }
                        }
                    }
                    button { class: "btn", disabled: shown.is_empty(), onclick: copy, Icon { name: "copy" } "Copy list" }
                    button { class: "btn", disabled: !can_export, onclick: export, Icon { name: "download" } "Export PDF" }
                    button {
                        class: "btn btn-primary",
                        disabled: running || no_apps,
                        onclick: move |_| state.check(),
                        if running { "Checking…" } else { "Check now" }
                    }
                }
            }
            if let Some(r) = &report {
                div { class: "card risks-result",
                    p { strong { "{result(&shown)}" } }
                    if changed {
                        p { class: "rule-missed", "You changed the apps or branches after this check. Choose Check now for a new result." }
                    }
                    for text in r.missing.iter() {
                        p { key: "{text}", class: "rule-missed", "{text}" }
                    }
                    p { class: "muted",
                        "A package on this list is not proof that your app can be attacked through it. Mistakes in your own code, such as a page without a login check, are never on public lists."
                    }
                }
                for (urgency, title, about) in GROUPS {
                    RiskGroup {
                        key: "{title}",
                        title,
                        about,
                        risks: shown.iter().filter(|r| r.urgency() == urgency).cloned().collect::<Vec<_>>(),
                        state,
                    }
                }
            }
            section { class: "rules-group",
                div { class: "section-head",
                    h2 { class: "section-title", "Your apps" }
                    button { class: "btn", disabled: running, onclick: add, Icon { name: "folder" } "Add apps" }
                }
                p { class: "muted rules-intro",
                    "Choose the folders with the source code, or add a Git or Azure DevOps path and branch to check before you deploy. Published folders on a server have no source. The viewer only reads. It sends the names and versions of public npm packages to npm, as npm audit does. The .NET packages are compared on this PC. Test projects and developer tools are skipped."
                }
                div { class: "risk-devops-add",
                    label { class: "setup-field",
                        span { "Source" }
                        select {
                            class: "select",
                            disabled: running,
                            "aria-label": "Source",
                            onchange: move |e| source.set(e.value()),
                            option { value: "devops", selected: source() == "devops", "Azure DevOps" }
                            option { value: "git", selected: source() == "git", "Git" }
                        }
                    }
                    label { class: "setup-field setup-field-wide",
                        span { if source() == "git" { "Git path" } else { "Azure DevOps path" } }
                        input {
                            class: "input",
                            r#type: "text",
                            disabled: running,
                            "aria-label": if source() == "git" { "Git path" } else { "Azure DevOps path" },
                            placeholder: if source() == "git" {
                                "https://github.com/org/repo.git"
                            } else {
                                "https://dev.azure.com/your-org/your-project/_git/RepoName"
                            },
                            value: "{remote}",
                            oninput: move |e| remote.set(e.value()),
                        }
                    }
                    button { class: "btn", disabled: running, onclick: add_remote_app, "Add repository" }
                }
                for app in apps {
                    AppRow {
                        key: "{app.id()}|{app.remote}",
                        checked: report.as_ref().and_then(|r| r.apps.iter().find(|a| a.app == app).cloned()),
                        app,
                        state,
                        running,
                    }
                }
            }
        }
    }
}

fn add_remote_from(
    state: RisksState,
    source: String,
    path: String,
    mut field: Signal<String>,
) {
    let mut busy = state.busy;
    let mut status = state.status;
    if path.is_empty() {
        status.set(if source == "git" {
            "Fill in the Git path.".into()
        } else {
            "Fill in the Azure DevOps path.".into()
        });
        return;
    }
    spawn(async move {
        busy.set(Some("Looking up the repository…".into()));
        let mut next = state.saved.peek().apps.clone();
        let result = tokio::task::spawn_blocking(move || {
            save_remote_app(&mut next, &source, &path).map(|()| next)
        })
        .await;
        busy.set(None);
        match result {
            Ok(Ok(next)) => {
                field.set(String::new());
                state.change_apps(|apps| *apps = next);
                status.set("Repository added. Choose the branch, then Check now.".into());
            }
            Ok(Err(e)) => status.set(e),
            Err(_) => status.set("The repository could not be added.".into()),
        }
    });
}

fn checked_at(report: &Report, tz_offset: i32) -> String {
    chrono::DateTime::from_timestamp_millis(report.checked_ms)
        .map(|t| t + chrono::Duration::minutes(tz_offset.into()))
        .map(|t| t.format("%-d %B %Y at %H:%M").to_string())
        .unwrap_or_default()
}

fn result(risks: &[Risk]) -> String {
    let first = risks
        .iter()
        .filter(|r| r.urgency() == Urgency::First)
        .count();
    match (risks.len(), first) {
        (0, _) => "No known problems were found in what was checked.".into(),
        (1, 0) => "1 thing to update.".into(),
        (n, 0) => format!(
            "{} things to update. None needs to go first.",
            format_count(n)
        ),
        (n, first) => format!(
            "{} to update. Start with the {first} under Fix first.",
            if n == 1 {
                "1 thing".to_string()
            } else {
                format!("{} things", format_count(n))
            }
        ),
    }
}

#[component]
fn RiskGroup(
    title: &'static str,
    about: &'static str,
    risks: Vec<Risk>,
    state: RisksState,
) -> Element {
    if risks.is_empty() {
        return rsx! {};
    }
    rsx! {
        section { class: "rules-group",
            div {
                h2 { class: "section-title", "{title} ({risks.len()})" }
                p { class: "section-sub", "{about}" }
            }
            for risk in risks {
                RiskRow { key: "{risk.name}@{risk.version}", risk, state }
            }
        }
    }
}

fn severity_style(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "sev-high",
        Severity::Moderate => "sev-medium",
        Severity::Low => "",
    }
}

/// The version change, or what is wrong with this .NET version.
fn headline(risk: &Risk) -> String {
    match (risk.kind, &risk.fix, &risk.ended) {
        (Kind::DotNet, _, Some(day)) => {
            format!("No security updates since {}", long_day(day))
        }
        (Kind::FrameworkSite, ..) | (Kind::DotNet, ..) => String::new(),
        (_, Some(fix), _) => format!("{} → {fix}", risk.version),
        (_, None, _) => format!("{}, no fixed version listed", risk.version),
    }
}

fn used_by(risk: &Risk) -> String {
    let apps: Vec<&str> = risk.uses.iter().map(|u| u.app.as_str()).collect();
    let mut text = format!("Used by {}", apps.join(", "));
    match risk.problems.len() {
        0 => {}
        1 => text += " · 1 known problem",
        n => text += &format!(" · {n} known problems"),
    }
    text
}

#[component]
fn RiskRow(risk: Risk, state: RisksState) -> Element {
    let mut open = state.open;
    let id = format!("{}@{}", risk.name, risk.version);
    let is_open = open().as_ref() == Some(&id);
    let severity = risk.severity();
    let chevron = if is_open {
        "chevron-down"
    } else {
        "chevron-right"
    };
    rsx! {
        div { class: "card rule-row",
            div { class: "rule-head",
                button {
                    class: "rule-main",
                    "aria-expanded": if is_open { "true" } else { "false" },
                    onclick: move |_| open.set((!is_open).then(|| id.clone())),
                    strong { "{risk.name}" }
                    span { class: "muted", "{headline(&risk)}" }
                    span { class: "rule-about", "{used_by(&risk)}" }
                }
                if risk.exploited() {
                    span { class: "tag sev-high", "Used in attacks" }
                }
                if risk.kind == Kind::DotNet {
                    span { class: "tag sev-high", "No updates" }
                } else if risk.kind != Kind::FrameworkSite {
                    span { class: "tag {severity_style(severity)}", "{severity.label()}" }
                }
                Icon { name: chevron }
            }
            if is_open {
                div { class: "rule-body",
                    div { class: "advice",
                        Advised { title: "What to do", text: "{risk.action()}" }
                        div {
                            h3 { "Where it is used" }
                            ul {
                                for u in risk.uses.iter() {
                                    li { key: "{u.app}", "{u.app}: {u.parts.join(\", \")}" }
                                }
                            }
                        }
                    }
                    if !risk.problems.is_empty() {
                        div { class: "risk-problems",
                            h3 { "Known problems" }
                            for p in risk.problems.iter().cloned() {
                                div { key: "{p.id}", class: "risk-problem",
                                    div { class: "risk-problem-head",
                                        strong { "{p.title}" }
                                        span { class: "tag {severity_style(p.severity)}", "{p.severity.label()}" }
                                        button {
                                            class: "link-btn",
                                            title: "Open the public page about this problem",
                                            onclick: {
                                                let url = p.url();
                                                move |_| {
                                                    let _ = webbrowser::open(&url);
                                                }
                                            },
                                            "{p.label()}"
                                        }
                                    }
                                    if let Some(e) = &p.exploited {
                                        p { class: "rule-missed",
                                            "On the list of problems used in attacks since {long_day(&e.since)}."
                                            if e.ransomware { " Also used for ransomware." }
                                        }
                                    }
                                    if !p.effect.is_empty() { p { class: "muted", "{p.effect}" } }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn AppRow(app: App, checked: Option<CheckedApp>, mut state: RisksState, running: bool) -> Element {
    let folder = app.folder.clone();
    let remote = app.remote.clone();
    let list = use_resource(move || {
        let folder = folder.clone();
        let remote = remote.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                if remote.trim().is_empty() {
                    Ok(branches(&folder))
                } else {
                    remote_branches_cached(&remote)
                }
            })
            .await
            .unwrap_or_else(|_| Err("The branches could not be read.".into()))
        }
    });
    let loaded = list();
    let list: Vec<Branch> = loaded
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .cloned()
        .unwrap_or_default();
    let branch_error = loaded.as_ref().and_then(|r| r.as_ref().err()).cloned();
    let current = app.branch.clone();
    let date = |name: &String| {
        list.iter()
            .find(|b| b.name == *name)
            .map(|b| b.date.clone())
            .filter(|d| !d.is_empty())
    };
    let commit = current.as_ref().and_then(date);
    let listed = current
        .as_ref()
        .is_none_or(|c| list.iter().any(|b| b.name == *c));
    let from_remote = !app.remote.trim().is_empty();
    let set_id = app.id();
    let remove_id = app.id();
    let saved_remote = app.remote.clone();
    let mut draft = use_signal(|| app.remote.clone());
    let mut draft_source = use_signal(|| {
        if app.remote.trim().is_empty() || remote_is_azure(&app.remote) {
            "devops".to_string()
        } else {
            "git".to_string()
        }
    });
    let save_remote = std::rc::Rc::new(move || {
        let text = draft().trim().to_string();
        let source = draft_source();
        let id = set_id.clone();
        let saved_source = if saved_remote.trim().is_empty() || remote_is_azure(&saved_remote) {
            "devops"
        } else {
            "git"
        };
        if text == saved_remote && source == saved_source {
            return;
        }
        spawn(async move {
            if text.is_empty() {
                state.change_apps(|apps| {
                    if let Some(app) = apps.iter_mut().find(|a| a.id() == id) {
                        app.remote.clear();
                    }
                });
                return;
            }
            state
                .busy
                .set(Some("Looking up the branches…".into()));
            let lookup = tokio::task::spawn_blocking(move || {
                let (url, named) = parse_remote_from(&source, &text)?;
                let branches = remote_branches(&url)?;
                Ok::<_, String>((url, named, branches))
            })
            .await;
            state.busy.set(None);
            match lookup {
                Ok(Ok((url, named, branches))) => {
                    draft.set(url.clone());
                    state.change_apps(|apps| {
                        if let Some(app) = apps.iter_mut().find(|a| a.id() == id) {
                            app.remote = url;
                            let keep = app
                                .branch
                                .as_ref()
                                .is_some_and(|b| branches.iter().any(|x| x.name == *b));
                            if !keep {
                                app.branch = named
                                    .filter(|name| branches.iter().any(|b| b.name == *name))
                                    .or_else(|| deploy_branch(&branches));
                            }
                        }
                    });
                }
                Ok(Err(e)) => state.status.set(e),
                Err(_) => state.status.set("The branches could not be read.".into()),
            }
        });
    });
    let save_on_change = save_remote.clone();
    let save_on_click = save_remote.clone();
    rsx! {
        div { class: "card risk-app",
            div { class: "risk-app-head",
                div { class: "risk-app-main",
                    strong { "{app.name()}" }
                    span { class: "muted", "{app.source_label()}" }
                    if let Some(c) = &checked {
                        if c.packages > 0 {
                            span { class: "muted", "{format_count(c.packages)} packages checked" }
                        }
                        for text in c.server.iter() {
                            span { key: "{text}", class: "muted", "{text}" }
                        }
                        for note in c.notes.iter() {
                            p { key: "{note}", class: "rule-missed", "{note}" }
                        }
                    }
                    if let Some(error) = branch_error {
                        p { class: "rule-missed", "{error}" }
                    }
                }
                button {
                    class: "btn",
                    disabled: running,
                    "aria-label": "Remove {app.name()} from the list",
                    onclick: move |_| state.change_apps(|apps| apps.retain(|a| a.id() != remove_id)),
                    "Remove"
                }
            }
            div { class: "risk-app-fields",
                label { class: "setup-field",
                    span { "Source" }
                    select {
                        class: "select",
                        disabled: running,
                        "aria-label": "Source for {app.name()}",
                        onchange: move |e| draft_source.set(e.value()),
                        option { value: "devops", selected: draft_source() == "devops", "Azure DevOps" }
                        option { value: "git", selected: draft_source() == "git", "Git" }
                    }
                }
                label { class: "setup-field risk-app-remote",
                    span { if draft_source() == "git" { "Git path" } else { "Azure DevOps path" } }
                    input {
                        class: "input",
                        r#type: "text",
                        disabled: running,
                        "aria-label": if draft_source() == "git" { "Git path" } else { "Azure DevOps path" },
                        placeholder: if draft_source() == "git" {
                            "https://github.com/org/repo.git"
                        } else {
                            "https://dev.azure.com/your-org/your-project/_git/RepoName"
                        },
                        value: "{draft}",
                        oninput: move |e| draft.set(e.value()),
                        onchange: move |_| save_on_change(),
                    }
                }
                button {
                    class: "btn",
                    disabled: running,
                    onclick: move |_| save_on_click(),
                    "Use path"
                }
                label { class: "setup-field",
                    span {
                        "Branch to check"
                        if let Some(day) = commit { ", last commit {long_day(&day)}" }
                    }
                    select {
                        class: "select",
                        disabled: running,
                        title: if from_remote {
                            "The branch on the repository. Check now fetches the newest commit on that branch."
                        } else {
                            "Only what git already fetched to this PC. Run git fetch for newer commits"
                        },
                        onchange: {
                            let set_id = app.id();
                            move |e| {
                                let branch = Some(e.value()).filter(|v| !v.is_empty());
                                state.change_apps(|apps| {
                                    if let Some(app) = apps.iter_mut().find(|a| a.id() == set_id) {
                                        app.branch = branch;
                                    }
                                });
                            }
                        },
                        if !from_remote {
                            option { value: "", selected: current.is_none(), "The files as they are now" }
                        } else if current.is_none() {
                            option { value: "", selected: true, "Choose a branch" }
                        }
                        if let Some(c) = current.clone().filter(|_| !listed) {
                            option { value: "{c}", selected: true, "{c}" }
                        }
                        for b in list {
                            option { key: "{b.name}", value: "{b.name}", selected: current.as_ref() == Some(&b.name), "{b.name}" }
                        }
                    }
                }
            }
        }
    }
}

/// The list as plain text, for a ticket or an email.
fn as_text(risks: &[Risk]) -> String {
    let mut text = String::new();
    for (urgency, title, _) in GROUPS {
        let group: Vec<&Risk> = risks.iter().filter(|r| r.urgency() == urgency).collect();
        if group.is_empty() {
            continue;
        }
        text += &format!("{title}\n");
        for r in group {
            let numbers: Vec<&str> = r.problems.iter().map(|p| p.label()).collect();
            text += &format!("- {}", r.name);
            for part in [headline(r), used_by(r), numbers.join(", ")] {
                if !part.is_empty() {
                    text += &format!(" · {part}");
                }
            }
            text += &format!("\n  {}\n", r.action());
        }
        text.push('\n');
    }
    text.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cve::{Problem, Use};
    use crate::packages::Ecosystem;

    fn risk(severity: Severity) -> Risk {
        Risk {
            kind: Kind::Package(Ecosystem::NuGet),
            name: "AutoMapper".into(),
            version: "16.2.0".into(),
            uses: vec![Use {
                app: "Shop".into(),
                parts: vec!["Shop.Web".into()],
                direct: true,
            }],
            fix: Some("16.3.0".into()),
            ended: None,
            problems: vec![Problem {
                id: "GHSA-a".into(),
                cve: Some("CVE-2026-1".into()),
                title: "Stops the app".into(),
                severity,
                effect: String::new(),
                exploited: None,
            }],
        }
    }

    #[test]
    fn the_copied_list_says_what_to_do() {
        assert_eq!(
            as_text(&[risk(Severity::High)]),
            "Fix next\n- AutoMapper · 16.2.0 → 16.3.0 · Used by Shop · 1 known problem · CVE-2026-1\n  Update AutoMapper to 16.3.0 or newer, then build and release the app again."
        );
    }

    #[test]
    fn the_result_names_what_goes_first() {
        assert!(result(&[]).starts_with("No known problems"));
        assert_eq!(result(&[risk(Severity::Low)]), "1 thing to update.");
        assert_eq!(
            result(&[risk(Severity::Critical), risk(Severity::High)]),
            "2 things to update. Start with the 1 under Fix first."
        );
    }

    #[test]
    fn a_dotnet_version_shows_when_its_updates_stopped() {
        let mut r = risk(Severity::High);
        r.kind = Kind::DotNet;
        r.ended = Some("2026-11-10".into());
        assert_eq!(headline(&r), "No security updates since 10 November 2026");
    }
}
