//! Attack rules page: which signs count on Investigate, how heavily, and where not to look.
//! The user can add rules, change the words the rules look for, and move a rule set to
//! another PC or app.

use crate::advice::{advice, STARTERS};
use crate::attack_rules::{
    parse_paths, parse_statuses, save_rules, save_to, AttackRules, OwnRule, Rule, RuleId, RuleInfo,
    RuleSettings, Unit, KNOWN_SOURCE, MAX_COUNT, MAX_NOTE, MAX_POINTS, RULES,
};
use crate::investigate::Source;
use crate::investigate_view::{Advised, Analysis, InvestigateState, Steps};
use crate::sequence::{Same, Step, What, MAX_STEPS};
use crate::ui::{format_count, Icon};
use crate::wordlists::{clean_words, ListInfo, WordList, LISTS};
use dioxus::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Row {
    Rule(RuleId),
    List(WordList),
}

impl Row {
    fn dom_id(self) -> String {
        match self {
            Self::Rule(RuleId::BuiltIn(rule)) => format!("rule-{}", rule as usize),
            Self::Rule(RuleId::Own(id)) => format!("own-rule-{id}"),
            Self::List(list) => format!("word-list-{}", list as usize),
        }
    }
}

/// Edits stay here until they are saved, also when another page is opened in between.
#[derive(Clone, Copy, PartialEq)]
pub struct RulesDraft {
    draft: Signal<AttackRules>,
    open: Signal<Option<Row>>,
    /// The second tab, with the words and names.
    words: Signal<bool>,
    /// Shows points instead of the questions.
    exact: Signal<bool>,
    /// Goes up when the fields must show the draft again instead of what was typed.
    shown: Signal<u32>,
}

pub fn use_rules_draft(saved: Signal<AttackRules>) -> RulesDraft {
    RulesDraft {
        draft: use_signal(|| saved.peek().clone()),
        open: use_signal(|| None),
        words: use_signal(|| false),
        exact: use_signal(|| false),
        shown: use_signal(|| 0),
    }
}

impl RulesDraft {
    pub fn open_rule(mut self, rule: Option<RuleId>) {
        self.open.set(rule.map(Row::Rule));
        self.words.set(false);
    }

    fn show(mut self, words: bool, row: Option<Row>) {
        self.open.set(row);
        self.words.set(words);
    }

    /// Saves one more admin right away. Other edits that are not saved yet stay that way.
    pub fn add_admin(self, mut saved: Signal<AttackRules>, user: &str) -> Result<(), String> {
        let add = |rules: &AttackRules| {
            let mut rules = rules.clone();
            rules.admins.push(user.to_string());
            rules.admins = clean_words(rules.admins.iter().map(String::as_str));
            rules
        };
        let rules = add(&saved.peek());
        save_rules(&rules)?;
        saved.set(rules);
        let draft = add(&self.draft.peek());
        self.replace(draft);
        Ok(())
    }

    fn replace(mut self, rules: AttackRules) {
        self.draft.set(rules);
        self.shown += 1;
    }

    fn change(mut self, rule: Rule, change: impl FnOnce(&mut RuleSettings)) {
        let mut rules = self.draft.write();
        let mut settings = rules.get(rule);
        change(&mut settings);
        rules.set(rule, settings);
    }

    fn change_own(mut self, id: u64, change: impl FnOnce(&mut OwnRule)) {
        if let Some(own) = self.draft.write().own.iter_mut().find(|o| o.id == id) {
            change(own);
        }
    }
}

const FILE_KIND: &str = "Attack rules";

#[component]
pub fn RulesPage(
    state: InvestigateState,
    edit: RulesDraft,
    analysis: Option<Analysis>,
    busy: bool,
    on_status: EventHandler<String>,
    on_investigate: EventHandler<()>,
) -> Element {
    let mut saved = state.rules;
    let RulesDraft {
        mut draft,
        open,
        words,
        mut exact,
        shown,
    } = edit;
    use_effect(move || {
        // Also runs when a rule sends the user to its words on the other tab.
        let _ = words();
        if let Some(row) = *open.peek() {
            let _ = document::eval(&format!(
                "document.getElementById('{}')?.scrollIntoView({{block:'center'}})",
                row.dom_id()
            ));
        }
    });
    let unsaved = draft.read().cleaned() != *saved.read();
    let defaults = *draft.read() == AttackRules::default().with_admins(&draft.read().admins);
    let save = move |_| {
        let rules = draft.peek().cleaned();
        match save_rules(&rules) {
            Ok(()) => {
                edit.replace(rules.clone());
                saved.set(rules);
                on_status.call("Attack rules saved.".into());
            }
            Err(e) => on_status.call(e),
        }
    };
    let import = move |_| {
        spawn(async move {
            let picked = rfd::AsyncFileDialog::new()
                .add_filter(FILE_KIND, &["json"])
                .set_title("Import attack rules")
                .pick_file()
                .await;
            let Some(file) = picked else { return };
            let result = std::fs::read_to_string(file.path())
                .map_err(|e| format!("Could not read the file: {e}"))
                .and_then(|text| AttackRules::from_json(&text));
            on_status.call(match result {
                Ok(rules) => {
                    let admins = draft.peek().admins.clone();
                    edit.replace(rules.with_admins(&admins));
                    "Attack rules imported. Check them, then choose Save rules.".into()
                }
                Err(e) => e,
            });
        });
    };
    let export = move |_| {
        let rules = draft.peek().cleaned().with_admins(&[]);
        spawn(async move {
            let picked = rfd::AsyncFileDialog::new()
                .add_filter(FILE_KIND, &["json"])
                .set_file_name("attack-rules.json")
                .set_title("Export attack rules")
                .save_file()
                .await;
            let Some(file) = picked else { return };
            on_status.call(match save_to(file.path(), &rules) {
                Ok(()) => format!("Saved {}", file.path().display()),
                Err(e) => e,
            });
        });
    };
    let mut choosing = use_signal(|| false);
    let mut add = move |rule: OwnRule| {
        choosing.set(false);
        let id = draft.write().add_own(rule);
        edit.show(false, Some(Row::Rule(RuleId::Own(id))));
    };
    // Results of the previous rules say nothing about the saved ones.
    let current = analysis.filter(|a| a.inv.rules == *saved.read());
    let result = match &current {
        Some(a) => match a
            .inv
            .sources
            .iter()
            .filter(|s| Source::suspicious(s))
            .count()
        {
            1 => "1 source in the loaded logs is flagged as an attack with the saved rules.".into(),
            n => format!(
                "{} sources in the loaded logs are flagged as an attack with the saved rules.",
                format_count(n)
            ),
        },
        None if busy => "Checking the loaded logs with the saved rules…".into(),
        None => "Load logs to see what these rules find.".to_string(),
    };
    let groups: Vec<&[RuleInfo]> = RULES.chunk_by(|a, b| a.group == b.group).collect();
    let word_groups: Vec<&[ListInfo]> = LISTS.chunk_by(|a, b| a.group == b.group).collect();
    let missed = |rule: RuleId| {
        let list = &current.as_ref()?.inv.unlinked;
        list.iter().find(|u| u.rule == rule).map(|u| u.text.clone())
    };
    let own: Vec<u64> = draft.read().own.iter().map(|o| o.id).collect();
    let found = |rule: RuleId| {
        current
            .as_ref()
            .map(|a| a.inv.findings.iter().filter(|f| f.rule == rule).count())
    };

    rsx! {
        div { class: "rules-page",
            div { class: "section-head summary-head rules-bar",
                div {
                    h2 { class: "section-title", "What counts as attack activity" }
                    p { class: "section-sub", role: "status",
                        if unsaved { "You have changes that are not saved yet." } else { "Each rule is a sign of an attack. You choose which signs are enough for an alert. Rules are saved on this PC." }
                    }
                }
                div { class: "inv-tools",
                    button { class: "btn", onclick: move |_| on_investigate.call(()), Icon { name: "investigate" } "Open Investigate" }
                    button { class: "btn", title: "Use a rule set from another app or PC", onclick: import, "Import" }
                    button { class: "btn", title: "Save the rules on this page to a file", onclick: export, "Export" }
                    button { class: "btn", disabled: defaults, onclick: move |_| {
                        let admins = draft.peek().admins.clone();
                        edit.replace(AttackRules::default().with_admins(&admins));
                    }, "Use all defaults" }
                    button { class: "btn", disabled: !unsaved, onclick: move |_| edit.replace(saved.peek().clone()), "Discard changes" }
                    button { class: "btn btn-primary", disabled: !unsaved, onclick: save, "Save rules" }
                }
            }
            div { class: "card rules-limit",
                for n in exact().then(|| shown()) {
                    NumberField {
                        key: "{n}",
                        label: "Flag a source at",
                        unit: "points",
                        value: draft.read().flag_at,
                        default: AttackRules::default().flag_at,
                        min: 1,
                        max: MAX_POINTS,
                        on_change: move |v| draft.write().flag_at = v,
                    }
                }
                div {
                    p { "{result}" }
                    p { class: "muted", "The viewer reads logs and cannot block calls. Open a rule to see the risk and what to change in the app or its firewall to prevent it." }
                    if exact() {
                        p { class: "muted", "The points of all signs from one source are added up. It is flagged as an attack when the total reaches this number. A source that was already active a day or more before gets {KNOWN_SOURCE} points less, but not for rules with steps in order." }
                    }
                }
                button { class: "btn", onclick: move |_| exact.toggle(),
                    if exact() { "Hide points" } else { "Show exact points" }
                }
            }
            div { class: "rules-tabs",
                button {
                    class: "btn",
                    "aria-pressed": if words() { "false" } else { "true" },
                    onclick: move |_| edit.show(false, None),
                    "Rules"
                }
                button {
                    class: "btn",
                    "aria-pressed": if words() { "true" } else { "false" },
                    onclick: move |_| edit.show(true, None),
                    "Words and names"
                }
            }
            if words() {
                p { class: "muted rules-intro",
                    "The rules look for these words. Change them to fit the app behind your logs, then export the rule set to use it again."
                }
                for group in word_groups {
                    section { key: "{group[0].group}", class: "rules-group",
                        h2 { class: "section-title", "{group[0].group}" }
                        for info in group {
                            ListRow { key: "{info.list as usize}-{shown()}", list: info.list, edit }
                        }
                    }
                }
            } else {
                section { class: "rules-group",
                    div { class: "section-head",
                        h2 { class: "section-title", "Your own security risks" }
                        button {
                            class: "btn btn-primary",
                            "aria-expanded": if choosing() { "true" } else { "false" },
                            onclick: move |_| choosing.toggle(),
                            if choosing() { "Cancel" } else { "Add security risk" }
                        }
                    }
                    if choosing() {
                        div { class: "card starters",
                            p { class: "muted", "Choose the attack that is closest. You can change everything afterwards." }
                            button { class: "starter", onclick: move |_| add(OwnRule::default()),
                                strong { "Something else" }
                                span { class: "muted", "Start empty and describe the attack yourself." }
                            }
                            for s in STARTERS {
                                button { key: "{s.name}", class: "starter", onclick: move |_| add(s.rule()),
                                    strong { "{s.name}" }
                                    span { class: "muted", "{s.about}" }
                                }
                            }
                        }
                    } else if own.is_empty() {
                        p { class: "muted rules-intro",
                            "Add an attack that is not in the list below, or something only your app has, such as an export that should rarely run."
                        }
                    }
                    for id in own {
                        OwnRow { key: "{id}-{shown()}", id, edit, found: found(RuleId::Own(id)), missed: missed(RuleId::Own(id)) }
                    }
                }
                section { class: "rules-group",
                    h2 { class: "section-title", "Known admins" }
                    for n in [shown()] {
                        div { key: "{n}", class: "card rules-admins",
                            p { class: "muted",
                                "Changes to email addresses, passwords and accounts are normal work for these users and are not flagged. Changes to roles still are, and Investigate asks if they are OK. Attack text, failed logins and other signs count for everyone."
                            }
                            WordsField {
                                label: "Users, one per line, written as in the logs (UserId). They stay on this PC and are not exported.",
                                words: draft.read().admins.clone(),
                                on_change: move |v| draft.write().admins = v,
                            }
                            ListField {
                                label: "Paths only admins should use for changes, separated by commas",
                                placeholder: "*/Admin/*",
                                value: draft.read().admin_paths.join(", "),
                                on_change: move |v: String| draft.write().admin_paths = parse_paths(&v),
                            }
                        }
                    }
                }
                for group in groups {
                    section { key: "{group[0].group}", class: "rules-group",
                        h2 { class: "section-title", "{group[0].group}" }
                        for info in group {
                            RuleRow {
                                key: "{info.rule as usize}-{shown()}",
                                rule: info.rule,
                                edit,
                                found: found(info.rule.into()),
                            }
                        }
                    }
                }
            }
        }
    }
}

/// What the points of a sign mean, as the answer to "Is this an attack on its own?".
#[derive(Debug, Clone, Copy, PartialEq)]
enum Answer {
    Always,
    NewSource,
    WithStrong,
    WithSeveral,
    No,
}

impl Answer {
    const ALL: [Answer; 5] = [
        Self::Always,
        Self::NewSource,
        Self::WithStrong,
        Self::WithSeveral,
        Self::No,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Always => "Yes, always",
            Self::NewSource => "Yes, unless the source was already active a day before",
            Self::WithStrong => "Only together with another strong sign",
            Self::WithSeveral => "Only together with several other signs",
            Self::No => "No, only list it",
        }
    }

    fn of(points: u32, flag_at: u32) -> Self {
        match points {
            0 => Self::No,
            p if p >= flag_at + KNOWN_SOURCE => Self::Always,
            p if p >= flag_at => Self::NewSource,
            p if p * 2 >= flag_at => Self::WithStrong,
            _ => Self::WithSeveral,
        }
    }

    /// Points that give this answer. The default of the rule is used when it fits.
    fn points(self, flag_at: u32, default: u32) -> u32 {
        if Self::of(default, flag_at) == self {
            return default;
        }
        match self {
            Self::Always => (flag_at + KNOWN_SOURCE).min(MAX_POINTS),
            Self::NewSource => flag_at,
            Self::WithStrong => flag_at.div_ceil(2),
            Self::WithSeveral => flag_at.div_ceil(4),
            Self::No => 0,
        }
    }

    /// The answers that are possible with this limit.
    fn choices(flag_at: u32, default: u32) -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|a| Self::of(a.points(flag_at, default), flag_at) == *a)
            .collect()
    }
}

/// Asks what a sign means, or shows its points when the user wants the exact numbers.
#[component]
fn AnswerField(
    #[props(into)] question: String,
    #[props(into)] exact_label: String,
    points: u32,
    default: u32,
    /// Steps in order count in full for every source, so there is no answer for new sources only.
    #[props(default)]
    by_steps: bool,
    edit: RulesDraft,
    on_change: EventHandler<u32>,
) -> Element {
    let flag_at = edit.draft.read().flag_at.clamp(1, MAX_POINTS);
    if (edit.exact)() {
        return rsx! {
            NumberField { label: exact_label, unit: "", value: points, default, min: 0, max: MAX_POINTS, on_change }
        };
    }
    let mut now = Answer::of(points, flag_at);
    let mut choices = Answer::choices(flag_at, default);
    if by_steps {
        choices.retain(|a| *a != Answer::NewSource);
        if now == Answer::NewSource {
            now = Answer::Always;
        }
    }
    rsx! {
        label { class: "setup-field",
            span { "{question}" }
            select {
                class: "select rule-answer",
                onchange: move |e| {
                    if let Some(a) = Answer::ALL.iter().find(|a| a.label() == e.value()) {
                        on_change.call(a.points(flag_at, default));
                    }
                },
                for a in choices {
                    option { key: "{a.label()}", value: "{a.label()}", selected: a == now, "{a.label()}" }
                }
            }
        }
    }
}

/// What the rule can do on its own, as a short label and a style.
fn effect(settings: &RuleSettings, info: &RuleInfo, flag_at: u32) -> (&'static str, &'static str) {
    if !settings.enabled {
        ("Off", "")
    } else if settings.points >= flag_at {
        ("Attack on its own", "sev-high")
    } else if info.serious.is_some() && settings.serious >= flag_at {
        ("Attack when serious", "sev-medium")
    } else if settings.points == 0 && settings.serious == 0 {
        ("Only listed", "")
    } else {
        ("With other signs", "")
    }
}

/// The settings in one line, for a closed row.
fn summary(settings: &RuleSettings, info: &RuleInfo, exact: bool) -> String {
    let mut parts = Vec::new();
    if exact {
        parts.push(match info.serious {
            Some(_) => format!("{} or {} points", settings.points, settings.serious),
            None => format!("{} points", settings.points),
        });
    }
    if let Some((_, noun)) = info.at_least {
        parts.push(format!("{} {noun}", settings.at_least));
    }
    if let Some((_, unit, label)) = info.window {
        parts.push(format!(
            "{} {} {}",
            label.to_lowercase(),
            settings.window,
            unit.label()
        ));
    }
    match settings.skip.len() {
        0 => {}
        1 => parts.push("skips 1 path".into()),
        n => parts.push(format!("skips {n} paths")),
    }
    parts.join(" · ")
}

#[component]
fn RuleRow(rule: Rule, edit: RulesDraft, found: Option<usize>) -> Element {
    let mut open = edit.open;
    let info = rule.info();
    let tips = advice(rule);
    let defaults = rule.defaults();
    let settings = edit.draft.read().get(rule);
    let changed = edit.draft.read().is_changed(rule);
    let (label, style) = effect(&settings, info, edit.draft.read().flag_at);
    let row = Row::Rule(rule.into());
    let is_open = open() == Some(row);
    rsx! {
        div {
            id: "{row.dom_id()}",
            class: if settings.enabled { "card rule-row" } else { "card rule-row off" },
            div { class: "rule-head",
                input {
                    r#type: "checkbox",
                    checked: settings.enabled,
                    "aria-label": "Check for {info.name}",
                    onchange: move |e| edit.change(rule, |s| s.enabled = e.checked()),
                }
                button {
                    class: "rule-main",
                    "aria-expanded": if is_open { "true" } else { "false" },
                    onclick: move |_| open.set((!is_open).then_some(row)),
                    strong { "{info.name}" }
                    span { class: "muted", "{summary(&settings, info, (edit.exact)())}" }
                    span { class: "rule-about", "{info.about}" }
                }
                if changed { span { class: "tag", "Changed" } }
                span { class: "tag {style}", "{label}" }
                Found { found }
                Icon { name: chevron(is_open) }
            }
            if is_open {
                div { class: "rule-body",
                    div { class: "advice",
                        Advised { title: "The risk", text: tips.risk }
                        Steps { steps: tips.prevent.iter().map(|s| s.to_string()).collect::<Vec<_>>() }
                        Advised { title: "When it is found", text: tips.check }
                    }
                    div { class: "rule-fields",
                        AnswerField {
                            question: "Is this an attack on its own?",
                            exact_label: "Points",
                            points: settings.points,
                            default: defaults.points,
                            edit,
                            on_change: move |v| edit.change(rule, |s| s.points = v),
                        }
                        if let Some((_, when)) = info.serious {
                            AnswerField {
                                question: "And {when}?",
                                exact_label: "Points {when}",
                                points: settings.serious,
                                default: defaults.serious,
                                edit,
                                on_change: move |v| edit.change(rule, |s| s.serious = v),
                            }
                        }
                        if let Some((_, noun)) = info.at_least {
                            NumberField {
                                label: "At least",
                                unit: noun,
                                value: settings.at_least,
                                default: defaults.at_least,
                                min: 2,
                                max: MAX_COUNT,
                                on_change: move |v| edit.change(rule, |s| s.at_least = v),
                            }
                        }
                        if let Some((_, unit, label)) = info.window {
                            NumberField {
                                label,
                                unit: unit.label(),
                                value: settings.window,
                                default: defaults.window,
                                min: 1,
                                max: unit.max(),
                                on_change: move |v| edit.change(rule, |s| s.window = v),
                            }
                        }
                    }
                    label { class: "setup-field",
                        span { "Skip these paths, separated by commas. Only this rule skips them." }
                        input {
                            class: "input mono",
                            r#type: "text",
                            placeholder: "*/Health*, */Api/Market/*",
                            initial_value: "{settings.skip.join(\", \")}",
                            oninput: move |e| edit.change(rule, |s| s.skip = parse_paths(&e.value())),
                        }
                    }
                    if !rule.lists().is_empty() {
                        div { class: "rule-lists",
                            span { class: "muted", "Words this rule uses:" }
                            for list in rule.lists().iter().copied() {
                                button {
                                    key: "{list as usize}",
                                    class: "btn",
                                    onclick: move |_| edit.show(true, Some(Row::List(list))),
                                    "{list.info().name}"
                                }
                            }
                        }
                    }
                    if changed {
                        button {
                            class: "btn",
                            onclick: move |_| {
                                let mut rules = edit.draft.peek().clone();
                                rules.set(rule, rule.defaults());
                                edit.replace(rules);
                            },
                            "Use the defaults for this rule"
                        }
                    }
                }
            }
        }
    }
}

fn chevron(is_open: bool) -> &'static str {
    if is_open {
        "chevron-down"
    } else {
        "chevron-right"
    }
}

#[component]
fn Found(found: Option<usize>) -> Element {
    rsx! {
        span { class: "rule-found muted", title: "Findings in the loaded logs with the saved rules",
            if let Some(n) = found { "{format_count(n)} found" }
        }
    }
}

/// What an own rule can do, and its settings in one line.
fn describe_own(own: &OwnRule, flag_at: u32, exact: bool) -> (&'static str, &'static str, String) {
    let (label, style) = if !own.enabled {
        ("Off", "")
    } else if !own.is_complete() {
        ("Not complete", "sev-medium")
    } else if own.points >= flag_at {
        ("Attack on its own", "sev-high")
    } else if own.points == 0 {
        ("Only listed", "")
    } else {
        ("With other signs", "")
    };
    let mut parts = Vec::new();
    if exact {
        parts.push(format!("{} points", own.points));
    }
    if !own.sequence.is_empty() {
        let steps: Vec<String> = own
            .sequence
            .iter()
            .map(|s| s.what.count(s.at_least as usize))
            .collect();
        parts.push(steps.join(" → "));
        return (label, style, parts.join(" · "));
    }
    if own.at_least > 1 {
        parts.push(format!(
            "{} calls within {} minutes",
            own.at_least, own.window
        ));
    }
    for list in [&own.methods, &own.paths, &own.statuses] {
        if !list.is_empty() {
            parts.push(list.join(", "));
        }
    }
    match own.text.len() {
        0 => {}
        1 => parts.push("1 text".into()),
        n => parts.push(format!("{n} texts")),
    }
    (label, style, parts.join(" · "))
}

#[component]
fn OwnRow(
    id: u64,
    edit: RulesDraft,
    found: Option<usize>,
    /// Why the rule could not count some calls.
    missed: Option<String>,
) -> Element {
    let mut open = edit.open;
    let draft = edit.draft.read();
    let Some(own) = draft.own.iter().find(|o| o.id == id).cloned() else {
        return rsx! {};
    };
    let (label, style, summary) = describe_own(&own, draft.flag_at, (edit.exact)());
    drop(draft);
    let row = Row::Rule(RuleId::Own(id));
    let is_open = open() == Some(row);
    let title = own.title().to_string();
    let defaults = OwnRule::default();
    let by_steps = !own.sequence.is_empty();
    rsx! {
        div {
            id: "{row.dom_id()}",
            class: if own.enabled { "card rule-row" } else { "card rule-row off" },
            div { class: "rule-head",
                input {
                    r#type: "checkbox",
                    checked: own.enabled,
                    "aria-label": "Check for {title}",
                    onchange: move |e| edit.change_own(id, |o| o.enabled = e.checked()),
                }
                button {
                    class: "rule-main",
                    "aria-expanded": if is_open { "true" } else { "false" },
                    onclick: move |_| open.set((!is_open).then_some(row)),
                    strong { "{title}" }
                    span { class: "muted", "{summary}" }
                    if !own.about.is_empty() { span { class: "rule-about", "{own.about}" } }
                }
                span { class: "tag {style}", "{label}" }
                Found { found }
                Icon { name: chevron(is_open) }
            }
            if is_open {
                div { class: "rule-body",
                    label { class: "setup-field",
                        span { "Name, as shown on Investigate and in the reports" }
                        input {
                            class: "input",
                            r#type: "text",
                            maxlength: "80",
                            placeholder: "Large client export",
                            initial_value: "{own.name}",
                            oninput: move |e| edit.change_own(id, |o| o.name = e.value()),
                        }
                    }
                    NoteField {
                        label: "What happens in this attack",
                        placeholder: "Someone exports the full client list at night",
                        value: own.about.clone(),
                        on_change: move |v| edit.change_own(id, |o| o.about = v),
                    }
                    NoteField {
                        label: "The risk: what can go wrong",
                        placeholder: "Client data leaves the company",
                        value: own.risk.clone(),
                        on_change: move |v| edit.change_own(id, |o| o.risk = v),
                    }
                    NoteField {
                        label: "How to prevent it, one step per line",
                        placeholder: "Limit the number of exports per user",
                        value: own.prevent.clone(),
                        on_change: move |v| edit.change_own(id, |o| o.prevent = v),
                    }
                    div {
                        h3 { "How to recognise it in the logs" }
                        div { class: "btn-group", role: "group", "aria-label": "Kind of rule",
                            button {
                                class: if by_steps { "btn" } else { "btn is-on" },
                                "aria-pressed": if by_steps { "false" } else { "true" },
                                onclick: move |_| edit.change_own(id, |o| o.sequence.clear()),
                                "One kind of call"
                            }
                            button {
                                class: if by_steps { "btn is-on" } else { "btn" },
                                "aria-pressed": if by_steps { "true" } else { "false" },
                                onclick: move |_| edit.change_own(id, |o| if o.sequence.is_empty() {
                                    o.sequence = STARTERS[0].rule().sequence;
                                }),
                                "Steps in order"
                            }
                        }
                        p { class: "muted",
                            if by_steps {
                                "First this, then that. The rule finds it when every step happens in this order."
                            } else {
                                "Fill in at least one of method, path, status or text. A call has to fit every field you fill in. Without a known source, a rule that counts calls needs three times as many."
                            }
                        }
                    }
                    if let Some(text) = missed { p { class: "rule-missed", "{text}" } }
                    div { class: "rule-fields",
                        AnswerField {
                            question: "Is this an attack on its own?",
                            exact_label: "Points",
                            points: own.points,
                            default: defaults.points,
                            by_steps,
                            edit,
                            on_change: move |v| edit.change_own(id, |o| o.points = v),
                        }
                        if by_steps {
                            Choice {
                                label: "Who does all the steps",
                                options: Same::ALL.map(Same::label).to_vec(),
                                value: own.same.label(),
                                on_change: move |n: usize| edit.change_own(id, |o| o.same = Same::ALL[n]),
                            }
                        } else {
                        NumberField {
                            label: "At least",
                            unit: "calls",
                            value: own.at_least,
                            default: defaults.at_least,
                            min: 1,
                            max: MAX_COUNT,
                            on_change: move |v| edit.change_own(id, |o| o.at_least = v),
                        }
                        if own.at_least > 1 {
                            NumberField {
                                label: "Within",
                                unit: "minutes",
                                value: own.window,
                                default: defaults.window,
                                min: 1,
                                max: Unit::Minutes.max(),
                                on_change: move |v| edit.change_own(id, |o| o.window = v),
                            }
                        }
                        ListField {
                            label: "Methods",
                            placeholder: "POST, DELETE",
                            value: own.methods.join(", "),
                            on_change: move |v: String| edit.change_own(id, |o| o.methods = parse_paths(&v.to_ascii_uppercase())),
                        }
                        ListField {
                            label: "Statuses",
                            placeholder: "200, 5xx",
                            value: own.statuses.join(", "),
                            on_change: move |v: String| edit.change_own(id, |o| o.statuses = parse_statuses(&v)),
                        }
                        }
                    }
                    if by_steps {
                        StepList { id, sequence: own.sequence.clone(), edit }
                    } else {
                    ListField {
                        label: "Paths, separated by commas",
                        placeholder: "*/Export/*, */Reports/Download*",
                        value: own.paths.join(", "),
                        on_change: move |v: String| edit.change_own(id, |o| o.paths = parse_paths(&v)),
                    }
                    WordsField {
                        label: "Text in the path, the query string or the request body, one per line, such as format=all",
                        words: own.text.clone(),
                        on_change: move |v| edit.change_own(id, |o| o.text = v),
                    }
                    }
                    ListField {
                        label: "Skip these paths, separated by commas",
                        placeholder: "*/Health*",
                        value: own.skip.join(", "),
                        on_change: move |v: String| edit.change_own(id, |o| o.skip = parse_paths(&v)),
                    }
                    button {
                        class: "btn",
                        onclick: move |_| {
                            let mut rules = edit.draft.peek().clone();
                            rules.own.retain(|o| o.id != id);
                            edit.replace(rules);
                        },
                        "Delete this security risk"
                    }
                }
            }
        }
    }
}

/// The steps of a rule, in the order they have to happen.
#[component]
fn StepList(id: u64, sequence: Vec<Step>, edit: RulesDraft) -> Element {
    let change = move |n: usize, change: &dyn Fn(&mut Step)| {
        edit.change_own(id, |o| {
            if let Some(step) = o.sequence.get_mut(n) {
                change(step);
            }
        })
    };
    let count = sequence.len();
    rsx! {
        ol { class: "step-list",
            for (n, step) in sequence.into_iter().enumerate() {
                li { key: "{n}",
                    div { class: "rule-fields",
                        Choice {
                            label: if n == 0 { "First" } else { "Then" },
                            options: What::ALL.map(What::label).to_vec(),
                            value: step.what.label(),
                            on_change: move |w: usize| change(n, &|s| s.what = What::ALL[w]),
                        }
                        NumberField {
                            label: "At least",
                            unit: "times",
                            value: step.at_least,
                            default: 1,
                            min: 1,
                            max: MAX_COUNT,
                            on_change: move |v| change(n, &|s| s.at_least = v),
                        }
                        NumberField {
                            label: if n == 0 { "All within" } else { "After the step before, within" },
                            unit: "minutes",
                            value: step.within,
                            default: 30,
                            min: 1,
                            max: Unit::Minutes.max(),
                            on_change: move |v| change(n, &|s| s.within = v),
                        }
                        ListField {
                            label: if step.what == What::Any { "Paths, needed for this step" } else { "Only these paths, if you want" },
                            placeholder: "*/Client/*",
                            value: step.paths.join(", "),
                            on_change: move |v: String| change(n, &|s| s.paths = parse_paths(&v)),
                        }
                        if count > 2 {
                            button {
                                class: "btn",
                                "aria-label": "Remove step {n + 1}",
                                onclick: move |_| {
                                    let mut rules = edit.draft.peek().clone();
                                    if let Some(own) = rules.own.iter_mut().find(|o| o.id == id) {
                                        own.sequence.remove(n);
                                    }
                                    edit.replace(rules);
                                },
                                "Remove"
                            }
                        }
                    }
                }
            }
        }
        if count < MAX_STEPS {
            button {
                class: "btn",
                onclick: move |_| edit.change_own(id, |o| o.sequence.push(Step::default())),
                "Add a step"
            }
        }
    }
}

/// A list to choose one option from. Reports its position.
#[component]
fn Choice(
    #[props(into)] label: String,
    options: Vec<&'static str>,
    value: &'static str,
    on_change: EventHandler<usize>,
) -> Element {
    let all = options.clone();
    rsx! {
        label { class: "setup-field",
            span { "{label}" }
            select {
                class: "select",
                onchange: move |e| {
                    if let Some(n) = all.iter().position(|o| *o == e.value()) {
                        on_change.call(n);
                    }
                },
                for o in options {
                    option { key: "{o}", value: "{o}", selected: o == value, "{o}" }
                }
            }
        }
    }
}

#[component]
fn ListRow(list: WordList, edit: RulesDraft) -> Element {
    let mut open = edit.open;
    let info = list.info();
    let words = edit.draft.read().words.get(list);
    let changed = edit.draft.read().words.is_changed(list);
    let row = Row::List(list);
    let is_open = open() == Some(row);
    rsx! {
        div { id: "{row.dom_id()}", class: "card rule-row",
            div { class: "rule-head",
                button {
                    class: "rule-main",
                    "aria-expanded": if is_open { "true" } else { "false" },
                    onclick: move |_| open.set((!is_open).then_some(row)),
                    strong { "{info.name}" }
                    span { class: "muted", "{list_summary(&words)}" }
                }
                if changed { span { class: "tag", "Changed" } }
                Icon { name: chevron(is_open) }
            }
            if is_open {
                div { class: "rule-body",
                    p { class: "muted", "{info.about}" }
                    WordsField {
                        label: "One per line, at least 2 letters. Capitals make no difference.",
                        words,
                        on_change: move |v: Vec<String>| {
                            let mut draft = edit.draft;
                            draft.write().words.set(list, v.iter().map(String::as_str));
                        },
                    }
                    if changed {
                        button {
                            class: "btn",
                            onclick: move |_| {
                                let mut rules = edit.draft.peek().clone();
                                rules.words.reset(list);
                                edit.replace(rules);
                            },
                            "Use the defaults for this list"
                        }
                    }
                }
            }
        }
    }
}

fn list_summary(words: &[String]) -> String {
    const SHOWN: usize = 5;
    match words.len() {
        0 => "Empty".into(),
        n if n <= SHOWN => words.join(", "),
        n => format!("{} and {} more", words[..SHOWN].join(", "), n - SHOWN),
    }
}

#[component]
fn ListField(
    #[props(into)] label: String,
    #[props(into)] placeholder: String,
    value: String,
    on_change: EventHandler<String>,
) -> Element {
    rsx! {
        label { class: "setup-field",
            span { "{label}" }
            input {
                class: "input mono",
                r#type: "text",
                placeholder,
                initial_value: "{value}",
                oninput: move |e| on_change.call(e.value()),
            }
        }
    }
}

#[component]
fn NoteField(
    label: &'static str,
    placeholder: &'static str,
    value: String,
    on_change: EventHandler<String>,
) -> Element {
    rsx! {
        label { class: "setup-field",
            span { "{label}" }
            textarea {
                class: "input",
                rows: "{value.lines().count().clamp(1, 5) + 1}",
                maxlength: "{MAX_NOTE}",
                placeholder,
                initial_value: "{value}",
                oninput: move |e| on_change.call(e.value()),
            }
        }
    }
}

#[component]
fn WordsField(
    #[props(into)] label: String,
    words: Vec<String>,
    on_change: EventHandler<Vec<String>>,
) -> Element {
    rsx! {
        label { class: "setup-field",
            span { "{label}" }
            textarea {
                class: "input mono",
                rows: "{words.len().clamp(2, 11) + 1}",
                spellcheck: "false",
                initial_value: words.join("\n"),
                oninput: move |e| on_change.call(clean_words(e.value().lines())),
            }
        }
    }
}

/// The field keeps what is typed, so it can be empty for a moment. Empty means the default,
/// which is also the placeholder.
#[component]
fn NumberField(
    #[props(into)] label: String,
    #[props(into)] unit: String,
    value: u32,
    default: u32,
    min: u32,
    max: u32,
    on_change: EventHandler<u32>,
) -> Element {
    rsx! {
        label { class: "setup-field rule-field",
            span { "{label}" }
            span { class: "rule-number",
                input {
                    class: "input",
                    r#type: "number",
                    min: "{min}",
                    max: "{max}",
                    placeholder: "{default}",
                    initial_value: "{value}",
                    oninput: move |e| on_change.call(e.value().trim().parse().unwrap_or(default)),
                }
                if !unit.is_empty() { span { "{unit}" } }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_own_rule_says_when_it_is_not_complete() {
        let mut own = OwnRule::default();
        assert_eq!(describe_own(&own, 40, false).0, "Not complete");
        own.paths = vec!["*/Export*".into()];
        own.at_least = 20;
        assert_eq!(
            describe_own(&own, 40, true),
            (
                "Attack on its own",
                "sev-high",
                "40 points · 20 calls within 60 minutes · */Export*".to_string()
            )
        );
        own.points = 10;
        assert_eq!(describe_own(&own, 40, false).0, "With other signs");
    }

    #[test]
    fn labels_say_what_a_rule_does_on_its_own() {
        let label = |rule: Rule, flag_at| effect(&rule.defaults(), rule.info(), flag_at).0;
        assert_eq!(label(Rule::Injection, 40), "Attack on its own");
        assert_eq!(label(Rule::Injection, 50), "Attack when serious");
        assert_eq!(label(Rule::Burst, 40), "With other signs");
        assert_eq!(label(Rule::OtherSecurity, 40), "Only listed");
        let mut off = Rule::Injection.defaults();
        off.enabled = false;
        assert_eq!(effect(&off, Rule::Injection.info(), 40).0, "Off");
        assert_eq!(
            summary(&Rule::Burst.defaults(), Rule::Burst.info(), true),
            "20 points · 10 rejected calls · within 5 minutes"
        );
        assert_eq!(
            summary(&Rule::Injection.defaults(), Rule::Injection.info(), false),
            ""
        );
    }

    #[test]
    fn an_answer_gives_points_that_mean_the_same() {
        let answers = |rule: Rule| {
            let s = rule.defaults();
            (Answer::of(s.points, 40), Answer::of(s.serious, 40))
        };
        assert_eq!(
            answers(Rule::Injection),
            (Answer::NewSource, Answer::Always)
        );
        assert_eq!(
            answers(Rule::EmailChange),
            (Answer::WithSeveral, Answer::WithStrong)
        );
        for flag_at in 1..=MAX_POINTS {
            for points in 0..=MAX_POINTS {
                let answer = Answer::of(points, flag_at);
                assert!(
                    Answer::choices(flag_at, 25).contains(&answer),
                    "{points} of {flag_at}"
                );
                assert_eq!(answer.points(flag_at, points), points);
            }
        }
        assert_eq!(Answer::choices(40, 40), Answer::ALL);
    }
}
