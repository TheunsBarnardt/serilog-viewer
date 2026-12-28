//! Errors page: failed requests grouped by cause, with what sets them apart from calls that work.

use crate::clusters::{ErrorCluster, Factor, Trend};
use crate::evidence::mask_tail;
use crate::filter::LogFilters;
use crate::format::clock;
use crate::investigate_view::Analysis;
use crate::known_errors::{Known, Status, Statuses};
use crate::marks::Marks;
use crate::redact::redact_text;
use crate::ui::{format_count, Icon};
use dioxus::prelude::*;
use std::collections::HashSet;

/// Which groups the page shows.
#[derive(Clone, Copy, PartialEq)]
enum Only {
    Trend(Trend),
    Known(Known),
}

#[component]
pub fn ErrorsPage(
    analysis: Option<Analysis>,
    known: Signal<Statuses>,
    marks: Signal<Marks>,
    redact: bool,
    tz: i32,
    on_filter: EventHandler<LogFilters>,
    on_open: EventHandler<usize>,
    on_investigate: EventHandler<()>,
    on_export: EventHandler<Vec<ErrorCluster>>,
    /// Fingerprint, and whether it is fixed.
    on_fixed: EventHandler<(String, bool)>,
) -> Element {
    let mut only = use_signal(|| None::<Only>);
    let attack = use_memo(use_reactive((&analysis,), move |(analysis,)| {
        analysis
            .map(|a| a.inv.attack_correlations(&marks.read()))
            .unwrap_or_default()
    }));
    let Some(analysis) = analysis else {
        return rsx! {
            div { class: "card empty-hero", role: "status",
                h2 { "Grouping errors…" }
                p { "Large logs take a few seconds the first time." }
            }
        };
    };
    let attack = attack.read();
    let clusters = &analysis.clusters;
    let from_attack = |c: &ErrorCluster| c.requests.intersection(&attack).count();
    let (hostile, bugs): (Vec<&ErrorCluster>, Vec<&ErrorCluster>) =
        clusters.iter().partition(|c| from_attack(c) * 2 > c.count);
    let requests: usize = clusters.iter().map(|c| c.count).sum();
    let events: usize = clusters.iter().map(|c| c.events).sum();
    let export = clusters.clone();
    let known = known.read();
    let status_of = |c: &ErrorCluster| known.get(&c.fingerprint).copied().unwrap_or_default();
    let is = |c: &ErrorCluster, only: Only| match only {
        Only::Trend(t) => c.trend == t,
        Only::Known(k) => status_of(c).known == Some(k),
    };
    let choices: Vec<(Only, &str, &str, usize)> = Trend::ALL
        .into_iter()
        .map(|t| (Only::Trend(t), t.label(), trend_meaning(t)))
        .chain(
            [Known::NeverSeen, Known::Returned].map(|k| (Only::Known(k), k.label(), k.meaning())),
        )
        .map(|(o, label, meaning)| (o, label, meaning, bugs.iter().filter(|c| is(c, o)).count()))
        .collect();
    let shown: Vec<&ErrorCluster> = bugs
        .iter()
        .copied()
        .filter(|c| only().is_none_or(|o| is(c, o)))
        .collect();
    let most = clusters.iter().map(|c| c.count).max().unwrap_or(1);
    let row = |c: &ErrorCluster| {
        rsx! {
            ErrorGroup {
                key: "{c.fingerprint}",
                cluster: c.clone(),
                attack: from_attack(c),
                status: status_of(c),
                most,
                redact,
                tz,
                on_filter,
                on_open,
                on_investigate,
                on_fixed,
            }
        }
    };

    rsx! {
        div { class: "errors-page",
            div { class: "section-head summary-head",
                div {
                    h2 { class: "section-title", "Error groups" }
                    p { class: "section-sub",
                        "{format_count(requests)} failed requests in {clusters.len()} groups, most frequent first. They wrote {format_count(events)} log events, each request is counted once."
                    }
                }
                button {
                    class: "btn",
                    disabled: clusters.is_empty(),
                    onclick: move |_| on_export.call(export.clone()),
                    Icon { name: "download" }
                    "Export groups"
                }
            }
            if let Some(e) = &analysis.history_error {
                p { class: "muted", role: "status", "{e}. New and returning errors are not marked." }
            }
            if clusters.is_empty() {
                div { class: "card empty-hero",
                    h2 { "No errors" }
                    p { "The loaded logs have no Error or Fatal events and no exceptions." }
                }
            } else {
                div { class: "btn-group", role: "group", "aria-label": "Show groups",
                    button {
                        class: if only().is_none() { "btn is-on" } else { "btn" },
                        "aria-pressed": if only().is_none() { "true" } else { "false" },
                        onclick: move |_| only.set(None),
                        "All {bugs.len()}"
                    }
                    for (choice, label, meaning, count) in choices {
                        button {
                            key: "{label}",
                            class: if only() == Some(choice) { "btn is-on" } else { "btn" },
                            "aria-pressed": if only() == Some(choice) { "true" } else { "false" },
                            title: "{meaning}",
                            disabled: count == 0 && only() != Some(choice),
                            onclick: move |_| only.set(Some(choice)),
                            "{label} {count}"
                        }
                    }
                }
                div { class: "err-list",
                    if shown.is_empty() {
                        p { class: "muted", "No groups like this." }
                    }
                    for c in shown {
                        {row(c)}
                    }
                }
                if !hostile.is_empty() {
                    div { class: "section-head",
                        div {
                            h2 { class: "section-title", "Probably caused by the attack" }
                            p { class: "section-sub", "Most of these requests came from sources with attack signs on Investigate. They can still point at real bugs, so check the busiest ones." }
                        }
                        button { class: "btn", onclick: move |_| on_investigate.call(()), Icon { name: "investigate" } "Open Investigate" }
                    }
                    div { class: "err-list",
                        for c in hostile {
                            {row(c)}
                        }
                    }
                }
            }
        }
    }
}

fn trend_meaning(trend: Trend) -> &'static str {
    match trend {
        Trend::Spiking => "At least 3 times as many as usual in the latest hour, or the latest day when several days are loaded",
        Trend::New => "First seen in the latest hour, or the latest day when several days are loaded",
        Trend::Ongoing => "Still happening at about the usual rate",
        Trend::Quiet => "Not seen in the latest hour, or the latest day when several days are loaded",
    }
}

#[component]
fn ErrorGroup(
    cluster: ErrorCluster,
    attack: usize,
    status: Status,
    most: usize,
    redact: bool,
    tz: i32,
    on_filter: EventHandler<LogFilters>,
    on_open: EventHandler<usize>,
    on_investigate: EventHandler<()>,
    on_fixed: EventHandler<(String, bool)>,
) -> Element {
    let mut open = use_signal(|| false);
    let text = |s: &str| {
        if redact {
            redact_text(s)
        } else {
            s.to_string()
        }
    };
    let c = &cluster;
    let peak = c.history.iter().copied().max().unwrap_or(1).max(1);
    let width = c.count as f64 / most.max(1) as f64 * 100.0;
    let kind = c
        .exception_type
        .rsplit('.')
        .next()
        .unwrap_or(&c.exception_type)
        .to_string();
    let requests = if c.count == 1 { "request" } else { "requests" };
    let comparison = &c.comparison;
    let filter = {
        let keys: HashSet<String> = (*c.requests).clone();
        let label = format!("{} failed {requests}: {kind}", format_count(c.count));
        move |_| on_filter.call(LogFilters::for_events(label.clone(), keys.clone()))
    };
    let sample = c.sample_id;
    let fixed = status.fixed_ms.is_some();
    let mark_fixed = {
        let fingerprint = c.fingerprint.clone();
        move |_| {
            on_fixed.call((
                fingerprint.clone(),
                status.known == Some(Known::Returned) || !fixed,
            ))
        }
    };
    let chevron: &'static str = if open() {
        "chevron-down"
    } else {
        "chevron-right"
    };

    rsx! {
        div { class: if open() { "card err-group open" } else { "card err-group" },
            button {
                class: "err-head",
                "aria-expanded": if open() { "true" } else { "false" },
                onclick: move |_| open.toggle(),
                span { class: "err-count",
                    strong { "{format_count(c.count)}" }
                    span { class: "bar-track", span { class: "bar-fill err", style: "width: {width}%;" } }
                }
                span { class: "err-cause",
                    span { class: "err-kind",
                        span { class: "tag trend-{c.trend.css()}", title: "{trend_meaning(c.trend)}", "{c.trend.label()}" }
                        if let Some(known) = status.known {
                            span { class: "tag known-{known.css()}", title: "{known.meaning()}", "{known.label()}" }
                        }
                        if let Some(ms) = status.fixed_ms {
                            span { class: "tag", title: "You marked this as fixed", "Fixed {clock(ms, tz, true)}" }
                        }
                        strong { title: "{c.exception_type}", "{kind}" }
                        if c.sql {
                            span { class: "tag", "SQL" }
                        }
                        if attack > 0 {
                            span { class: "tag trend-spiking", "{format_count(attack)} from the attack" }
                        }
                    }
                    if !c.message.is_empty() {
                        span { class: "err-message", "{text(&c.message)}" }
                    }
                }
                span { class: "err-place",
                    span { class: "mono", title: "{c.frame}", if c.frame.is_empty() { "No frame in your code" } else { "{last_parts(&c.frame)}" } }
                    span { class: "muted", title: "{c.endpoint()}",
                        "{c.endpoint()}"
                        if c.endpoints.len() > 1 {
                            " and {c.endpoints.len() - 1} more"
                        }
                    }
                }
                svg {
                    class: "err-spark",
                    view_box: "0 0 96 24",
                    "preserveAspectRatio": "none",
                    role: "img",
                    "aria-label": "Failed requests over the loaded period",
                    for (n, value) in c.history.iter().enumerate() {
                        rect {
                            x: "{n * 4}",
                            y: "{24.0 - bar(*value, peak)}",
                            width: "3",
                            height: "{bar(*value, peak)}",
                        }
                    }
                }
                span { class: "err-when",
                    span { "{clock(c.last_ms, tz, true)}" }
                    span { class: "muted", "since {clock(c.first_ms, tz, true)}" }
                }
                Icon { name: chevron }
            }
            if open() {
                div { class: "err-detail",
                    div {
                        h4 { "What is different" }
                        if comparison.failed < 3 || comparison.worked < 3 {
                            p { class: "muted",
                                "Not enough calls to compare. {c.endpoint()} has {format_count(comparison.failed)} failed and {format_count(comparison.worked)} successful in the loaded logs."
                            }
                        } else {
                            p { class: "muted",
                                "{format_count(comparison.failed)} failed calls against {format_count(comparison.worked)} successful calls to {c.endpoint()}."
                            }
                            if comparison.differences.is_empty() && comparison.duration.is_none() {
                                p { "Nothing stands out. Server, parameters and time look the same, so the cause is probably in the data or a service behind it." }
                            }
                            for (n, d) in comparison.differences.iter().enumerate() {
                                div { key: "{n}", class: "diff-row",
                                    span { class: "diff-name", "{factor_label(&d.factor, redact, tz)}" }
                                    span { class: "diff-bar", span { class: "bar-fill err", style: "width: {d.failed * 100.0}%;" } }
                                    span { "{percent(d.failed)} of failed" }
                                    span { class: "diff-bar", span { class: "bar-fill ok", style: "width: {d.worked * 100.0}%;" } }
                                    span { "{percent(d.worked)} of successful" }
                                }
                            }
                            if let Some((failed, worked)) = comparison.duration {
                                p { "Failed calls take {seconds(failed)}, successful ones {seconds(worked)} (median)." }
                            }
                        }
                    }
                    div {
                        h4 { "Where" }
                        p { class: "mono", if c.frame.is_empty() { "The stack trace has no frame in your own code." } else { "{c.frame}" } }
                        ul { class: "plain-list",
                            for (endpoint, n) in c.endpoints.iter().take(5) {
                                li { key: "{endpoint}", span { class: "mono", "{endpoint}" } span { class: "muted", "{format_count(*n)}" } }
                            }
                        }
                        if c.endpoints.len() > 5 {
                            p { class: "muted", "and {c.endpoints.len() - 5} more endpoints" }
                        }
                        p { class: "muted",
                            if c.affected == 0 {
                                "These requests name no client, account or user."
                            } else {
                                "Different clients, accounts or users named in these requests: {format_count(c.affected)}."
                            }
                        }
                    }
                    div { class: "err-actions",
                        button { class: "btn", onclick: filter, Icon { name: "events" } "Show {format_count(c.count)} {requests}" }
                        button { class: "btn", onclick: move |_| on_open.call(sample), Icon { name: "detail" } "Open an example" }
                        button {
                            class: "btn",
                            title: "The group is marked as returned when it happens again",
                            onclick: mark_fixed,
                            if !fixed { "Mark as fixed" } else if status.known == Some(Known::Returned) { "Mark as fixed again" } else { "Not fixed" }
                        }
                        if attack > 0 {
                            button { class: "btn", onclick: move |_| on_investigate.call(()), Icon { name: "investigate" } "Open Investigate" }
                        }
                    }
                }
            }
        }
    }
}

fn bar(value: usize, peak: usize) -> f64 {
    if value == 0 {
        1.0
    } else {
        (value as f64 / peak as f64 * 24.0).max(3.0)
    }
}

/// `Shop.Data.Orders.Load` → `Orders.Load`
fn last_parts(frame: &str) -> &str {
    frame
        .rmatch_indices('.')
        .nth(1)
        .map_or(frame, |(i, _)| &frame[i + 1..])
}

fn percent(share: f64) -> String {
    format!("{:.0}%", share * 100.0)
}

fn seconds(ms: i64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else {
        format!("{:.1} s", ms as f64 / 1000.0)
    }
}

fn factor_label(factor: &Factor, redact: bool, tz: i32) -> String {
    match factor {
        Factor::Server(name) => format!("Server is {name}"),
        Factor::Missing(name) => format!("{name} is missing"),
        Factor::Empty(name) => format!("{name} is empty"),
        Factor::Value(name, value) if redact => format!("{name} is {}", mask_tail(value)),
        Factor::Value(name, value) => format!("{name} is {value}"),
        Factor::Injected => "The request contains attack text".into(),
        Factor::Hour(start) => {
            let hour = |ms: i64| clock(ms, tz, false)[..5].to_string();
            format!(
                "Sent between {} and {}",
                hour(*start),
                hour(start + 3_600_000)
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_short_and_masked() {
        assert_eq!(last_parts("Shop.Data.Orders.Load"), "Orders.Load");
        assert_eq!(last_parts("Load"), "Load");
        assert_eq!(
            factor_label(&Factor::Value("crmno".into(), "123456789".into()), true, 0),
            "crmno is ***789"
        );
        assert_eq!(
            factor_label(&Factor::Hour(6 * 3_600_000), true, 120),
            "Sent between 08:00 and 09:00"
        );
    }
}
