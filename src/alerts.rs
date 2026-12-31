//! Alerts for what is new since the logs were loaded: serious findings, error groups and Watch
//! rules. The first look at a load is the baseline, so old problems never raise an alert.

use crate::attack_rules::{AttackRules, Rule};
use crate::clusters::{ErrorCluster, Trend};
use crate::evidence::Call;
use crate::filter::EventSet;
use crate::format::day_of;
use crate::investigate::{role_key, user_name, Finding, Investigation, Severity};
use crate::known_errors::{Known, Statuses};
use crate::marks::Marks;
use crate::model::LogEntry;
use crate::prefs::WatchRule;
use crate::ui::format_count;
use crate::watch::rule_matches;
use dioxus::prelude::*;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Page {
    Investigate,
    Errors,
    Watch,
}

/// One kind of news. `title` and `count` go to Windows, so they never hold client data.
/// `detail` is only shown in the app.
#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub page: Page,
    pub title: String,
    pub count: usize,
    pub detail: String,
}

/// Everything one look at the logs needs.
pub struct Snapshot<'a> {
    pub load_id: u64,
    pub entries: &'a [LogEntry],
    pub inv: &'a Investigation,
    pub clusters: &'a [ErrorCluster],
    pub known: &'a Statuses,
    pub marks: &'a Marks,
    pub rules: &'a [WatchRule],
    /// Mask user names in the details.
    pub redact: bool,
}

/// What was already there or already reported in the current load.
#[derive(Debug, Default)]
pub struct Tracker {
    load_id: Option<u64>,
    /// Finding title → its calls. A finding grows while an attack goes on, and its key can
    /// change with it, so it is recognised by the calls it shares.
    findings: HashMap<String, HashSet<u64>>,
    attack_rules: AttackRules,
    errors: HashMap<String, ErrorState>,
    rules: HashMap<String, RuleState>,
}

#[derive(Debug, Default)]
struct ErrorState {
    last_ms: i64,
    /// Found after the baseline.
    new: bool,
    told: HashSet<News>,
    /// Day of the last spike that was reported.
    spike_day: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum News {
    Returned,
    NeverSeen,
    New,
    Spiking,
}

impl News {
    fn title(self) -> &'static str {
        match self {
            Self::Returned => "Error returned",
            Self::NeverSeen => "Error never seen before",
            Self::New => "New error group",
            Self::Spiking => "Error spiking",
        }
    }
}

#[derive(Debug)]
struct RuleState {
    rule: WatchRule,
    seen: HashSet<u64>,
    /// Time of the last call that was part of a reached limit.
    reached_ms: i64,
}

impl Tracker {
    /// Compare with the previous look. Returns nothing for the first look at a load.
    pub fn observe(&mut self, now: &Snapshot) -> Vec<Alert> {
        let baseline = self.load_id != Some(now.load_id);
        if baseline {
            *self = Self {
                load_id: Some(now.load_id),
                ..Self::default()
            };
        }
        let mut out = self.findings(now);
        // Changed attack rules find other things in the same logs, which is not news.
        if self.attack_rules != now.inv.rules {
            self.attack_rules = now.inv.rules.clone();
            out.clear();
        }
        out.extend(self.errors(now));
        out.extend(self.rules(now));
        if baseline {
            out.clear();
        }
        out
    }

    fn findings(&mut self, now: &Snapshot) -> Vec<Alert> {
        let mut out = Vec::new();
        let high = |f: &&Finding| f.severity == Severity::High;
        for f in now.inv.reviewed(now.marks).findings.iter().filter(high) {
            if self.remember(&now.inv.calls, &f.title, &f.calls) {
                add(&mut out, Page::Investigate, &f.title, 1, f.detail.clone());
            }
        }
        // Reviewed already, so taking the mark away later is not news.
        for f in now.inv.findings.iter().filter(high) {
            if now.marks.is_excluded(&f.source) || now.marks.is_excluded(&f.key) {
                self.remember(&now.inv.calls, &f.title, &f.calls);
            }
        }
        // Someone has to say that a role change is right, also when an admin made it.
        for &i in &now.inv.role_changes {
            let call = &now.inv.calls[i];
            let title = Rule::RoleChange.info().name;
            if self.remember(&now.inv.calls, title, &[i])
                && now.marks.verdict(&role_key(call)).is_none()
            {
                let who = match call.actor() {
                    Some(user) => format!("Done by {}", user_name(user, now.redact)),
                    None => "The logs do not say who did it".into(),
                };
                let detail = format!("{who}, on {}. Is this OK?", call.route);
                add(&mut out, Page::Investigate, title, 1, detail);
            }
        }
        out
    }

    /// True when none of its calls were in a finding of this kind before.
    fn remember(&mut self, calls: &[Call], title: &str, at: &[usize]) -> bool {
        let ids: Vec<u64> = at
            .iter()
            .map(|&i| &calls[i])
            .map(|c| hash(&(c.time_ms, &c.method, &c.route_key, &c.correlation)))
            .collect();
        let seen = self.findings.entry(title.to_string()).or_default();
        let new = !ids.iter().any(|id| seen.contains(id));
        seen.extend(ids);
        new
    }

    fn errors(&mut self, now: &Snapshot) -> Vec<Alert> {
        let first_look = self.errors.is_empty();
        let mut out = Vec::new();
        for c in now.clusters {
            let known = now.known.get(&c.fingerprint).and_then(|s| s.known);
            let state = self
                .errors
                .entry(c.fingerprint.clone())
                .or_insert_with(|| ErrorState {
                    new: true,
                    last_ms: i64::MIN,
                    ..Default::default()
                });
            // Fixed, or known by now. The next time is news again.
            if known != Some(Known::Returned) {
                state.told.remove(&News::Returned);
            }
            let grew = c.last_ms > state.last_ms;
            state.last_ms = state.last_ms.max(c.last_ms);
            if !grew {
                continue;
            }
            let today = Some(day_of(c.last_ms));
            let news = [
                (News::Returned, known == Some(Known::Returned)),
                (News::NeverSeen, known == Some(Known::NeverSeen)),
                (News::New, state.new && c.trend == Trend::New),
                (
                    News::Spiking,
                    c.trend == Trend::Spiking && state.spike_day != today,
                ),
            ];
            let mut told = news
                .iter()
                .filter(|(n, is)| *is && (*n == News::Spiking || !state.told.contains(n)));
            let first = told.next().map(|(n, _)| *n);
            state
                .told
                .extend(news.iter().filter(|(_, is)| *is).map(|(n, _)| *n));
            if c.trend == Trend::Spiking {
                state.spike_day = today;
            }
            // `New` only adds something when nothing was said about this group yet.
            let repeated = first == Some(News::New) && state.told.iter().any(|n| *n != News::New);
            if let Some(news) = first.filter(|_| !repeated) {
                let kind = c
                    .exception_type
                    .rsplit('.')
                    .next()
                    .unwrap_or(&c.exception_type);
                add(
                    &mut out,
                    Page::Errors,
                    news.title(),
                    1,
                    format!("{kind} on {}", c.endpoint()),
                );
            }
        }
        if first_look {
            // Groups that were there from the start are never new.
            self.errors.values_mut().for_each(|s| s.new = false);
        }
        out
    }

    fn rules(&mut self, now: &Snapshot) -> Vec<Alert> {
        let mut out = Vec::new();
        self.rules
            .retain(|id, _| now.rules.iter().any(|r| r.enabled && r.id == *id));
        for rule in now.rules.iter().filter(|r| r.enabled) {
            let matches = matching_calls(now.entries, rule);
            // A new or edited rule starts from what is already loaded.
            let known = self
                .rules
                .get(&rule.id)
                .is_some_and(|s| same_rule(&s.rule, rule));
            if !known {
                let state = RuleState {
                    rule: rule.clone(),
                    seen: HashSet::new(),
                    reached_ms: i64::MIN,
                };
                self.rules.insert(rule.id.clone(), state);
            }
            let Some(state) = self.rules.get_mut(&rule.id) else {
                continue;
            };
            state.rule.name.clone_from(&rule.name);
            let fresh = matches
                .iter()
                .filter(|(id, _)| !state.seen.contains(id))
                .count();
            state.seen.extend(matches.iter().map(|(id, _)| *id));
            match rule.limit() {
                Some((calls, minutes)) => {
                    let times: Vec<i64> = matches.iter().map(|(_, ms)| *ms).collect();
                    let (starts, last) = limit_reached(&times, calls, i64::from(minutes) * 60_000);
                    let reached = starts.iter().filter(|t| **t > state.reached_ms).count();
                    state.reached_ms = state.reached_ms.max(last);
                    if known && fresh > 0 && reached > 0 {
                        let detail =
                            format!("{}: at least {calls} calls within {minutes} min", rule.name);
                        add(
                            &mut out,
                            Page::Watch,
                            "Watch limit reached",
                            reached,
                            detail,
                        );
                    }
                }
                None if known && fresh > 0 => {
                    add(
                        &mut out,
                        Page::Watch,
                        "New Watch match",
                        fresh,
                        format!("{}: {}", rule.name, format_count(fresh)),
                    );
                }
                None => {}
            }
        }
        out
    }
}

fn hash(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

fn same_rule(a: &WatchRule, b: &WatchRule) -> bool {
    WatchRule {
        name: String::new(),
        ..a.clone()
    } == WatchRule {
        name: String::new(),
        ..b.clone()
    }
}

/// Matching calls as ID and time, oldest first. The log file and Blackbox can both hold a
/// request, which then counts once.
fn matching_calls(entries: &[LogEntry], rule: &WatchRule) -> Vec<(u64, i64)> {
    let mut seen = HashSet::new();
    let mut out: Vec<(u64, i64)> = entries
        .iter()
        .filter(|e| rule_matches(rule, e))
        .filter_map(|e| {
            let id = hash(&(
                EventSet::key_of(e),
                e.request_method(),
                e.request_path_base(),
            ));
            let time = e.timestamp?.timestamp_millis();
            seen.insert(id).then_some((id, time))
        })
        .collect();
    out.sort_by_key(|(_, ms)| *ms);
    out
}

/// Each time the limit was reached, and the last call that was still at or above it. It has to
/// drop below the limit before it can be reached again.
fn limit_reached(times: &[i64], calls: usize, window: i64) -> (Vec<i64>, i64) {
    let (mut from, mut above) = (0, false);
    let (mut starts, mut last) = (Vec::new(), i64::MIN);
    for (to, &t) in times.iter().enumerate() {
        while t - times[from] > window {
            from += 1;
        }
        let now = to + 1 - from >= calls;
        if now {
            last = t;
            if !above {
                starts.push(t);
            }
        }
        above = now;
    }
    (starts, last)
}

fn add(list: &mut Vec<Alert>, page: Page, title: &str, count: usize, detail: String) {
    match list.iter_mut().find(|a| a.page == page && a.title == title) {
        Some(a) => {
            a.count += count;
            a.detail = detail;
        }
        None => list.push(Alert {
            page,
            title: title.to_string(),
            count,
            detail,
        }),
    }
}

/// Add new alerts to the ones still on screen.
pub fn merge(shown: &mut Vec<Alert>, new: Vec<Alert>) {
    for a in new {
        add(shown, a.page, &a.title, a.count, a.detail);
    }
}

// ---- Windows notification ----

/// Heading and one line per kind of alert. Only types and counts.
pub fn notification_text(alerts: &[Alert]) -> (String, String) {
    let total: usize = alerts.iter().map(|a| a.count).sum();
    let heading = format!(
        "Serilog Analyzer: {} new alert{}",
        format_count(total),
        if total == 1 { "" } else { "s" }
    );
    let mut lines: Vec<String> = alerts
        .iter()
        .take(3)
        .map(|a| format!("{}: {}", a.title, format_count(a.count)))
        .collect();
    if alerts.len() > 3 {
        lines.push(format!("and {} more", alerts.len() - 3));
    }
    (heading, lines.join("\n"))
}

#[cfg(windows)]
pub fn notify(alerts: &[Alert]) -> Result<(), String> {
    use tauri_winrt_notification::Toast;
    let (heading, text) = notification_text(alerts);
    // Windows only shows notifications of registered apps. PowerShell is always registered.
    Toast::new(Toast::POWERSHELL_APP_ID)
        .title(&heading)
        .text1(&text)
        .show()
        .map_err(|e| format!("Windows did not show the notification: {e}"))
}

#[cfg(not(windows))]
pub fn notify(_: &[Alert]) -> Result<(), String> {
    Ok(())
}

// ---- Bar in the app ----

#[component]
pub fn AlertBar(alerts: Signal<Vec<Alert>>, on_open: EventHandler<Page>) -> Element {
    let mut alerts = alerts;
    if alerts.read().is_empty() {
        return rsx! {};
    }
    let rows: Vec<(Page, &str, Vec<Alert>)> = [
        (Page::Investigate, "Investigate"),
        (Page::Errors, "Errors"),
        (Page::Watch, "Watch"),
    ]
    .into_iter()
    .map(|(page, name)| {
        (
            page,
            name,
            alerts
                .read()
                .iter()
                .filter(|a| a.page == page)
                .cloned()
                .collect(),
        )
    })
    .filter(|(_, _, list): &(_, _, Vec<Alert>)| !list.is_empty())
    .collect();
    rsx! {
        div { class: "alert-bar", role: "alert",
            div { class: "alert-rows",
                for (page, name, list) in rows {
                    div { key: "{name}", class: "alert-row",
                        div { class: "alert-text",
                            for a in list {
                                p { key: "{a.title}", title: "{a.detail}",
                                    strong { "{a.title}" }
                                    if a.count > 1 { span { class: "alert-count", "{format_count(a.count)}" } }
                                    span { class: "muted", "{a.detail}" }
                                }
                            }
                        }
                        button {
                            class: "btn",
                            onclick: move |_| {
                                alerts.write().retain(|a| a.page != page);
                                on_open.call(page);
                            },
                            "Open {name}"
                        }
                    }
                }
            }
            button { class: "btn btn-icon", "aria-label": "Dismiss alerts", title: "Dismiss", onclick: move |_| alerts.write().clear(), "×" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clusters::cluster_errors;
    use crate::investigate::{analyze, tests::attack_log};
    use crate::known_errors::Status;
    use crate::marks::Verdict;
    use crate::parse::parse_ndjson;
    use std::path::Path;

    #[derive(Default)]
    struct Test {
        tracker: Tracker,
        known: Statuses,
        marks: Marks,
        rules: Vec<WatchRule>,
    }

    impl Test {
        fn look(&mut self, load_id: u64, entries: &[LogEntry]) -> Vec<Alert> {
            let inv = analyze(entries, None);
            let clusters = cluster_errors(entries, &inv.calls);
            self.tracker.observe(&Snapshot {
                load_id,
                entries,
                inv: &inv,
                clusters: &clusters,
                known: &self.known,
                marks: &self.marks,
                rules: &self.rules,
                redact: false,
            })
        }
    }

    fn entries(lines: &[String]) -> Vec<LogEntry> {
        parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries
    }

    fn call(minute: u32, status: i64, exception: &str) -> String {
        let (level, exception) = match exception {
            "" => ("Information", String::new()),
            e => (
                "Error",
                format!(",\"Exception\":\"Shop.{e}: jane@example.com failed\""),
            ),
        };
        format!(
            "{{\"Timestamp\":\"2026-01-05T{:02}:{:02}:00Z\",\"Level\":\"{level}\",\"MessageTemplate\":\"x\"{exception},\"Properties\":{{\"RequestId\":\"r{minute}\",\"RequestMethod\":\"POST\",\"RequestPath\":\"/Shop/Pay\",\"StatusCode\":{status}}}}}",
            minute / 60, minute % 60
        )
    }

    fn titles(alerts: &[Alert]) -> Vec<&str> {
        alerts.iter().map(|a| a.title.as_str()).collect()
    }

    #[test]
    fn a_break_in_alerts_when_the_last_step_happens() {
        let line = |n: u32, method: &str, path: &str, status: i64| {
            format!(
                "{{\"Timestamp\":\"2026-01-05T08:{n:02}:00Z\",\"Level\":\"Information\",\"MessageTemplate\":\"x\",\"Properties\":{{\"RequestId\":\"r{n}\",\"RequestMethod\":\"{method}\",\"RequestPath\":\"{path}\",\"StatusCode\":{status},\"ActorId\":\"u-1\"}}}}"
            )
        };
        let mut lines: Vec<String> = (0..20)
            .map(|n| line(n, "POST", "/A/Auth/Account/Login", 401))
            .collect();
        lines.push(line(21, "POST", "/A/Auth/Account/Login", 200));
        let title = "Break-in after failed logins";
        let mut t = Test::default();
        assert!(t.look(1, &entries(&lines)).is_empty());
        lines.push(line(22, "GET", "/A/Client/GetClientDetails", 200));
        let found = t.look(1, &entries(&lines));
        assert!(titles(&found).contains(&title), "{found:?}");
        lines.push(line(23, "POST", "/A/Client/UpdateClient", 200));
        let again = t.look(1, &entries(&lines));
        assert!(!titles(&again).contains(&title), "one alert per break-in");
    }

    #[test]
    fn first_look_is_silent_and_a_new_attack_alerts_once() {
        let attack = attack_log(Some("203.0.113.5"));
        let mut t = Test::default();
        assert!(
            t.look(1, &attack).is_empty(),
            "already there when the logs were loaded"
        );

        let mut t = Test::default();
        assert!(t.look(1, &attack[..5]).is_empty());
        let found = t.look(1, &attack);
        assert!(titles(&found).contains(&"Query injection"), "{found:?}");
        assert!(t.look(1, &attack).is_empty(), "the same refresh again");
        assert!(
            t.look(2, &attack).is_empty(),
            "another day is a new baseline"
        );
    }

    #[test]
    fn a_growing_finding_does_not_alert_again() {
        let attack = attack_log(Some("203.0.113.5"));
        let mut t = Test::default();
        t.look(1, &attack[..5]);
        let part = t.look(1, &attack[..30]);
        assert!(!titles(&part).is_empty());
        for title in titles(&t.look(1, &attack)) {
            assert!(
                !titles(&part).contains(&title),
                "{title} was reported twice"
            );
        }
    }

    #[test]
    fn marked_sources_stay_quiet_also_after_the_mark_is_removed() {
        let attack = attack_log(Some("203.0.113.5"));
        let mut t = Test::default();
        t.look(1, &attack[..5]);
        t.marks
            .set_verdict("ip:203.0.113.5", Some(Verdict::Legitimate));
        assert!(t
            .look(1, &attack)
            .iter()
            .all(|a| a.page != Page::Investigate));
        t.marks.set_verdict("ip:203.0.113.5", None);
        assert!(t
            .look(1, &attack)
            .iter()
            .all(|a| a.page != Page::Investigate));
    }

    #[test]
    fn a_new_role_change_asks_if_it_is_ok_also_for_an_admin() {
        let role = |m: u32| {
            call(m, 200, "")
                .replacen("\"Properties\":{", "\"Properties\":{\"UserId\":\"boss\",\"RequestMethod\":\"POST\",\"RequestPath\":\"/Api/Admin/AddUserRoles\",\"Old\":{", 1)
                .replacen("}}", "},\"StatusCode\":200}}", 1)
        };
        let mut rules = AttackRules::default();
        rules.admins = vec!["boss".into()];
        let look = |tracker: &mut Tracker, lines: &[String], redact: bool| {
            let entries = entries(lines);
            let inv = crate::investigate::analyze_with(&entries, None, &rules);
            tracker.observe(&Snapshot {
                load_id: 1,
                entries: &entries,
                inv: &inv,
                clusters: &[],
                known: &Statuses::default(),
                marks: &Marks::default(),
                rules: &[],
                redact,
            })
        };
        for (redact, name) in [(false, "Done by boss,"), (true, "Done by ***")] {
            let mut tracker = Tracker::default();
            let mut lines = vec![role(1)];
            assert!(
                look(&mut tracker, &lines, redact).is_empty(),
                "already there"
            );
            lines.push(role(2));
            let found = look(&mut tracker, &lines, redact);
            assert_eq!(found.len(), 1);
            assert_eq!(
                (found[0].title.as_str(), found[0].count),
                ("Roles changed", 1)
            );
            assert!(found[0].detail.starts_with(name), "{}", found[0].detail);
            assert!(!notification_text(&found).1.contains("boss"));
            assert!(look(&mut tracker, &lines, redact).is_empty(), "told once");
        }
    }

    #[test]
    fn changed_attack_rules_do_not_alert_about_old_calls() {
        let attack = attack_log(Some("203.0.113.5"));
        let mut strict = AttackRules::default();
        strict.flag_at = 100;
        for info in crate::attack_rules::RULES {
            let mut settings = strict.get(info.rule);
            settings.enabled = false;
            strict.set(info.rule, settings);
        }
        let mut tracker = Tracker::default();
        let mut look = |entries: &[LogEntry], rules: &AttackRules| {
            let inv = crate::investigate::analyze_with(entries, None, rules);
            tracker.observe(&Snapshot {
                load_id: 1,
                entries,
                inv: &inv,
                clusters: &[],
                known: &Statuses::default(),
                marks: &Marks::default(),
                rules: &[],
                redact: false,
            })
        };
        assert!(look(&attack[..30], &strict).is_empty());
        assert!(look(&attack[..30], &AttackRules::default()).is_empty());
        assert!(
            !look(&attack, &AttackRules::default()).is_empty(),
            "what comes in afterwards is news"
        );
    }

    #[test]
    fn error_groups_alert_when_new_and_when_they_return() {
        let mut lines: Vec<String> = (0..120).map(|m| call(m, 200, "")).collect();
        lines.push(call(10, 500, "OldError").replace("r10", "old"));
        let mut t = Test::default();
        assert!(t.look(1, &entries(&lines)).is_empty());

        lines.push(call(121, 500, "FreshError"));
        let found = t.look(1, &entries(&lines));
        assert_eq!(titles(&found), vec!["New error group"]);
        assert_eq!(found[0].detail, "FreshError on /Shop/Pay");
        lines.push(call(122, 500, "FreshError"));
        assert!(t.look(1, &entries(&lines)).is_empty());

        lines.push(call(123, 500, "OldError"));
        let all = entries(&lines);
        let old = cluster_errors(&all, &[])
            .into_iter()
            .find(|c| c.exception_type.contains("Old"))
            .unwrap();
        t.known.insert(
            old.fingerprint,
            Status {
                known: Some(Known::Returned),
                fixed_ms: None,
            },
        );
        assert_eq!(titles(&t.look(1, &all)), vec!["Error returned"]);
        assert!(t.look(1, &all).is_empty());
    }

    #[test]
    fn a_spike_alerts_once() {
        let mut lines: Vec<String> = (0..300).map(|m| call(m, 200, "")).collect();
        lines.push(call(5, 500, "Busy").replace("r5\"", "b\""));
        let mut t = Test::default();
        t.look(1, &entries(&lines));
        lines.extend((301..308).map(|m| call(m, 500, "Busy")));
        assert_eq!(titles(&t.look(1, &entries(&lines))), vec!["Error spiking"]);
        lines.push(call(309, 500, "Busy"));
        assert!(t.look(1, &entries(&lines)).is_empty());
    }

    fn rule(at_least: usize, within_minutes: u32) -> WatchRule {
        WatchRule {
            id: "pay".into(),
            name: "Payments".into(),
            method: "POST".into(),
            path: "*Pay*".into(),
            statuses: vec![400],
            enabled: true,
            at_least,
            within_minutes,
        }
    }

    #[test]
    fn a_rule_without_a_limit_alerts_on_each_new_match() {
        let mut t = Test {
            rules: vec![rule(0, 0)],
            ..Default::default()
        };
        let mut lines = vec![call(0, 400, ""), call(1, 400, "")];
        assert!(t.look(1, &entries(&lines)).is_empty());
        lines.extend([call(2, 400, ""), call(3, 200, "")]);
        // The same request again, as Blackbox stores it.
        lines.push(call(2, 400, "").replace(
            "\"Properties\":{",
            "\"Properties\":{\"Collection\":\"api_requests\",",
        ));
        let found = t.look(1, &entries(&lines));
        assert_eq!(
            (titles(&found), found[0].count),
            (vec!["New Watch match"], 1)
        );
        assert!(t.look(1, &entries(&lines)).is_empty());

        // Another day has its own count, higher or lower.
        assert!(t.look(2, &entries(&lines[..1])).is_empty());
        assert_eq!(t.look(2, &entries(&lines[..2])).len(), 1);
    }

    #[test]
    fn a_limit_alerts_when_reached_and_again_only_after_a_pause() {
        let mut t = Test {
            rules: vec![rule(3, 5)],
            ..Default::default()
        };
        let mut lines = vec![call(0, 400, ""), call(1, 400, "")];
        t.look(1, &entries(&lines));
        lines.push(call(10, 400, ""));
        assert!(
            t.look(1, &entries(&lines)).is_empty(),
            "three calls, but not within five minutes"
        );
        lines.extend([call(11, 400, ""), call(12, 400, "")]);
        assert_eq!(
            titles(&t.look(1, &entries(&lines))),
            vec!["Watch limit reached"]
        );
        lines.push(call(13, 400, ""));
        assert!(
            t.look(1, &entries(&lines)).is_empty(),
            "still the same burst"
        );
        lines.extend([call(40, 400, ""), call(41, 400, ""), call(42, 400, "")]);
        assert_eq!(t.look(1, &entries(&lines)).len(), 1);
    }

    #[test]
    fn an_edited_or_enabled_rule_starts_from_a_new_baseline() {
        let lines = entries(&[call(0, 400, ""), call(1, 400, ""), call(2, 400, "")]);
        let mut t = Test {
            rules: vec![WatchRule {
                enabled: false,
                ..rule(0, 0)
            }],
            ..Default::default()
        };
        t.look(1, &lines);
        t.rules = vec![rule(0, 0)];
        assert!(t.look(1, &lines).is_empty());
        t.rules = vec![rule(2, 5)];
        assert!(t.look(1, &lines).is_empty());
    }

    #[test]
    fn notifications_hold_only_types_and_counts() {
        let mut t = Test {
            rules: vec![rule(0, 0)],
            ..Default::default()
        };
        let mut lines: Vec<String> = (0..120).map(|m| call(m, 200, "")).collect();
        t.look(1, &entries(&lines));
        lines.extend([call(121, 500, "FreshError"), call(122, 400, "")]);
        let found = t.look(1, &entries(&lines));
        let (heading, text) = notification_text(&found);
        assert_eq!(heading, "Serilog Analyzer: 2 new alerts");
        assert_eq!(text, "New error group: 1\nNew Watch match: 1");

        let mut shown = found.clone();
        merge(&mut shown, found);
        assert_eq!((shown.len(), shown[0].count), (2, 2));
    }
}
