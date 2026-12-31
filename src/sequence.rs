//! Rules with steps: things one user or address does one after the other, such as many failed
//! logins, then a login that works, then opening details.

use crate::attack_rules::{ActiveOwn, ActiveRules, RuleId};
use crate::evidence::{Call, Effect, OtpStep, RecordKind};
use crate::investigate::{duration, routes};
use crate::ui::format_count;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const MAX_STEPS: usize = 6;

/// What has to happen in a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    FailedLogin,
    WrongOtp,
    LoggedIn,
    Refused,
    PasswordChanged,
    EmailChanged,
    RoleChanged,
    Viewed,
    Edited,
    #[default]
    ViewedOrEdited,
    /// Any call to the paths of the step.
    Any,
}

impl What {
    pub const ALL: [What; 11] = [
        Self::FailedLogin,
        Self::WrongOtp,
        Self::LoggedIn,
        Self::Refused,
        Self::PasswordChanged,
        Self::EmailChanged,
        Self::RoleChanged,
        Self::Viewed,
        Self::Edited,
        Self::ViewedOrEdited,
        Self::Any,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::FailedLogin => "Login failed",
            Self::WrongOtp => "Wrong OTP",
            Self::LoggedIn => "Login worked",
            Self::Refused => "Access refused (401 or 403)",
            Self::PasswordChanged => "Password changed",
            Self::EmailChanged => "Email or phone changed",
            Self::RoleChanged => "Role changed",
            Self::Viewed => "Details opened",
            Self::Edited => "Details edited",
            Self::ViewedOrEdited => "Details opened or edited",
            Self::Any => "Any call to the paths",
        }
    }

    fn noun(self, n: usize) -> &'static str {
        let (one, many) = match self {
            Self::FailedLogin => ("failed login", "failed logins"),
            Self::WrongOtp => ("wrong OTP", "wrong OTPs"),
            Self::LoggedIn => ("login that worked", "logins that worked"),
            Self::Refused => ("refused call", "refused calls"),
            Self::PasswordChanged => ("password change", "password changes"),
            Self::EmailChanged => ("email or phone change", "email or phone changes"),
            Self::RoleChanged => ("role change", "role changes"),
            Self::Viewed => ("call that opened details", "calls that opened details"),
            Self::Edited => ("call that edited details", "calls that edited details"),
            Self::ViewedOrEdited => (
                "call that opened or edited details",
                "calls that opened or edited details",
            ),
            Self::Any => ("call", "calls"),
        };
        if n == 1 {
            one
        } else {
            many
        }
    }

    pub fn count(self, n: usize) -> String {
        format!("{} {}", format_count(n), self.noun(n))
    }

    pub fn matches(self, call: &Call) -> bool {
        let done = |effect: Effect| call.ok() && call.effect == effect;
        let viewed = done(Effect::ReadData);
        let edited = call.ok() && call.effect.is_change();
        !call.outgoing
            && match self {
                Self::FailedLogin => call.effect == Effect::Login && call.status >= 400,
                Self::WrongOtp => call.otp_step() == Some(OtpStep::Check) && call.status >= 400,
                Self::LoggedIn => done(Effect::Login),
                Self::Refused => call.denied(),
                Self::PasswordChanged => done(Effect::ChangePassword),
                Self::EmailChanged => done(Effect::ChangeEmail),
                Self::RoleChanged => done(Effect::ChangeRole),
                Self::Viewed => viewed,
                Self::Edited => edited,
                Self::ViewedOrEdited => viewed || edited,
                Self::Any => true,
            }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Step {
    pub what: What,
    pub at_least: u32,
    /// Minutes. For the first step all calls fall within this time, for the others it starts
    /// when the step before is complete.
    pub within: u32,
    /// Only calls to these paths. Empty means every path.
    pub paths: Vec<String>,
}

impl Default for Step {
    fn default() -> Self {
        Self {
            what: What::default(),
            at_least: 1,
            within: 30,
            paths: Vec::new(),
        }
    }
}

/// What the calls of one sequence have in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Same {
    #[default]
    User,
    Address,
    Either,
}

impl Same {
    pub const ALL: [Same; 3] = [Self::User, Self::Address, Self::Either];

    pub fn label(self) -> &'static str {
        match self {
            Self::User => "The same user",
            Self::Address => "The same address",
            Self::Either => "The same user or the same address",
        }
    }
}

/// A sequence that was found.
pub struct Hit {
    pub rule: RuleId,
    pub title: String,
    pub detail: String,
    pub points: u32,
    /// In time order.
    pub calls: Vec<usize>,
    /// Logins that worked. These are the way in.
    pub logins: Vec<usize>,
    /// Key and label of the source, the same as for its other findings.
    pub key: String,
    pub label: String,
    /// All calls of this user or address.
    pub group: Vec<usize>,
}

/// Calls of a first step that do not say who made them, so the rule cannot count them.
#[derive(Debug, Clone, PartialEq)]
pub struct Unlinked {
    pub rule: RuleId,
    pub text: String,
}

type Group = (String, String, Vec<usize>);

pub fn find(calls: &[Call], rules: &ActiveRules) -> (Vec<Hit>, Vec<Unlinked>) {
    let (mut hits, mut unlinked) = (Vec::new(), Vec::new());
    let active: Vec<&ActiveOwn> = rules
        .own
        .iter()
        .filter(|o| !o.rule.sequence.is_empty())
        .collect();
    if active.is_empty() {
        return (hits, unlinked);
    }
    let ids: Vec<BTreeSet<String>> = calls.iter().map(user_ids).collect();
    let users = by_user(calls, &ids);
    let addresses = by_address(calls);
    for own in active {
        let same = own.rule.same;
        let mut used: BTreeSet<usize> = BTreeSet::new();
        for (on, groups, name) in [
            (same != Same::Address, &users, "user"),
            (same != Same::User, &addresses, "address"),
        ] {
            for (key, label, group) in groups.iter().filter(|_| on) {
                for parts in chains(calls, group, own) {
                    // The same calls can be linked by user and by address.
                    if parts[0].iter().any(|i| used.contains(i)) {
                        continue;
                    }
                    if name == "user" {
                        used.extend(&parts[0]);
                    }
                    hits.push(hit(calls, own, &parts, name, (key, label, group)));
                }
            }
        }
        let first: Vec<usize> = (0..calls.len())
            .filter(|&i| own.step_matches(0, &calls[i]))
            .collect();
        let missing = first
            .iter()
            .filter(|&&i| {
                (same == Same::Address || ids[i].is_empty())
                    && (same == Same::User || calls[i].ip.ip().is_none())
            })
            .count();
        if missing > 0 {
            let (who, log) = match same {
                Same::User => ("which user it was", "the user"),
                Same::Address => ("which address it came from", "the client address"),
                Same::Either => (
                    "which user or address it was",
                    "the user or the client address",
                ),
            };
            unlinked.push(Unlinked {
                rule: RuleId::Own(own.rule.id),
                text: format!(
                    "{} of {} in the loaded logs do not say {who}, so this rule cannot count them. Log {log} on these calls in the app.",
                    format_count(missing),
                    own.rule.sequence[0].what.count(first.len()),
                ),
            });
        }
    }
    (hits, unlinked)
}

fn hit(
    calls: &[Call],
    own: &ActiveOwn,
    parts: &[Vec<usize>],
    name: &str,
    (key, label, group): (&String, &String, &Vec<usize>),
) -> Hit {
    let time = |i: Option<&usize>| i.map_or(0, |&i| calls[i].time_ms);
    let mut detail = String::new();
    for (k, (step, part)) in own.rule.sequence.iter().zip(parts).enumerate() {
        let what = step.what.count(part.len());
        if k == 0 {
            let took = time(part.last()) - time(part.first());
            detail.push_str(&format!("{what} in {}", duration(took)));
        } else {
            let pause = time(part.first()) - time(parts[k - 1].last());
            detail.push_str(&format!(", then {what} {} later", duration(pause.max(0))));
        }
    }
    detail.push_str(&format!(
        ". All by the same {name}. The last step was on {}.",
        routes(calls, &parts[parts.len() - 1])
    ));
    let logins = own
        .rule
        .sequence
        .iter()
        .zip(parts)
        .filter(|(step, _)| step.what == What::LoggedIn)
        .flat_map(|(_, part)| part.iter().copied())
        .collect();
    let all: BTreeSet<usize> = parts.iter().flatten().copied().collect();
    Hit {
        rule: RuleId::Own(own.rule.id),
        title: own.rule.title().to_string(),
        detail,
        points: own.rule.points,
        calls: all.into_iter().collect(),
        logins,
        key: key.clone(),
        label: label.clone(),
        group: group.clone(),
    }
}

/// Everything that says which user a call is about. A login names the user in its request, the
/// calls after it have the user the API logged.
fn user_ids(call: &Call) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if call.outgoing {
        return out;
    }
    out.extend(call.actor().map(str::to_lowercase));
    let login = is_login(call);
    if login || call.ok() {
        let user = call.token.as_ref().and_then(|t| t.user.as_deref());
        out.extend(user.map(str::to_lowercase));
    }
    if login {
        out.extend(
            call.records
                .iter()
                .filter(|r| {
                    matches!(
                        r.kind,
                        RecordKind::Email | RecordKind::User | RecordKind::IdNumber
                    )
                })
                .map(|r| r.value.to_lowercase()),
        );
    }
    out
}

fn is_login(call: &Call) -> bool {
    call.effect == Effect::Login || call.otp_step().is_some()
}

fn root<'a>(parent: &HashMap<&'a str, &'a str>, id: &'a str) -> &'a str {
    let mut at = id;
    while let Some(next) = parent.get(at) {
        at = next;
    }
    at
}

/// Calls per user. A login that worked shows that its email address and user ID are one person.
fn by_user(calls: &[Call], ids: &[BTreeSet<String>]) -> Vec<Group> {
    let mut parent: HashMap<&str, &str> = HashMap::new();
    for (call, ids) in calls.iter().zip(ids) {
        if ids.len() < 2 || !call.ok() || !is_login(call) {
            continue;
        }
        let mut list = ids.iter();
        let Some(first) = list.next() else { continue };
        for other in list {
            let (a, b) = (root(&parent, first), root(&parent, other));
            if a != b {
                parent.insert(b, a);
            }
        }
    }
    let mut groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, ids) in ids.iter().enumerate() {
        let roots: BTreeSet<&str> = ids.iter().map(|id| root(&parent, id)).collect();
        for r in roots {
            groups.entry(r).or_default().push(i);
        }
    }
    groups
        .into_iter()
        .map(|(id, at)| {
            // The name the API logs is also the name of the source for other findings.
            let label = at
                .iter()
                .filter_map(|&i| calls[i].actor())
                .find(|a| ids[at[0]].contains(*a) || root(&parent, a) == id)
                .unwrap_or(id)
                .to_string();
            (format!("user:{label}"), label, at)
        })
        .collect()
}

fn by_address(calls: &[Call]) -> Vec<Group> {
    let mut groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, call) in calls.iter().enumerate().filter(|(_, c)| !c.outgoing) {
        if let Some(ip) = call.ip.ip() {
            groups.entry(ip).or_default().push(i);
        }
    }
    groups
        .into_iter()
        .map(|(ip, at)| (format!("ip:{ip}"), ip.to_string(), at))
        .collect()
}

/// A step that is complete, with the calls of every step up to it.
#[derive(Clone)]
struct Done {
    time: i64,
    parts: Vec<Vec<usize>>,
}

/// The calls of each step, for every time the whole sequence happened in this group.
fn chains(calls: &[Call], group: &[usize], own: &ActiveOwn) -> Vec<Vec<Vec<usize>>> {
    let steps = &own.rule.sequence;
    let last = steps.len() - 1;
    let mut done: Vec<Option<Done>> = vec![None; steps.len()];
    // The completed step before, which the calls below follow.
    let mut base: Vec<Option<Done>> = vec![None; steps.len()];
    let mut at: Vec<Vec<usize>> = vec![Vec::new(); steps.len()];
    let mut found: Vec<Vec<Vec<usize>>> = Vec::new();
    let mut growing = false;
    for &i in group {
        let time = calls[i].time_ms;
        // From the last step back, so one call is never two steps in a row.
        for k in (0..steps.len()).rev() {
            if !own.step_matches(k, &calls[i]) {
                continue;
            }
            let window = i64::from(steps[k].within) * 60_000;
            if k == 0 {
                at[0].retain(|&j| time - calls[j].time_ms <= window);
            } else {
                if base[k].as_ref().is_some_and(|b| time - b.time > window) {
                    base[k] = None;
                }
                if base[k].is_none() {
                    at[k].clear();
                    growing &= k != last;
                    base[k] = done[k - 1].clone().filter(|d| time - d.time <= window);
                }
                if base[k].is_none() {
                    continue;
                }
            }
            at[k].push(i);
            if at[k].len() < steps[k].at_least.max(1) as usize {
                continue;
            }
            let mut parts = base[k].as_ref().map_or(Vec::new(), |b| b.parts.clone());
            parts.push(at[k].clone());
            if k == last {
                if growing {
                    found.pop();
                }
                growing = true;
                found.push(parts.clone());
            }
            done[k] = Some(Done { time, parts });
        }
    }
    // Two logins after the same failures are one story.
    let mut merged: Vec<Vec<Vec<usize>>> = Vec::new();
    for parts in found {
        match merged.last_mut() {
            Some(m) if parts[0].iter().any(|i| m[0].contains(i)) => {
                for (have, more) in m.iter_mut().zip(parts) {
                    have.extend(more);
                    have.sort_unstable();
                    have.dedup();
                }
            }
            _ => merged.push(parts),
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attack_rules::{AttackRules, OwnRule};
    use crate::investigate::{analyze_with, Investigation};
    use crate::marks::Marks;
    use serde_json::{json, Value};

    /// Minute, method, path, status and extra properties.
    type Line<'a> = (f64, &'a str, &'a str, i64, Value);

    fn run(lines: &[Line], rules: &AttackRules) -> Investigation {
        let text: Vec<String> = lines
            .iter()
            .enumerate()
            .map(|(n, (minute, method, path, status, extra))| {
                let start = 1_767_600_000_000 + (minute * 60_000.0) as i64;
                let time = chrono::DateTime::from_timestamp_millis(start).unwrap();
                let mut p = json!({"RequestMethod": method, "RequestPath": path, "StatusCode": status, "RequestId": format!("r{n}")});
                p.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
                json!({"Timestamp": time.to_rfc3339(), "Level": "Information", "MessageTemplate": "x", "Properties": p}).to_string()
            })
            .collect();
        let entries =
            crate::parse::parse_ndjson(&text.join("\n"), std::path::Path::new("t.json"), 0).entries;
        analyze_with(&entries, None, rules)
    }

    const LOGIN: &str = "/A/Auth/Account/Login";
    const VIEW: &str = "/A/Portfolio/GetClientDetails";

    fn failed(n: usize, who: Value) -> Vec<Line<'static>> {
        (0..n)
            .map(|i| (i as f64 * 0.5, "POST", LOGIN, 401, who.clone()))
            .collect()
    }

    fn found(inv: &Investigation) -> Vec<&str> {
        inv.findings
            .iter()
            .filter(|f| matches!(f.rule, RuleId::Own(_)))
            .map(|f| f.detail.as_str())
            .collect()
    }

    #[test]
    fn failed_logins_then_in_then_details_is_found_by_default() {
        let jane = json!({"ActorId": "u-1"});
        let mut lines = failed(20, jane.clone());
        lines.push((12.0, "POST", LOGIN, 200, jane.clone()));
        let before = run(&lines, &AttackRules::default());
        assert!(found(&before).is_empty(), "not without the last step");
        lines.push((14.0, "GET", VIEW, 200, jane.clone()));
        lines.push((15.0, "POST", "/A/Client/UpdateClient", 200, jane));
        let inv = run(&lines, &AttackRules::default());
        let list = found(&inv);
        assert_eq!(list.len(), 1, "{list:?}");
        assert!(
            list[0].starts_with("20 failed logins in 9 min, then 1 login that worked 2 min later, then 2 calls that opened or edited details 2 min later. All by the same user."),
            "{}",
            list[0]
        );
        let incident = inv.reviewed(&Marks::default());
        assert!(incident
            .findings
            .iter()
            .any(|f| f.calls.len() == 23 && matches!(f.rule, RuleId::Own(_))));
        assert_eq!(incident.way_in.map(|i| inv.calls[i].status), Some(200));
        assert!(inv.unlinked.is_empty());
    }

    #[test]
    fn other_users_too_few_failures_and_long_pauses_do_not_count() {
        let who = |id: &str| json!({ "ActorId": id });
        let rules = AttackRules::default();
        let mut other = failed(20, who("u-1"));
        other.push((12.0, "POST", LOGIN, 200, who("u-2")));
        other.push((13.0, "GET", VIEW, 200, who("u-2")));
        assert!(found(&run(&other, &rules)).is_empty());

        let mut few = failed(19, who("u-1"));
        few.push((12.0, "POST", LOGIN, 200, who("u-1")));
        few.push((13.0, "GET", VIEW, 200, who("u-1")));
        assert!(found(&run(&few, &rules)).is_empty());

        let mut late = failed(20, who("u-1"));
        late.push((90.0, "POST", LOGIN, 200, who("u-1")));
        late.push((91.0, "GET", VIEW, 200, who("u-1")));
        assert!(found(&run(&late, &rules)).is_empty());

        let mut first = vec![
            (0.0, "POST", LOGIN, 200, who("u-1")),
            (0.1, "GET", VIEW, 200, who("u-1")),
        ];
        first.extend(failed(20, who("u-1")).into_iter().map(|mut l| {
            l.0 += 1.0;
            l
        }));
        assert!(found(&run(&first, &rules)).is_empty(), "wrong order");
    }

    #[test]
    fn an_account_that_was_active_for_days_is_still_flagged() {
        let jane = json!({"ActorId": "u-1"});
        let day = 24.0 * 60.0;
        let mut lines = vec![(0.0, "GET", VIEW, 200, jane.clone())];
        lines.extend(failed(20, jane.clone()).into_iter().map(|mut l| {
            l.0 += 3.0 * day;
            l
        }));
        lines.push((3.0 * day + 12.0, "POST", LOGIN, 200, jane.clone()));
        lines.push((3.0 * day + 13.0, "GET", VIEW, 200, jane));
        let mut rules = AttackRules::default();
        rules.own[0].points = rules.flag_at;
        let inv = run(&lines, &rules);
        assert_eq!(found(&inv).len(), 1);
        assert!(inv
            .sources
            .iter()
            .any(|s| s.key == "user:u-1" && s.suspicious()));
    }

    #[test]
    fn a_login_links_the_email_in_the_request_to_the_user_id() {
        let mail = json!({"RequestBody": "{\"email\":\"jane@example.com\"}"});
        let mut lines = failed(20, mail.clone());
        let mut both = mail;
        both["ActorId"] = json!("u-1");
        lines.push((12.0, "POST", LOGIN, 200, both));
        lines.push((13.0, "GET", VIEW, 200, json!({"ActorId": "u-1"})));
        let inv = run(&lines, &AttackRules::default());
        assert_eq!(found(&inv).len(), 1);
        assert!(!found(&inv)[0].contains("jane"));
    }

    #[test]
    fn calls_without_a_user_are_reported_and_can_be_linked_by_address() {
        let ip = json!({"ClientIp": "203.0.113.5"});
        let mut lines = failed(20, ip.clone());
        lines.push((12.0, "POST", LOGIN, 200, ip.clone()));
        lines.push((13.0, "GET", VIEW, 200, ip));
        let mut rules = AttackRules::default();
        let inv = run(&lines, &rules);
        assert!(found(&inv).is_empty());
        assert!(
            inv.unlinked[0].text.starts_with("20 of 20 failed logins"),
            "{:?}",
            inv.unlinked
        );
        rules.own[0].same = Same::Either;
        let inv = run(&lines, &rules);
        assert_eq!(found(&inv).len(), 1);
        assert!(inv.unlinked.is_empty());
        assert_eq!(
            inv.sources
                .iter()
                .filter(|s| s.key == "ip:203.0.113.5")
                .count(),
            1,
            "one source with all its findings"
        );
    }

    /// Prints how the sequence rule does on real logs, with only 3 failures needed.
    #[test]
    #[ignore = "needs real incident files"]
    fn real_sequences() {
        let logs = std::env::var("INCIDENT_LOGS").expect("INCIDENT_LOGS");
        let paths: Vec<_> = logs.split(';').map(Into::into).collect();
        let entries = crate::load::load_paths(&paths).entries;
        for (at_least, same) in [(20, Same::User), (3, Same::User), (3, Same::Address)] {
            let mut rules = AttackRules::default();
            rules.own[0].sequence[0].at_least = at_least;
            rules.own[0].same = same;
            let inv = analyze_with(&entries, None, &rules);
            println!(
                "{at_least} {same:?}: {:#?} {:#?}",
                found(&inv),
                inv.unlinked
            );
        }
    }

    #[test]
    fn steps_can_be_anything_and_are_saved() {
        let step = |what, at_least, paths: &[&str]| Step {
            what,
            at_least,
            within: 10,
            paths: paths.iter().map(|p| p.to_string()).collect(),
        };
        let mut rules = AttackRules::default();
        rules.own.clear();
        rules.add_own(OwnRule {
            name: "Export after a password change".into(),
            sequence: vec![
                step(What::PasswordChanged, 1, &[]),
                step(What::Any, 2, &["*/Export*"]),
            ],
            ..Default::default()
        });
        let rules = AttackRules::from_json(&rules.cleaned().to_json().unwrap()).unwrap();
        assert!(rules.own[0].is_complete());
        let who = json!({"ActorId": "u-1"});
        let mut lines: Vec<Line> = vec![
            (
                0.0,
                "POST",
                "/A/Auth/Account/ResetPassword",
                200,
                who.clone(),
            ),
            (1.0, "GET", "/A/Data/Export", 200, who.clone()),
        ];
        assert!(found(&run(&lines, &rules)).is_empty());
        lines.push((2.0, "GET", "/A/Data/Export", 200, who));
        assert_eq!(found(&run(&lines, &rules)).len(), 1);

        let mut own = rules.own[0].clone();
        own.sequence[1].paths.clear();
        assert!(!own.is_complete(), "any call to any path is everything");
        own.sequence.truncate(1);
        assert!(!own.is_complete(), "one step is not a sequence");
    }
}
