//! Finds likely attack activity in the loaded calls, and works out the path taken and
//! which records were changed or exposed. Every result keeps the calls behind it.

use crate::attack_rules::{ActiveRules, AttackRules, Rule, RuleId, KNOWN_SOURCE};
use crate::cloudflare::{match_calls, EdgeExport, MatchStats};
use crate::evidence::{
    collect_calls_with, uses_odata, Call, Effect, IpLink, OtpStep, Record, RecordKind, COMMAND,
    INJECTION, INTERNAL_URL,
};
use crate::marks::{Marks, Verdict};
use crate::model::LogEntry;
use crate::sequence::{self, Hit, Unlinked};
use crate::ui::format_count;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;
/// Calls with no known source are split into separate windows after this much quiet.
const WINDOW_GAP: i64 = 15 * MINUTE;
/// Source key of findings that only show up across several addresses.
pub const ACROSS_SOURCES: &str = "across";

/// Step of the attack a call belongs to. The order is the order on the map.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Stage {
    Probing,
    WayIn,
    Access,
    Changed,
    Data,
}

impl Stage {
    pub fn label(self) -> &'static str {
        match self {
            Self::Probing => "Probing",
            Self::WayIn => "Way in",
            Self::Access => "Access gained",
            Self::Changed => "Changed",
            Self::Data => "Data read",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub key: String,
    pub rule: RuleId,
    pub title: String,
    pub detail: String,
    pub severity: Severity,
    pub source: String,
    /// Indices into [`Investigation::calls`].
    pub calls: Vec<usize>,
    pub first_ms: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    pub key: String,
    /// Address, user, or a time window when the source is unknown.
    pub label: String,
    /// False when the logs do not say who made the calls.
    pub identified: bool,
    pub score: u32,
    /// Score from which a source is suspicious, taken from the rules.
    pub flag_at: u32,
    /// Context that is not a finding, such as when the address was first seen.
    pub notes: Vec<String>,
    pub calls: Vec<usize>,
    pub first_ms: i64,
    pub last_ms: i64,
}

impl Source {
    pub fn suspicious(&self) -> bool {
        self.score >= self.flag_at
    }
}

/// What happened to a record. The order is from least to most serious.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Impact {
    Attempted,
    Possible,
    Exposed,
    Changed,
}

impl Impact {
    pub const ALL: [Impact; 4] = [
        Self::Changed,
        Self::Exposed,
        Self::Possible,
        Self::Attempted,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Changed => "Changed",
            Self::Exposed => "Likely exposed",
            Self::Possible => "Possible",
            Self::Attempted => "Attempted only",
        }
    }

    pub fn meaning(self) -> &'static str {
        match self {
            Self::Changed => "A change to this record succeeded",
            Self::Exposed => {
                "A call that returns this record succeeded. The response itself is not logged"
            }
            Self::Possible => {
                "The call failed with a server error, so it can still have done something"
            }
            Self::Attempted => "Every call for this record was rejected",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Affected {
    pub key: String,
    pub record: Record,
    pub impact: Impact,
    pub routes: Vec<String>,
    pub sources: Vec<String>,
    pub calls: Vec<usize>,
    pub first_ms: i64,
    pub last_ms: i64,
}

/// A client address behind calls of the incident, taken from a Cloudflare export.
#[derive(Debug, Clone, PartialEq)]
pub struct Address {
    pub ip: String,
    pub country: String,
    pub calls: Vec<usize>,
    /// How many of the calls matched on the full query as well.
    pub exact: usize,
    pub first_ms: i64,
    pub last_ms: i64,
    /// Whole days Cloudflare saw this address before its first call here.
    pub known_days: i64,
}

impl Address {
    /// Key for the analyst's marks. The same as [`Source::key`] for an address.
    pub fn key(&self) -> String {
        format!("ip:{}", self.ip)
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Investigation {
    /// The rules these results were found with.
    pub rules: AttackRules,
    pub calls: Vec<Call>,
    /// Highest score first. Includes sources below the suspicious level that had a finding.
    pub sources: Vec<Source>,
    pub findings: Vec<Finding>,
    pub matched: Option<MatchStats>,
    /// Successful role changes by anyone, whatever the score of the source. Someone has to say
    /// that each one is right, so they are kept apart from the findings.
    pub role_changes: Vec<usize>,
    /// Rules with steps that could not count some calls, because the user is not in the logs.
    pub unlinked: Vec<Unlinked>,
    /// First success on a route after repeated rejections.
    first_allowed: HashSet<usize>,
    /// Address → country and first time seen, for addresses Cloudflare put on a call.
    edge_ips: HashMap<String, (String, i64)>,
}

/// Everything about the chosen sources, ready to show or export.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Incident {
    pub sources: Vec<Source>,
    pub findings: Vec<Finding>,
    /// Findings the analyst set aside. Their calls are left out of everything below.
    pub set_aside: Vec<Finding>,
    /// Calls that belong to a step, in time order.
    pub steps: Vec<(usize, Stage)>,
    pub affected: Vec<Affected>,
    /// Busiest first. Empty without a Cloudflare export.
    pub addresses: Vec<Address>,
    pub first_ms: i64,
    pub last_ms: i64,
    pub way_in: Option<usize>,
    /// Successful changes whose target is not in the URL, so it is not in the logs.
    pub untargeted_changes: usize,
    /// Injection calls that returned 200. What they returned is not in the logs.
    pub injection_ok: usize,
    /// Findings too weak to make their source suspicious. Not part of the incident.
    pub weak: Vec<Finding>,
}

/// Findings, sources and counts come from the log events only. `edge` is matched afterwards
/// and only says which address made a call, so importing it never changes a result.
pub fn analyze_with(
    entries: &[LogEntry],
    edge: Option<&EdgeExport>,
    rules: &AttackRules,
) -> Investigation {
    let active = ActiveRules::new(rules);
    let mut calls = collect_calls_with(entries, &active.words);
    // The map and the way in read this as well, so a sign the rules leave out goes here.
    for call in &mut calls {
        if let Some(reason) = call.attack {
            if !active.covers(Rule::of_attack(reason), call) {
                call.attack = None;
                call.attack_field = None;
            }
        }
    }
    let mut by_source: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut open: Vec<usize> = Vec::new();
    for (i, call) in calls.iter().enumerate() {
        match (&call.ip, &call.user) {
            (link, _) if link.ip().is_some() => {
                by_source
                    .entry(format!("ip:{}", link.ip().unwrap_or("")))
                    .or_default()
                    .push(i);
            }
            // A failed login often has no session yet. The API may still write a user on the
            // error, but those calls belong with the other attempts to get in.
            (_, Some(user)) if !failed_login(call) => {
                by_source.entry(format!("user:{user}")).or_default().push(i);
            }
            _ => open.push(i),
        }
    }

    let history = History::new(&calls);
    let role_changes = (0..calls.len())
        .filter(|&i| {
            let call = &calls[i];
            !call.outgoing
                && call.ok()
                && call.effect == Effect::ChangeRole
                && active.covers(Rule::RoleChange, call)
        })
        .collect();
    let mut out = Investigation {
        rules: rules.clone(),
        role_changes,
        ..Default::default()
    };
    for (key, idx) in by_source {
        let mut found = detect(&calls, &idx, true, &history, &active);
        if found.findings.is_empty() {
            continue;
        }
        let label = key
            .split_once(':')
            .map(|(_, v)| v.to_string())
            .unwrap_or_default();
        let mut notes = Vec::new();
        let flagged_from = found.findings.iter().map(|f| f.first_ms).min().unwrap_or(0);
        if let Some(days) = days_known(&calls, &idx, flagged_from) {
            notes.push(format!(
                "First seen {days} day(s) before its first suspicious call"
            ));
            found.score = found.score.saturating_sub(KNOWN_SOURCE);
        }
        out.first_allowed.extend(&found.first_allowed);
        out.push_source(key, label, true, idx, found, notes, &calls);
    }

    for (idx, found) in unknown_windows(&calls, &open, &history, &active) {
        let first = calls[idx[0]].time_ms;
        out.first_allowed.extend(&found.first_allowed);
        let label = format!(
            "Unknown source {}",
            out.sources.iter().filter(|s| !s.identified).count() + 1
        );
        out.push_source(
            format!("window:{first}"),
            label,
            false,
            idx,
            found,
            Vec::new(),
            &calls,
        );
    }
    target_accounts(&calls, &active, &mut out);
    let (hits, unlinked) = sequence::find(&calls, &active);
    for hit in hits {
        out.add_sequence(hit, &calls);
    }
    out.unlinked = unlinked;

    out.sources
        .sort_by(|a, b| b.score.cmp(&a.score).then(a.first_ms.cmp(&b.first_ms)));
    out.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.first_ms.cmp(&b.first_ms))
    });
    out.calls = calls;
    if let Some(edge) = edge {
        out.matched = Some(match_calls(&mut out.calls, edge));
        let used: HashSet<&str> = out.calls.iter().filter_map(|c| c.ip.ip()).collect();
        out.edge_ips = edge
            .rows
            .iter()
            .filter(|r| used.contains(r.ip.as_str()))
            .map(|r| {
                (
                    r.ip.clone(),
                    (
                        r.country.clone(),
                        edge.first_seen.get(&r.ip).copied().unwrap_or(r.time_ms),
                    ),
                )
            })
            .collect();
    }
    out
}

/// [`analyze_with`] the default rules.
#[cfg(test)]
pub fn analyze(entries: &[LogEntry], edge: Option<&EdgeExport>) -> Investigation {
    analyze_with(entries, edge, &AttackRules::default())
}

/// Whole days the source was active before `flagged_from`.
fn days_known(calls: &[Call], idx: &[usize], flagged_from: i64) -> Option<i64> {
    let days = (flagged_from - calls[*idx.first()?].time_ms) / DAY;
    (days >= 1).then_some(days)
}

/// Key for the answer to "Is this OK?". It names one call, so an answer never covers a later one.
pub fn role_key(call: &Call) -> String {
    format!(
        "role-change:{}:{}:{}",
        call.time_ms,
        call.route_key,
        call.actor().unwrap_or("")
    )
}

pub fn user_name(user: &str, redact: bool) -> String {
    if redact {
        crate::evidence::mask_user(user)
    } else {
        user.to_string()
    }
}

impl Investigation {
    pub fn is_admin(&self, user: &str) -> bool {
        self.rules.admins.iter().any(|a| a == user)
    }

    /// Role changes nobody has answered yet.
    pub fn open_role_changes(&self, marks: &Marks) -> usize {
        self.role_changes
            .iter()
            .filter(|&&i| marks.verdict(&role_key(&self.calls[i])).is_none())
            .count()
    }

    /// Findings and role changes someone still has to look at.
    pub fn to_review(&self, marks: &Marks) -> usize {
        let findings = self.reviewed(marks).findings;
        // Role changes are counted one by one.
        findings
            .iter()
            .filter(|f| f.rule != Rule::RoleChange)
            .count()
            + self.open_role_changes(marks)
    }

    /// Who made the changes behind a finding. Kept out of [`Finding::detail`], because a user
    /// can be an email address.
    pub fn done_by(&self, finding: &Finding, redact: bool) -> Option<String> {
        const SHOWN: usize = 3;
        let RuleId::BuiltIn(
            Rule::RoleChange
            | Rule::EmailChange
            | Rule::PasswordReset
            | Rule::AccountChange
            | Rule::AdminWork,
        ) = finding.rule
        else {
            return None;
        };
        let users: BTreeSet<&str> = finding
            .calls
            .iter()
            .filter_map(|&i| self.calls[i].actor())
            .collect();
        if users.is_empty() {
            return Some("The logs do not say who did it.".into());
        }
        let names: Vec<String> = users
            .iter()
            .take(SHOWN)
            .map(|u| {
                let admin = if self.is_admin(u) {
                    " (known admin)"
                } else {
                    ""
                };
                format!("{}{admin}", user_name(u, redact))
            })
            .collect();
        let more = match users.len().saturating_sub(SHOWN) {
            0 => String::new(),
            n => format!(" and {} more", format_count(n)),
        };
        Some(format!("Done by {}{more}.", names.join(", ")))
    }

    #[allow(clippy::too_many_arguments)]
    fn push_source(
        &mut self,
        key: String,
        label: String,
        identified: bool,
        idx: Vec<usize>,
        found: Detected,
        notes: Vec<String>,
        calls: &[Call],
    ) {
        for draft in found.findings {
            self.findings.push(Finding {
                key: format!("finding:{key}:{}", draft.id),
                rule: draft.rule,
                title: draft.title,
                detail: draft.detail,
                severity: draft.severity,
                source: key.clone(),
                first_ms: draft.first_ms,
                calls: draft.calls,
            });
        }
        self.sources.push(Source {
            key,
            label,
            identified,
            score: found.score.min(100),
            flag_at: self.rules.flag_at,
            notes,
            first_ms: idx.first().map(|&i| calls[i].time_ms).unwrap_or(0),
            last_ms: idx.last().map(|&i| calls[i].time_ms).unwrap_or(0),
            calls: idx,
        });
    }

    /// Adds a sequence to the source it came from, which can have other findings already.
    fn add_sequence(&mut self, hit: Hit, calls: &[Call]) {
        let first_ms = calls[hit.calls[0]].time_ms;
        let severity = match hit.points {
            p if p >= self.rules.flag_at => Severity::High,
            25.. => Severity::Medium,
            _ => Severity::Low,
        };
        let RuleId::Own(id) = hit.rule else { return };
        let counted = self
            .findings
            .iter()
            .any(|f| f.rule == hit.rule && f.source == hit.key);
        self.first_allowed.extend(&hit.logins);
        self.findings.push(Finding {
            key: format!("finding:{}:own:{id}:{first_ms}", hit.key),
            rule: hit.rule,
            title: hit.title,
            detail: hit.detail,
            severity,
            source: hit.key.clone(),
            calls: hit.calls.clone(),
            first_ms,
        });
        let at = match self.sources.iter().position(|s| s.key == hit.key) {
            Some(at) => at,
            None => {
                let days = days_known(calls, &hit.group, first_ms);
                self.sources.push(Source {
                    key: hit.key,
                    label: hit.label,
                    identified: true,
                    score: 0,
                    flag_at: self.rules.flag_at,
                    notes: days
                        .iter()
                        .map(|d| format!("First seen {d} day(s) before its first suspicious call"))
                        .collect(),
                    calls: Vec::new(),
                    first_ms,
                    last_ms: first_ms,
                });
                self.sources.len() - 1
            }
        };
        let source = &mut self.sources[at];
        // Nothing off for a known source: in a break-in that is the account of the victim.
        if !counted {
            source.score = (source.score + hit.points).min(100);
        }
        source.calls.extend(hit.calls);
        source.calls.sort_unstable();
        source.calls.dedup();
        source.first_ms = calls[source.calls[0]].time_ms;
        source.last_ms = calls[source.calls[source.calls.len() - 1]].time_ms;
    }

    fn stage(&self, i: usize, first_allowed: &HashSet<usize>) -> Option<Stage> {
        let call = &self.calls[i];
        if (300..400).contains(&call.status) || call.status == 0 {
            return None;
        }
        if !call.ok() {
            return Some(Stage::Probing);
        }
        if matches!(call.attack, Some(INJECTION | COMMAND | INTERNAL_URL))
            || first_allowed.contains(&i)
        {
            return Some(Stage::WayIn);
        }
        // A 200 for a scanner or traversal path is usually just the website's start page.
        if call.attack.is_some() && call.attack_field.is_none() {
            return Some(Stage::Probing);
        }
        match call.effect {
            Effect::Login => Some(Stage::Access),
            Effect::ReadData => Some(Stage::Data),
            effect if effect.is_change() => Some(Stage::Changed),
            _ => None,
        }
    }

    /// Path and affected records for the sources `include` accepts.
    #[cfg(test)]
    pub fn incident(&self, include: impl Fn(&Source) -> bool) -> Incident {
        self.incident_without(include, |_| false)
    }

    /// The incident after the analyst's review. Sources marked legitimate or ruled out are
    /// left out, and confirmed ones are kept even when their score is low.
    pub fn reviewed(&self, marks: &Marks) -> Incident {
        self.incident_without(
            |s| match marks.verdict(&s.key) {
                Some(Verdict::Confirmed) => true,
                Some(_) => false,
                None => s.suspicious(),
            },
            |key| marks.is_excluded(key),
        )
    }

    fn incident_without(
        &self,
        include: impl Fn(&Source) -> bool,
        exclude: impl Fn(&str) -> bool,
    ) -> Incident {
        let sources: Vec<Source> = self
            .sources
            .iter()
            .filter(|s| include(s))
            .cloned()
            .collect();
        let keys: HashSet<&str> = sources.iter().map(|s| s.key.as_str()).collect();
        let mut findings: Vec<Finding> = self
            .findings
            .iter()
            .filter(|f| keys.contains(f.source.as_str()))
            .cloned()
            .collect();
        let mut first_allowed = self.first_allowed.clone();
        if sources.len() > 1 {
            // Attackers switch addresses, so some patterns only show over all of them together.
            let mut all: Vec<usize> = sources
                .iter()
                .flat_map(|s| s.calls.iter().copied())
                .collect();
            all.sort_unstable();
            all.dedup();
            let by_route = group_by_route(&self.calls, &all);
            let rules = ActiveRules::new(&self.rules);
            let mut across = Detected::default();
            find_allowed(&self.calls, &by_route, false, &rules, &mut across);
            // The calls are linked by their sources, so the longer period is safe here.
            let distinct = walk_limits(&rules, false).0;
            let window = walk_limits(&rules, true).1;
            find_walks(
                &self.calls,
                &by_route,
                distinct,
                window,
                &rules,
                &mut across,
            );
            first_allowed.extend(&across.first_allowed);
            let known: HashSet<String> = findings
                .iter()
                .filter_map(|f| {
                    f.key
                        .strip_prefix(&format!("finding:{}:", f.source))
                        .map(str::to_string)
                })
                .collect();
            findings.extend(
                across
                    .findings
                    .into_iter()
                    .filter(|d| !known.contains(&d.id))
                    .map(|d| Finding {
                        key: format!("finding:{ACROSS_SOURCES}:{}", d.id),
                        rule: d.rule,
                        title: d.title,
                        detail: d.detail,
                        severity: d.severity,
                        source: ACROSS_SOURCES.into(),
                        first_ms: d.first_ms,
                        calls: d.calls,
                    }),
            );
            findings.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then(a.first_ms.cmp(&b.first_ms))
            });
        }

        // Calls from an address marked as legitimate or ruled out, and role changes that are OK.
        let cleared: HashSet<usize> = sources
            .iter()
            .flat_map(|s| s.calls.iter().copied())
            .filter(|&i| {
                self.calls[i]
                    .ip
                    .ip()
                    .is_some_and(|ip| exclude(&format!("ip:{ip}")))
                    || (self.calls[i].effect == Effect::ChangeRole
                        && exclude(&role_key(&self.calls[i])))
            })
            .collect();
        let weak: Vec<Finding> = self
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Low || f.key.contains(":security:"))
            .filter(|f| {
                !keys.contains(f.source.as_str()) && !exclude(&f.source) && !exclude(&f.key)
            })
            .cloned()
            .collect();
        let (set_aside, findings): (Vec<Finding>, Vec<Finding>) = findings
            .into_iter()
            .partition(|f| exclude(&f.key) || f.calls.iter().all(|i| cleared.contains(i)));
        // A call stays when another finding still points at it.
        let kept: HashSet<usize> = findings
            .iter()
            .flat_map(|f| f.calls.iter().copied())
            .collect();
        let mut skip: HashSet<usize> = set_aside
            .iter()
            .flat_map(|f| f.calls.iter().copied())
            .filter(|i| !kept.contains(i))
            .collect();
        skip.extend(cleared);

        let mut steps: Vec<(usize, Stage)> = sources
            .iter()
            .flat_map(|s| s.calls.iter())
            .filter(|i| !skip.contains(i))
            .filter_map(|&i| Some((i, self.stage(i, &first_allowed)?)))
            .collect();
        steps.sort_unstable();
        steps.dedup();

        let mut affected: HashMap<Record, Affected> = HashMap::new();
        let (mut untargeted_changes, mut injection_ok) = (0, 0);
        // A call can belong to an address and to the account it targets.
        let mut counted = HashSet::new();
        for source in &sources {
            for &i in &source.calls {
                if skip.contains(&i) {
                    continue;
                }
                let call = &self.calls[i];
                if call.ok() && counted.insert(i) {
                    injection_ok += usize::from(call.attack == Some(INJECTION));
                    untargeted_changes +=
                        usize::from(call.effect.is_sensitive_change() && call.records.is_empty());
                }
                let Some(impact) = impact_of(call) else {
                    continue;
                };
                for record in affected_records(call) {
                    let item = affected.entry(record.clone()).or_insert_with(|| Affected {
                        key: format!("record:{}:{}", record.kind.label(), record.value),
                        record,
                        impact,
                        routes: Vec::new(),
                        sources: Vec::new(),
                        calls: Vec::new(),
                        first_ms: call.time_ms,
                        last_ms: call.time_ms,
                    });
                    item.impact = item.impact.max(impact);
                    item.first_ms = item.first_ms.min(call.time_ms);
                    item.last_ms = item.last_ms.max(call.time_ms);
                    item.calls.push(i);
                    if !item.routes.contains(&call.route) {
                        item.routes.push(call.route.clone());
                    }
                    if !item.sources.contains(&source.label) {
                        item.sources.push(source.label.clone());
                    }
                }
            }
        }
        let mut affected: Vec<Affected> = affected.into_values().collect();
        for item in &mut affected {
            item.calls.sort_unstable();
            item.calls.dedup();
        }
        affected.sort_by(|a, b| {
            b.impact
                .cmp(&a.impact)
                .then(a.first_ms.cmp(&b.first_ms))
                .then(a.key.cmp(&b.key))
        });

        let first_at = |stage: Stage| steps.iter().find(|(_, s)| *s == stage).map(|(i, _)| *i);
        let way_in = first_at(Stage::WayIn)
            .or_else(|| first_at(Stage::Access))
            .or_else(|| first_at(Stage::Changed))
            .or_else(|| first_at(Stage::Data));
        Incident {
            first_ms: findings.iter().map(|f| f.first_ms).min().unwrap_or(0),
            last_ms: steps
                .last()
                .map(|(i, _)| *i)
                .or_else(|| findings.iter().flat_map(|f| f.calls.iter().copied()).max())
                .map(|i| self.calls[i].time_ms)
                .unwrap_or(0),
            addresses: self.addresses(&sources),
            sources,
            findings,
            set_aside,
            steps,
            affected,
            way_in,
            untargeted_changes,
            injection_ok,
            weak,
        }
    }

    /// Addresses Cloudflare gives for the calls of these sources.
    fn addresses(&self, sources: &[Source]) -> Vec<Address> {
        let mut found: HashMap<&str, Address> = HashMap::new();
        for &i in sources
            .iter()
            .flat_map(|s| &s.calls)
            .collect::<BTreeSet<_>>()
        {
            let call = &self.calls[i];
            let (ip, exact) = match &call.ip {
                IpLink::Exact(ip) => (ip, 1),
                IpLink::Likely(ip) => (ip, 0),
                _ => continue,
            };
            let item = found.entry(ip).or_insert_with(|| {
                let (country, seen) = self
                    .edge_ips
                    .get(ip)
                    .cloned()
                    .unwrap_or((String::new(), call.time_ms));
                Address {
                    ip: ip.clone(),
                    country,
                    calls: Vec::new(),
                    exact: 0,
                    first_ms: call.time_ms,
                    last_ms: call.time_ms,
                    known_days: seen,
                }
            });
            item.calls.push(i);
            item.exact += exact;
            item.first_ms = item.first_ms.min(call.time_ms);
            item.last_ms = item.last_ms.max(call.time_ms);
        }
        let mut list: Vec<Address> = found.into_values().collect();
        for a in &mut list {
            a.calls.sort_unstable();
            a.known_days = (a.first_ms - a.known_days).max(0) / DAY;
        }
        list.sort_by(|a, b| {
            b.calls
                .len()
                .cmp(&a.calls.len())
                .then(a.first_ms.cmp(&b.first_ms))
                .then(a.ip.cmp(&b.ip))
        });
        list
    }

    /// Correlation IDs of failed calls made by suspicious sources.
    pub fn attack_correlations(&self, marks: &Marks) -> HashSet<String> {
        self.sources
            .iter()
            .filter(|s| s.suspicious() && !marks.is_excluded(&s.key))
            .flat_map(|s| &s.calls)
            .map(|&i| &self.calls[i])
            .filter(|c| !c.ok())
            .filter(|c| {
                c.ip.ip()
                    .is_none_or(|ip| !marks.is_excluded(&format!("ip:{ip}")))
            })
            .filter_map(|c| c.correlation.clone())
            .collect()
    }
}

fn impact_of(call: &Call) -> Option<Impact> {
    let touches_record =
        call.effect.is_change() || matches!(call.effect, Effect::ReadData | Effect::Login);
    if !touches_record {
        return None;
    }
    Some(match call.status {
        200..=299 if call.effect.is_change() => Impact::Changed,
        200..=299 => Impact::Exposed,
        500..=599 => Impact::Possible,
        400..=499 => Impact::Attempted,
        _ => return None,
    })
}

/// Records in the URL, plus the account a token gave access to.
fn affected_records(call: &Call) -> Vec<Record> {
    let mut records = call.records.clone();
    if call.effect == Effect::Login {
        if let Some(user) = call.token.as_ref().and_then(|t| t.user.clone()) {
            let record = Record {
                kind: RecordKind::User,
                value: user,
            };
            if !records.contains(&record) {
                records.push(record);
            }
        }
    }
    records
}

// ---- Detection ----

#[derive(Debug)]
struct Draft {
    rule: RuleId,
    id: String,
    title: String,
    detail: String,
    severity: Severity,
    score: u32,
    calls: Vec<usize>,
    first_ms: i64,
}

#[derive(Default)]
struct Detected {
    findings: Vec<Draft>,
    score: u32,
    first_allowed: HashSet<usize>,
}

impl Detected {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        calls: &[Call],
        rule: impl Into<RuleId>,
        id: impl Into<String>,
        title: impl Into<String>,
        detail: String,
        severity: Severity,
        score: u32,
        mut at: Vec<usize>,
    ) {
        at.sort_unstable();
        at.dedup();
        let Some(&first) = at.first() else { return };
        self.score += score;
        self.findings.push(Draft {
            rule: rule.into(),
            id: id.into(),
            title: title.into(),
            detail,
            severity,
            score,
            first_ms: calls[first].time_ms,
            calls: at,
        });
    }
}

/// What was normal before: when addresses and endpoints were first used.
struct History<'a> {
    route_first_ms: HashMap<&'a str, i64>,
    start_ms: i64,
    token_ips: HashMap<u64, BTreeSet<&'a str>>,
}

impl<'a> History<'a> {
    fn new(calls: &'a [Call]) -> Self {
        let mut route_first_ms = HashMap::new();
        let mut token_ips: HashMap<u64, BTreeSet<&str>> = HashMap::new();
        for call in calls {
            route_first_ms
                .entry(call.route_key.as_str())
                .or_insert(call.time_ms);
            if let (Some(token), Some(ip)) = (&call.token, call.ip.ip()) {
                token_ips.entry(token.key).or_default().insert(ip);
            }
        }
        Self {
            route_first_ms,
            start_ms: calls.first().map(|c| c.time_ms).unwrap_or(0),
            token_ips,
        }
    }

    /// True within a day of the first call to this route, when at least a full day of logs
    /// comes before it. Counted in hours, because days start at midnight local time, not UTC.
    fn is_new_route(&self, call: &Call) -> bool {
        self.route_first_ms
            .get(call.route_key.as_str())
            .is_some_and(|first| first - self.start_ms >= DAY && call.time_ms - first < DAY)
    }
}

/// Look for attack signs in one group of calls. With an unknown source the group mixes many
/// callers, so the limits are higher and signs that need one caller are left out.
fn detect(
    calls: &[Call],
    idx: &[usize],
    identified: bool,
    history: &History,
    rules: &ActiveRules,
) -> Detected {
    let mut out = Detected::default();

    let mut attacks: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for &i in idx {
        if let Some(reason) = calls[i].attack {
            attacks.entry(reason).or_default().push(i);
        }
    }
    for (reason, at) in attacks {
        let ok = at.iter().any(|&i| calls[i].ok());
        let rule = Rule::of_attack(reason);
        let serious = ok && rule.info().serious.is_some();
        let severity = match rule {
            _ if serious => Severity::High,
            Rule::ScannerPath => Severity::Low,
            _ => Severity::Medium,
        };
        let score = rules.get(rule).points_for(serious);
        let mut detail = format!(
            "{} on {}. {}",
            count(at.len(), "request"),
            routes(calls, &at),
            outcomes(calls, &at)
        );
        let odata = at
            .iter()
            .filter(|&&i| uses_odata(&calls[i], &rules.words))
            .count();
        if odata > 0 {
            detail.push_str(&format!(
                " {} OData syntax, a filter language that services such as Dynamics use.",
                plural(odata, "uses", "use")
            ));
        }
        let in_body: Vec<&str> = at
            .iter()
            .filter_map(|&i| calls[i].attack_field.as_deref())
            .collect();
        if !in_body.is_empty() {
            let names: BTreeSet<&str> = in_body.iter().copied().filter(|n| !n.is_empty()).collect();
            detail.push_str(&format!(
                " {} it in the request body",
                plural(in_body.len(), "had", "had")
            ));
            if !names.is_empty() {
                let shown: Vec<&str> = names.iter().take(3).copied().collect();
                detail.push_str(&format!(", in {}", shown.join(", ")));
                if names.len() > shown.len() {
                    detail.push_str(&format!(" and {} more", names.len() - shown.len()));
                }
            }
            detail.push('.');
        }
        out.add(calls, rule, reason, reason, detail, severity, score, at);
    }
    let scanned: Vec<usize> = idx
        .iter()
        .copied()
        .filter(|&i| calls[i].scanner.is_some() && rules.covers(Rule::AttackTool, &calls[i]))
        .collect();
    if !scanned.is_empty() {
        let tools: BTreeSet<&str> = scanned
            .iter()
            .filter_map(|&i| calls[i].scanner.as_deref())
            .collect();
        let detail = format!(
            "{} from {}. {} Your own security test can also look like this.",
            count(scanned.len(), "request"),
            tools.into_iter().collect::<Vec<_>>().join(", "),
            outcomes(calls, &scanned)
        );
        out.add(
            calls,
            Rule::AttackTool,
            "scanner-agent",
            "Attack tool",
            detail,
            Severity::Low,
            rules.get(Rule::AttackTool).points,
            scanned,
        );
    }
    find_security_events(calls, idx, identified, rules, &mut out);
    find_own(calls, idx, identified, rules, &mut out);

    let by_route = group_by_route(calls, idx);

    // Bursts of rejected calls. For an unknown source, only within one endpoint.
    let rejected_of = |list: &[usize]| -> Vec<usize> {
        list.iter()
            .copied()
            .filter(|&i| calls[i].rejected() && rules.covers(Rule::Burst, &calls[i]))
            .collect()
    };
    let rejected: Vec<Vec<usize>> = if identified {
        vec![rejected_of(idx)]
    } else {
        by_route.values().map(|r| rejected_of(r)).collect()
    };
    let (needed, window) = (rules.at_least(Rule::Burst), rules.window_ms(Rule::Burst));
    let burst: Vec<usize> = rejected
        .iter()
        .flat_map(|r| in_bursts(calls, r, needed, window))
        .collect();
    if !burst.is_empty() {
        let detail = format!(
            "{} within {} minutes of each other, on {}. {}",
            count(burst.len(), "rejected call"),
            window / MINUTE,
            routes(calls, &burst),
            outcomes(calls, &burst)
        );
        out.add(
            calls,
            Rule::Burst,
            "burst",
            "Burst of rejected calls",
            detail,
            Severity::Medium,
            rules.get(Rule::Burst).points,
            burst,
        );
    }

    find_failed_auth(calls, &by_route, rules, &mut out);
    if identified {
        let covered: HashSet<usize> = out
            .findings
            .iter()
            .filter(|d| d.rule == Rule::FailedAuth)
            .flat_map(|d| d.calls.iter().copied())
            .collect();
        find_slow_logins(calls, idx, &covered, rules, &mut out);
        find_otp_abuse(calls, idx, false, rules, &mut out);
    }
    find_allowed(calls, &by_route, identified, rules, &mut out);
    if !out.first_allowed.is_empty() {
        out.score += rules.get(Rule::Allowed).points;
    }

    let (distinct, window) = walk_limits(rules, identified);
    if find_walks(calls, &by_route, distinct, window, rules, &mut out) {
        let points = rules.get(Rule::Walk).points;
        out.score += if identified { points } else { points * 3 / 7 };
    }

    // Changes to roles, logins and accounts.
    const CHANGES: [(Effect, Rule); 4] = [
        (Effect::ChangeRole, Rule::RoleChange),
        (Effect::ChangeEmail, Rule::EmailChange),
        (Effect::ChangePassword, Rule::PasswordReset),
        (Effect::ChangeAccount, Rule::AccountChange),
    ];
    for (effect, rule) in CHANGES {
        let title = rule.info().name;
        let at: Vec<usize> = idx
            .iter()
            .copied()
            .filter(|&i| {
                calls[i].effect == effect
                    && calls[i].ok()
                    && rules.covers(rule, &calls[i])
                    // Normal work for an admin. A role change never is.
                    && (rule == Rule::RoleChange || !rules.by_admin(&calls[i]))
            })
            .collect();
        if at.is_empty() {
            continue;
        }
        let targets: HashSet<&Record> = at.iter().flat_map(|&i| &calls[i].records).collect();
        let many = targets.len() >= 3 || at.len() >= 5;
        let role = rule == Rule::RoleChange;
        let mut score = rules.get(rule).points_for(many && !role);
        let mut detail = format!(
            "{} on {}.",
            count(at.len(), "successful call"),
            routes(calls, &at)
        );
        if at.iter().any(|&i| history.is_new_route(&calls[i])) {
            detail.push_str(" Nobody used this in the loaded logs before that day.");
            score += 10;
        }
        let severity = if role || many {
            Severity::High
        } else {
            Severity::Medium
        };
        out.add(
            calls,
            rule,
            format!("change:{title}"),
            title,
            detail,
            severity,
            score,
            at,
        );
    }

    let others: Vec<usize> = idx
        .iter()
        .copied()
        .filter(|&i| {
            rules.admin_work_by_other(&calls[i]) && rules.covers(Rule::AdminWork, &calls[i])
        })
        .collect();
    if !others.is_empty() {
        let detail = format!(
            "{} on {}, by a user who is not in your list of known admins.",
            count(others.len(), "successful change"),
            routes(calls, &others)
        );
        out.add(
            calls,
            Rule::AdminWork,
            "admin-work",
            Rule::AdminWork.info().name,
            detail,
            Severity::High,
            rules.get(Rule::AdminWork).points,
            others,
        );
    }

    let with_token = |rule: Rule, test: &dyn Fn(&crate::evidence::Token) -> bool| -> Vec<usize> {
        idx.iter()
            .copied()
            .filter(|&i| calls[i].token.as_ref().is_some_and(test) && rules.covers(rule, &calls[i]))
            .collect()
    };
    let unsigned = with_token(Rule::UnsignedToken, &|t| t.unsigned);
    if !unsigned.is_empty() {
        let detail = format!(
            "{} with a token that has no signature. {}",
            count(unsigned.len(), "call"),
            outcomes(calls, &unsigned)
        );
        out.add(
            calls,
            Rule::UnsignedToken,
            "unsigned",
            "Unsigned token",
            detail,
            Severity::High,
            rules.get(Rule::UnsignedToken).points,
            unsigned,
        );
    }
    if identified {
        let shared = with_token(Rule::SharedToken, &|t| {
            history
                .token_ips
                .get(&t.key)
                .is_some_and(|ips| ips.len() > 1)
        });
        if !shared.is_empty() {
            let most = shared
                .iter()
                .filter_map(|&i| calls[i].token.as_ref())
                .filter_map(|t| history.token_ips.get(&t.key))
                .map(BTreeSet::len)
                .max()
                .unwrap_or(0);
            let detail = format!("The same login token was used from up to {most} addresses.");
            let severity = if most > 2 {
                Severity::High
            } else {
                Severity::Medium
            };
            out.add(
                calls,
                Rule::SharedToken,
                "shared-token",
                "Token used from several addresses",
                detail,
                severity,
                rules.get(Rule::SharedToken).points_for(most > 2),
                shared,
            );
        }
        let mut users: BTreeSet<&str> = BTreeSet::new();
        let tokens = with_token(Rule::ManyUsers, &|t| t.user.is_some());
        users.extend(
            tokens
                .iter()
                .filter_map(|&i| calls[i].token.as_ref()?.user.as_deref()),
        );
        if users.len() >= rules.at_least(Rule::ManyUsers) {
            let detail = format!(
                "Tokens for {} different users came from this one source. An office network can also look like this.",
                users.len()
            );
            out.add(
                calls,
                Rule::ManyUsers,
                "many-users",
                "Tokens for many users",
                detail,
                Severity::Medium,
                rules.get(Rule::ManyUsers).points,
                tokens,
            );
        }
    }
    out
}

fn group_by_route<'a>(calls: &'a [Call], idx: &[usize]) -> BTreeMap<&'a str, Vec<usize>> {
    let mut by_route: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for &i in idx {
        by_route
            .entry(calls[i].route_key.as_str())
            .or_default()
            .push(i);
    }
    by_route
}

/// A login or token exchange that did not succeed. Some APIs answer a bad token with 500.
fn failed_login(call: &Call) -> bool {
    call.effect == Effect::Login && call.status >= 400
}

/// Many failed logins or token exchanges on one endpoint, including failures spread over hours.
/// Failures are clustered by time first, so a storm on one day is not diluted by ordinary
/// successful logins on the other days in the same load.
fn find_failed_auth(
    calls: &[Call],
    by_route: &BTreeMap<&str, Vec<usize>>,
    rules: &ActiveRules,
    out: &mut Detected,
) {
    let needed = rules.at_least(Rule::FailedAuth);
    let gap = rules.window_ms(Rule::FailedAuth);
    for (route, at) in by_route {
        let mut failed: Vec<usize> = at
            .iter()
            .copied()
            .filter(|&i| failed_login(&calls[i]) && rules.covers(Rule::FailedAuth, &calls[i]))
            .collect();
        failed.sort_by_key(|&i| calls[i].time_ms);
        if failed.len() < needed {
            continue;
        }
        for cluster in auth_clusters(calls, &failed, gap) {
            if cluster.len() < needed {
                continue;
            }
            let start = calls[cluster[0]].time_ms;
            let end = calls[*cluster.last().unwrap()].time_ms;
            // Successes can sit on another source when the API writes the user only on errors,
            // so count them from every call to this endpoint, not just the current group.
            let ok: Vec<usize> = calls
                .iter()
                .enumerate()
                .filter(|(_, call)| {
                    call.route_key == *route
                        && call.effect == Effect::Login
                        && call.ok()
                        && call.time_ms >= start - 5 * MINUTE
                        && call.time_ms <= end + 10 * MINUTE
                })
                .map(|(i, _)| i)
                .collect();
            let tokens: HashSet<u64> = cluster
                .iter()
                .filter_map(|&i| calls[i].token.as_ref().map(|t| t.key))
                .collect();
            let users: HashSet<&str> = cluster
                .iter()
                .filter_map(|&i| calls[i].token.as_ref().and_then(|t| t.user.as_deref()))
                .collect();
            // Mixed logs hide a password spray behind ordinary successes, so a raw count
            // is not enough. Failures have to dominate, or the tokens themselves look sprayed.
            let unusual = cluster.len() >= ok.len()
                || tokens.len() >= needed
                || users.len() >= (needed * 4 / 5).max(2)
                || cluster.len() >= 3 * needed;
            if !unusual {
                continue;
            }
            let later_users: HashSet<&str> = ok
                .iter()
                .filter_map(|&i| {
                    let user = calls[i].token.as_ref()?.user.as_deref()?;
                    cluster
                        .iter()
                        .any(|&f| {
                            calls[f].time_ms <= calls[i].time_ms
                                && calls[f].token.as_ref().and_then(|t| t.user.as_deref())
                                    == Some(user)
                        })
                        .then_some(user)
                })
                .collect();
            let mut detail = format!(
                "{} on {}. {}",
                count(cluster.len(), "failed login"),
                calls[cluster[0]].route,
                outcomes(calls, &cluster)
            );
            if !tokens.is_empty() {
                detail.push_str(&format!(
                    " They used {}.",
                    plural(tokens.len(), "different token", "different tokens")
                ));
            }
            if users.len() >= 2 {
                detail.push_str(&format!(
                    " The tokens name {}.",
                    plural(users.len(), "user", "users")
                ));
            }
            if ok.is_empty() {
                detail.push_str(" No login on that endpoint succeeded during this period.");
            } else {
                detail.push_str(&format!(
                    " {} on that endpoint succeeded.",
                    count(ok.len(), "login")
                ));
            }
            if !later_users.is_empty() {
                detail.push_str(&format!(
                    " {} whose token was rejected later logged in. The logs do not say whether that was the same caller.",
                    plural(later_users.len(), "user", "users")
                ));
            }
            let storm = cluster.len() >= 2 * needed || tokens.len() >= needed;
            let severity = if storm {
                Severity::High
            } else {
                Severity::Medium
            };
            let score = rules.get(Rule::FailedAuth).points_for(storm);
            out.add(
                calls,
                Rule::FailedAuth,
                format!("failed-auth:{route}:{start}"),
                "Failed authentication",
                detail,
                severity,
                score,
                cluster,
            );
        }
    }
}

/// Results the API wrote as security events, such as a refused token.
fn find_security_events(
    calls: &[Call],
    idx: &[usize],
    identified: bool,
    rules: &ActiveRules,
    out: &mut Detected,
) {
    let mut by_name: BTreeMap<&str, (Rule, Vec<usize>)> = BTreeMap::new();
    for &i in idx {
        for name in &calls[i].security {
            let Some(rule) =
                Rule::of_security(name, &rules.words).filter(|r| rules.covers(*r, &calls[i]))
            else {
                continue;
            };
            by_name
                .entry(name)
                .or_insert_with(|| (rule, Vec::new()))
                .1
                .push(i);
        }
    }
    // Without a source these come from many callers, so more of them are normal.
    let scale = if identified { 1 } else { 3 };
    for (name, (rule, at)) in by_name {
        let most = busiest(calls, &at, rules.window_ms(rule)).len() / scale;
        let (needed, points) = (rules.at_least(rule), rules.get(rule).points);
        let (severity, score) = match rule {
            Rule::SignInRefused if most >= needed => (Severity::Medium, points),
            Rule::SignInRefused if most >= needed / 2 => (Severity::Medium, points / 2),
            Rule::SignInRefused => (Severity::Low, points / 8),
            Rule::AccessDenied if most >= needed => (Severity::Medium, points),
            Rule::AccessDenied => (Severity::Low, points / 4),
            // Expired sessions cause these all day.
            Rule::NoSignIn if most < needed => continue,
            _ => (Severity::Low, points),
        };
        let detail = format!(
            "{} of type {name}, on {}.",
            count(at.len(), "security event"),
            routes(calls, &at)
        );
        out.add(
            calls,
            rule,
            format!("security:{name}"),
            rule.info().name,
            detail,
            severity,
            score,
            at,
        );
    }
}

/// Calls that match a rule the user added.
fn find_own(
    calls: &[Call],
    idx: &[usize],
    identified: bool,
    rules: &ActiveRules,
    out: &mut Detected,
) {
    for own in &rules.own {
        let mut at: Vec<usize> = idx
            .iter()
            .copied()
            .filter(|&i| own.matches(&calls[i]))
            .collect();
        let mut within = String::new();
        if own.rule.at_least > 1 {
            // Without a source these come from many callers, so more of them are normal.
            let needed = own.rule.at_least as usize * if identified { 1 } else { 3 };
            at = in_bursts(calls, &at, needed, own.window_ms());
            within = format!(", at least {needed} within {} minutes", own.rule.window);
        }
        if at.is_empty() {
            continue;
        }
        let points = own.rule.points;
        let severity = match points {
            50.. => Severity::High,
            25.. => Severity::Medium,
            _ => Severity::Low,
        };
        let detail = format!(
            "{} on {}{within}. {} Found by a rule added on this PC.",
            count(at.len(), "request"),
            routes(calls, &at),
            outcomes(calls, &at)
        );
        out.add(
            calls,
            RuleId::Own(own.rule.id),
            format!("own:{}", own.rule.id),
            own.rule.title(),
            detail,
            severity,
            points,
            at,
        );
    }
}

/// Failed logins spread over a day, too far apart for [`find_failed_auth`].
fn find_slow_logins(
    calls: &[Call],
    idx: &[usize],
    covered: &HashSet<usize>,
    rules: &ActiveRules,
    out: &mut Detected,
) {
    let needed = rules.at_least(Rule::SlowLogin);
    let failed: Vec<usize> = idx
        .iter()
        .copied()
        .filter(|&i| {
            failed_login(&calls[i])
                && !covered.contains(&i)
                && rules.covers(Rule::SlowLogin, &calls[i])
        })
        .collect();
    let at = busiest(calls, &failed, rules.window_ms(Rule::SlowLogin));
    if at.len() < needed {
        return;
    }
    let (start, end) = (calls[at[0]].time_ms, calls[at[at.len() - 1]].time_ms);
    let logins = |from: i64, to: i64| {
        idx.iter()
            .filter(|&&i| {
                calls[i].effect == Effect::Login
                    && calls[i].ok()
                    && (from..=to).contains(&calls[i].time_ms)
            })
            .count()
    };
    let worked = logins(start, end + 10 * MINUTE);
    if worked >= at.len() {
        return;
    }
    let mut detail = format!(
        "{} over {}, on {}. {}",
        count(at.len(), "failed login"),
        duration(end - start),
        routes(calls, &at),
        outcomes(calls, &at)
    );
    detail.push_str(&match worked {
        0 => " No login succeeded in that time.".to_string(),
        n => format!(" {} succeeded in that time.", count(n, "login")),
    });
    let serious = at.len() >= 2 * needed;
    let severity = if serious {
        Severity::High
    } else {
        Severity::Medium
    };
    let score = rules.get(Rule::SlowLogin).points_for(serious);
    out.add(
        calls,
        Rule::SlowLogin,
        format!("slow-login:{start}"),
        "Slow login attack",
        detail,
        severity,
        score,
        at,
    );
}

/// Many OTP requests, or many wrong OTPs, in a short time. One account needs fewer than one
/// source, because a source can be an office with many people.
fn find_otp_abuse(
    calls: &[Call],
    idx: &[usize],
    one_account: bool,
    rules: &ActiveRules,
    out: &mut Detected,
) {
    for (step, rule, id, noun) in [
        (OtpStep::Send, Rule::OtpSend, "otp-send", "OTP request"),
        (OtpStep::Check, Rule::OtpCheck, "otp-check", "rejected OTP"),
    ] {
        let window = rules.window_ms(rule);
        let needed = match rules.at_least(rule) {
            n if one_account => (n * 3 / 5).max(2),
            n => n,
        };
        let at: Vec<usize> = idx
            .iter()
            .copied()
            .filter(|&i| {
                let call = &calls[i];
                // 404 and 405 mean the endpoint does not exist, so no OTP was sent or checked.
                call.otp_step() == Some(step)
                    && !matches!(call.status, 0 | 404 | 405)
                    && (step == OtpStep::Send || call.status >= 400)
                    && rules.covers(rule, call)
            })
            .collect();
        let at = busiest(calls, &at, window);
        if at.len() < needed {
            continue;
        }
        let start = calls[at[0]].time_ms;
        let detail = format!(
            "{} within {} minutes, on {}. {}",
            count(at.len(), noun),
            window / MINUTE,
            routes(calls, &at),
            outcomes(calls, &at)
        );
        let serious = at.len() >= 2 * needed;
        let severity = if serious {
            Severity::High
        } else {
            Severity::Medium
        };
        let score = rules.get(rule).points_for(serious);
        out.add(
            calls,
            rule,
            format!("{id}:{start}"),
            rule.info().name,
            detail,
            severity,
            score,
            at,
        );
    }
}

/// Attacks on one account from changing or unknown addresses. They only show when the calls
/// are grouped by the account they are about.
fn target_accounts(calls: &[Call], rules: &ActiveRules, out: &mut Investigation) {
    let mut by_account: BTreeMap<(RecordKind, &str), Vec<usize>> = BTreeMap::new();
    for (i, call) in calls.iter().enumerate() {
        if !call.outgoing && (call.effect == Effect::Login || call.otp_step().is_some()) {
            if let Some(account) = call.account() {
                by_account.entry(account).or_default().push(i);
            }
        }
    }
    let covered: HashSet<usize> = out
        .findings
        .iter()
        .filter(|f| {
            matches!(
                f.rule,
                RuleId::BuiltIn(
                    Rule::FailedAuth | Rule::SlowLogin | Rule::OtpSend | Rule::OtpCheck
                )
            )
        })
        .flat_map(|f| f.calls.iter().copied())
        .collect();
    for ((kind, value), idx) in by_account {
        let mut found = Detected::default();
        find_slow_logins(calls, &idx, &HashSet::new(), rules, &mut found);
        find_otp_abuse(calls, &idx, true, rules, &mut found);
        found
            .findings
            .retain(|d| !d.calls.iter().all(|i| covered.contains(i)));
        found.score = found.findings.iter().map(|d| d.score).sum();
        let Some(start) = found.findings.iter().map(|d| d.first_ms).min() else {
            continue;
        };
        let end = found
            .findings
            .iter()
            .flat_map(|d| &d.calls)
            .map(|&i| calls[i].time_ms)
            .max()
            .unwrap_or(start);
        let flagged: HashSet<usize> = found
            .findings
            .iter()
            .flat_map(|d| d.calls.iter().copied())
            .collect();
        // A login that worked during or right after the attempts is what matters most.
        let members: Vec<usize> = idx
            .into_iter()
            .filter(|i| {
                let call = &calls[*i];
                flagged.contains(i)
                    || (call.ok()
                        && call.effect == Effect::Login
                        && (start..=end + 10 * MINUTE).contains(&call.time_ms))
            })
            .collect();
        let note =
            "This is the account that was targeted. The calls can come from different callers"
                .to_string();
        let key = format!("account:{}:{value}", kind.label());
        out.push_source(
            key,
            value.to_string(),
            true,
            members,
            found,
            vec![note],
            calls,
        );
    }
}

/// The most calls that fit in one window of this length.
fn busiest(calls: &[Call], at: &[usize], window: i64) -> Vec<usize> {
    let (mut from, mut best) = (0, 0..0);
    for to in 0..at.len() {
        while calls[at[to]].time_ms - calls[at[from]].time_ms > window {
            from += 1;
        }
        if to + 1 - from > best.len() {
            best = from..to + 1;
        }
    }
    at[best].to_vec()
}

/// Failed logins stay in one cluster while the pause between them is at most `gap`.
fn auth_clusters(calls: &[Call], failed: &[usize], gap: i64) -> Vec<Vec<usize>> {
    let mut clusters = Vec::new();
    let mut current = Vec::new();
    for &i in failed {
        if current
            .last()
            .is_some_and(|&prev: &usize| calls[i].time_ms - calls[prev].time_ms > gap)
        {
            clusters.push(std::mem::take(&mut current));
        }
        current.push(i);
    }
    if !current.is_empty() {
        clusters.push(current);
    }
    clusters
}

/// Endpoints that were rejected again and again, then allowed. Calls from several or unknown
/// callers need twice as many rejections.
fn find_allowed(
    calls: &[Call],
    by_route: &BTreeMap<&str, Vec<usize>>,
    one_source: bool,
    rules: &ActiveRules,
    out: &mut Detected,
) {
    let needed = rules.at_least(Rule::Allowed) * if one_source { 1 } else { 2 };
    for (route, at) in by_route {
        let at: Vec<usize> = at
            .iter()
            .copied()
            .filter(|&i| rules.covers(Rule::Allowed, &calls[i]))
            .collect();
        let failed = |c: &Call| c.denied() || (c.effect == Effect::Login && c.status == 400);
        let mut denied = Vec::new();
        let mut allowed = None;
        for &i in &at {
            if failed(&calls[i]) {
                denied.push(i);
            } else if calls[i].ok() && denied.len() >= needed {
                allowed = Some(i);
                break;
            }
        }
        let Some(allowed) = allowed else { continue };
        let last = *denied.last().unwrap_or(&allowed);
        let gap = calls[allowed].time_ms - calls[last].time_ms;
        // Endpoints without data or changes, such as market prices, are not a way in.
        if gap > rules.window_ms(Rule::Allowed) || calls[allowed].effect == Effect::Other {
            continue;
        }
        let login = calls[allowed].effect == Effect::Login;
        let title = if login {
            "Login worked after repeated failures"
        } else {
            "Rejected, then allowed"
        };
        let later: Vec<usize> = at
            .iter()
            .copied()
            .filter(|&i| i >= allowed && calls[i].ok())
            .collect();
        let detail = format!(
            "{} was rejected {}, then answered 200 {}. The first 200 came {} after the last rejection. Something changed in between, such as a new login or role.",
            calls[allowed].route,
            times(denied.len()),
            times(later.len()),
            duration(gap)
        );
        out.first_allowed.insert(allowed);
        let evidence = denied.into_iter().chain(later).collect();
        out.add(
            calls,
            Rule::Allowed,
            format!("allowed:{route}"),
            title,
            detail,
            Severity::High,
            0,
            evidence,
        );
    }
}

/// Different IDs needed, and within which time. Without a known source many callers are mixed,
/// so more IDs are needed in less time.
fn walk_limits(rules: &ActiveRules, identified: bool) -> (usize, i64) {
    let (distinct, window) = (rules.at_least(Rule::Walk), rules.window_ms(Rule::Walk));
    if identified {
        (distinct, window)
    } else {
        (distinct * 5 / 3, (window / 5).max(MINUTE))
    }
}

/// One endpoint called with many different IDs in a short time.
fn find_walks(
    calls: &[Call],
    by_route: &BTreeMap<&str, Vec<usize>>,
    distinct: usize,
    window: i64,
    rules: &ActiveRules,
    out: &mut Detected,
) -> bool {
    let before = out.findings.len();
    for (route, at) in by_route {
        let mut by_kind: BTreeMap<RecordKind, Vec<(usize, &str)>> = BTreeMap::new();
        for &i in at.iter().filter(|&&i| rules.covers(Rule::Walk, &calls[i])) {
            for record in &calls[i].records {
                by_kind
                    .entry(record.kind)
                    .or_default()
                    .push((i, &record.value));
            }
        }
        for (kind, uses) in by_kind {
            let most = most_distinct(calls, &uses, window);
            if most < distinct {
                continue;
            }
            let at: Vec<usize> = uses.iter().map(|(i, _)| *i).collect();
            let total = uses.iter().map(|(_, v)| *v).collect::<HashSet<_>>().len();
            let detail = format!(
                "{} different {} values on {}, up to {most} within {} minutes. {}",
                format_count(total),
                kind.label().to_lowercase(),
                calls[at[0]].route,
                window / MINUTE,
                outcomes(calls, &at)
            );
            let ok = at.iter().any(|&i| calls[i].ok());
            let severity = if ok { Severity::High } else { Severity::Medium };
            out.add(
                calls,
                Rule::Walk,
                format!("walk:{route}:{}", kind.label()),
                "Walking through records",
                detail,
                severity,
                0,
                at,
            );
        }
    }
    out.findings.len() > before
}

/// Split calls without a known source into periods of suspicious activity. Only calls that
/// look suspicious themselves are kept, because the rest may be ordinary users.
fn unknown_windows(
    calls: &[Call],
    open: &[usize],
    history: &History,
    rules: &ActiveRules,
) -> Vec<(Vec<usize>, Detected)> {
    let mut found = detect(calls, open, false, history, rules);
    // Changes and record walks happen on any normal day. Alone they do not start a window.
    found
        .findings
        .retain(|d| !d.id.starts_with("change:") && !d.id.starts_with("walk:"));
    let mut flagged: Vec<usize> = found
        .findings
        .iter()
        .flat_map(|d| d.calls.iter().copied())
        .collect();
    flagged.sort_unstable();
    flagged.dedup();
    // Failed logins can be spaced out, so they stay in one window across a longer pause.
    let auth_gap = rules.window_ms(Rule::FailedAuth);
    // The same goes for the user's own rules, for as long as the rule looks.
    let mut own_gap: HashMap<usize, i64> = HashMap::new();
    for own in &rules.own {
        for draft in &found.findings {
            if own.rule.at_least > 1 && draft.rule == RuleId::Own(own.rule.id) {
                for &i in &draft.calls {
                    let gap = own_gap.entry(i).or_default();
                    *gap = own.window_ms().max(*gap);
                }
            }
        }
    }
    let mut windows: Vec<(i64, i64, bool)> = Vec::new();
    let mut last_own = None;
    for &i in &flagged {
        let t = calls[i].time_ms;
        let auth = failed_login(&calls[i]);
        match windows.last_mut() {
            Some((_, end, last_auth))
                if t - *end
                    <= if auth && *last_auth {
                        auth_gap
                    } else {
                        WINDOW_GAP
                    }
                    .max(gap_between(last_own, own_gap.get(&i))) =>
            {
                *end = t;
                *last_auth = auth;
            }
            _ => windows.push((t, t, auth)),
        }
        last_own = own_gap.get(&i);
    }
    let flagged: HashSet<usize> = flagged.into_iter().collect();
    windows
        .into_iter()
        .filter_map(|(start, end, _)| {
            let failed_routes: HashSet<&str> = flagged
                .iter()
                .copied()
                .filter(|&i| failed_login(&calls[i]) && (start..=end).contains(&calls[i].time_ms))
                .map(|i| calls[i].route_key.as_str())
                .collect();
            let members: Vec<usize> = open
                .iter()
                .copied()
                .filter(|&i| {
                    let call = &calls[i];
                    let near =
                        call.time_ms >= start - 5 * MINUTE && call.time_ms <= end + 10 * MINUTE;
                    let inside = (start..=end).contains(&call.time_ms) && flagged.contains(&i);
                    inside
                        || (near && call.ok() && call.effect.is_sensitive_change())
                        || (near
                            && call.effect == Effect::Login
                            && failed_routes.contains(call.route_key.as_str()))
                })
                .collect();
            let mut found = detect(calls, &members, false, history, rules);
            // The first success was worked out over all calls, not just this window.
            found.first_allowed = members
                .iter()
                .copied()
                .filter(|i| found.first_allowed.contains(i))
                .collect();
            (!found.findings.is_empty()).then_some((members, found))
        })
        .collect()
}

/// Pause allowed between two calls that both match an own rule.
fn gap_between(last: Option<&i64>, this: Option<&i64>) -> i64 {
    last.zip(this).map_or(0, |(a, b)| *a.min(b))
}

/// Calls that have at least `needed` of the group around them within the window.
fn in_bursts(calls: &[Call], idx: &[usize], needed: usize, window: i64) -> Vec<usize> {
    let mut keep = BTreeSet::new();
    let mut from = 0;
    for to in 0..idx.len() {
        while calls[idx[to]].time_ms - calls[idx[from]].time_ms > window {
            from += 1;
        }
        if to - from + 1 >= needed {
            // Older calls in the window are already kept once the burst has started.
            let start = if keep.contains(&idx[to.saturating_sub(1)]) {
                to
            } else {
                from
            };
            keep.extend(&idx[start..=to]);
        }
    }
    keep.into_iter().collect()
}

/// Most distinct values seen inside any window of this length.
fn most_distinct(calls: &[Call], uses: &[(usize, &str)], window: i64) -> usize {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let (mut from, mut most) = (0, 0);
    for &(i, value) in uses {
        *counts.entry(value).or_default() += 1;
        while calls[i].time_ms - calls[uses[from].0].time_ms > window {
            let old = uses[from].1;
            if let Some(n) = counts.get_mut(old) {
                *n -= 1;
                if *n == 0 {
                    counts.remove(old);
                }
            }
            from += 1;
        }
        most = most.max(counts.len());
    }
    most
}

// ---- Wording ----

fn count(n: usize, noun: &str) -> String {
    format!(
        "{} {noun}{}",
        format_count(n),
        if n == 1 { "" } else { "s" }
    )
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", format_count(n), if n == 1 { one } else { many })
}

/// Source name for display. Addresses are evidence and stay readable, account IDs are masked.
pub fn source_name(label: &str, redact: bool) -> String {
    if redact && label.parse::<std::net::IpAddr>().is_err() && !label.starts_with("Unknown source")
    {
        return format!("User {}", crate::evidence::mask_tail(label));
    }
    label.to_string()
}

/// `2 h 42 min`, `5 min` or `8 s`.
pub fn duration(ms: i64) -> String {
    match (ms / 3_600_000, ms / MINUTE % 60, ms / 1000 % 60) {
        (0, 0, s) => format!("{s} s"),
        (0, m, _) => format!("{m} min"),
        (h, m, _) => format!("{h} h {m} min"),
    }
}

fn times(n: usize) -> String {
    if n == 1 {
        "once".into()
    } else {
        format!("{} times", format_count(n))
    }
}

/// The busiest endpoints, for example `/Api/A, /Api/B and 3 more`.
pub fn routes(calls: &[Call], idx: &[usize]) -> String {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for &i in idx {
        *counts.entry(&calls[i].route).or_default() += 1;
    }
    let mut list: Vec<_> = counts.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let shown: Vec<&str> = list.iter().take(2).map(|(r, _)| *r).collect();
    match list.len() {
        0..=2 => shown.join(" and "),
        n => format!("{} and {} more", shown.join(", "), n - 2),
    }
}

/// `46 returned 200, 29 returned 500.`
pub fn outcomes(calls: &[Call], idx: &[usize]) -> String {
    let mut counts: BTreeMap<i64, usize> = BTreeMap::new();
    for &i in idx {
        *counts.entry(calls[i].status).or_default() += 1;
    }
    let mut list: Vec<_> = counts.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let parts: Vec<String> = list
        .iter()
        .take(4)
        .map(|(s, n)| match s {
            0 => format!("{} had no response in the logs", format_count(*n)),
            _ => format!("{} returned {s}", format_count(*n)),
        })
        .collect();
    format!("{}.", parts.join(", "))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evidence::{collect_calls, mask_record};
    use crate::parse::parse_ndjson;
    use std::path::Path;

    fn jwt(user: &str) -> String {
        use base64::Engine;
        let b64 =
            |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text.as_bytes());
        format!(
            "{}.{}.sig",
            b64(r#"{"alg":"HS256"}"#),
            b64(&format!(r#"{{"sub":"{user}"}}"#))
        )
    }

    fn line(sec: u32, method: &str, path: &str, status: i64, ip: Option<&str>) -> String {
        let ip = ip
            .map(|ip| format!(",\"ClientIp\":\"{ip}\""))
            .unwrap_or_default();
        format!(
            "{{\"Timestamp\":\"2026-01-05T{:02}:{:02}:{:02}+02:00\",\"Level\":\"Information\",\"MessageTemplate\":\"HTTP\",\"Properties\":{{\"RequestMethod\":\"{method}\",\"RequestPath\":\"{path}\",\"StatusCode\":{status},\"Elapsed\":5.0,\"RequestId\":\"r{sec}-{status}-{}\"{ip}}}}}",
            4 + sec / 3600, sec / 60 % 60, sec % 60, path.len()
        )
    }

    /// Made-up attack: probing, an injection that works, a role change, then reading clients.
    pub(crate) fn attack_log(ip: Option<&str>) -> Vec<LogEntry> {
        let mut lines = Vec::new();
        for s in 0..20 {
            lines.push(line(
                s * 5,
                "GET",
                "/Api/Crm/GetAccounts?clientId=77",
                401,
                ip,
            ));
        }
        lines.push(line(
            110,
            "GET",
            "/Api/Auth/UsersByEmail?email=x'+or+1=1--",
            500,
            ip,
        ));
        lines.push(line(
            115,
            "GET",
            "/Api/Auth/UsersByEmail?email=y'+or+1=1--",
            200,
            ip,
        ));
        lines.push(line(
            130,
            "POST",
            "/Api/Admin/AddUserRoles?userId=u-9&roleId=1",
            200,
            ip,
        ));
        lines.push(line(
            140,
            "GET",
            "/Api/Crm/GetAccounts?clientId=77",
            200,
            ip,
        ));
        for s in 0..20 {
            lines.push(line(
                150 + s * 3,
                "GET",
                &format!("/Api/Portfolio/Dashboard?crmNumber=c{s}"),
                200,
                ip,
            ));
        }
        lines.push(line(
            220,
            "GET",
            "/Api/Portfolio/Dashboard?crmNumber=broken",
            500,
            ip,
        ));
        // An ordinary user on another address, or mixed in when addresses are missing.
        let other = ip.map(|_| "198.51.100.20");
        for s in 0..6 {
            lines.push(line(
                300 + s * 40,
                "GET",
                "/Api/Portfolio/Dashboard?crmNumber=own",
                200,
                other,
            ));
        }
        parse_ndjson(&lines.join("\n"), Path::new("made-up.json"), 0).entries
    }

    #[test]
    fn rebuilds_the_path_of_one_address() {
        let inv = analyze(&attack_log(Some("203.0.113.5")), None);
        let suspicious: Vec<_> = inv.sources.iter().filter(|s| s.suspicious()).collect();
        assert_eq!(suspicious.len(), 1);
        assert_eq!(suspicious[0].label, "203.0.113.5");

        let incident = inv.incident(Source::suspicious);
        let titles: Vec<_> = incident.findings.iter().map(|f| f.title.as_str()).collect();
        for expected in [
            "Query injection",
            "Burst of rejected calls",
            "Rejected, then allowed",
            "Walking through records",
            "Roles changed",
        ] {
            assert!(
                titles.contains(&expected),
                "{expected} missing from {titles:?}"
            );
        }
        let way_in = &inv.calls[incident.way_in.unwrap()];
        assert_eq!(
            (way_in.route.as_str(), way_in.status),
            ("/Api/Auth/UsersByEmail", 200)
        );
        assert_eq!(incident.injection_ok, 1);
        let stages: BTreeSet<Stage> = incident.steps.iter().map(|s| s.1).collect();
        assert_eq!(
            stages.into_iter().collect::<Vec<_>>(),
            vec![Stage::Probing, Stage::WayIn, Stage::Changed, Stage::Data]
        );
    }

    #[test]
    fn a_route_is_new_only_after_a_full_day_without_it() {
        let role = |day: u32, hour: u32, path: &str| {
            format!(
            "{{\"Timestamp\":\"2026-01-{day:02}T{hour:02}:01:00+02:00\",\"Level\":\"Information\",\"MessageTemplate\":\"HTTP\",\"Properties\":{{\"RequestMethod\":\"POST\",\"RequestPath\":\"{path}\",\"StatusCode\":200,\"ClientIp\":\"203.0.113.5\"}}}}"
        )
        };
        let new = |lines: &[String]| {
            let entries = parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries;
            analyze(&entries, None)
                .findings
                .iter()
                .any(|f| f.detail.contains("Nobody used this"))
        };
        let change = "/Api/Admin/AddUserRoles?userId=u-1";
        assert!(
            !new(&[role(5, 0, "/Api/Market/Quotes"), role(5, 5, change)]),
            "one day, although UTC sees two"
        );
        assert!(new(&[role(5, 0, "/Api/Market/Quotes"), role(6, 5, change)]));
        assert!(!new(&[role(5, 0, change), role(6, 5, change)]));
    }

    #[test]
    fn sorts_records_by_what_happened_to_them() {
        let inv = analyze(&attack_log(Some("203.0.113.5")), None);
        let incident = inv.incident(Source::suspicious);
        let impact = |value: &str| {
            incident
                .affected
                .iter()
                .find(|a| a.record.value == value)
                .map(|a| a.impact)
        };
        assert_eq!(impact("u-9"), Some(Impact::Changed));
        assert_eq!(impact("c3"), Some(Impact::Exposed));
        assert_eq!(
            impact("77"),
            Some(Impact::Exposed),
            "rejected first, then allowed"
        );
        assert_eq!(impact("broken"), Some(Impact::Possible));
        assert_eq!(
            impact("own"),
            None,
            "the ordinary user is not part of the incident"
        );
        assert!(incident.affected.iter().all(|a| !a.calls.is_empty()));
    }

    #[test]
    fn review_marks_change_the_incident() {
        let inv = analyze(&attack_log(Some("203.0.113.5")), None);
        let before = inv.reviewed(&Marks::default());
        let role = before
            .findings
            .iter()
            .find(|f| f.title == "Roles changed")
            .unwrap()
            .key
            .clone();
        let mut marks = Marks::default();
        marks.set_verdict(&role, Some(Verdict::Legitimate));
        let after = inv.reviewed(&marks);
        assert_eq!(after.set_aside.len(), 1);
        let changed = |i: &Incident| {
            i.affected
                .iter()
                .filter(|a| a.impact == Impact::Changed)
                .count()
        };
        assert_eq!((changed(&before), changed(&after)), (1, 0));
        assert!(after.steps.iter().all(|s| s.1 != Stage::Changed));

        marks.set_verdict(&before.sources[0].key, Some(Verdict::RuledOut));
        assert!(inv.reviewed(&marks).sources.is_empty());
    }

    #[test]
    fn without_addresses_only_suspicious_calls_are_kept() {
        let inv = analyze(&attack_log(None), None);
        let incident = inv.incident(Source::suspicious);
        assert_eq!(incident.sources.len(), 1);
        assert!(!incident.sources[0].identified);
        let kept = |value: &str| incident.affected.iter().any(|a| a.record.value == value);
        assert!(kept("u-9") && kept("77"));
        assert!(
            !kept("own") && !kept("c3"),
            "plain reads cannot be blamed on anyone"
        );
    }

    #[test]
    fn patterns_spread_over_many_addresses_are_joined() {
        let mut lines = Vec::new();
        for s in 0..40u32 {
            // Each address is suspicious on its own, but too short-lived to show the walk.
            let ip = format!("203.0.113.{s}");
            lines.push(line(
                s * 4,
                "GET",
                "/Api/Auth/UsersByEmail?email=x'+or+a+eq+'b",
                500,
                Some(&ip),
            ));
            lines.push(line(
                s * 4 + 1,
                "GET",
                "/Api/Crm/GetAccounts?clientId=1",
                401,
                Some(&ip),
            ));
            lines.push(line(
                s * 4 + 2,
                "GET",
                &format!("/Api/Portfolio/Dashboard?crmNumber=c{s}"),
                200,
                Some(&ip),
            ));
        }
        lines.push(line(
            9000,
            "GET",
            "/Api/Crm/GetAccounts?clientId=1",
            200,
            Some("203.0.113.1"),
        ));
        let inv = analyze(
            &parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries,
            None,
        );
        let incident = inv.incident(Source::suspicious);
        let across: Vec<_> = incident
            .findings
            .iter()
            .filter(|f| f.source == ACROSS_SOURCES)
            .map(|f| f.title.as_str())
            .collect();
        assert_eq!(
            across,
            vec!["Rejected, then allowed", "Walking through records"]
        );
        assert!(incident.findings.iter().any(|f| f.detail.contains("OData")));
        assert!(incident
            .findings
            .iter()
            .any(|f| f.detail.contains("2 h 27 min after")));
    }

    #[test]
    fn cloudflare_only_says_who_made_the_calls() {
        let entries = attack_log(None);
        let mut csv = String::from("Time UTC,IP,Country,Method,Path,Status\n2026-01-02 02:00:00,203.0.113.8,NL,GET,/Site/Home,200\n");
        for c in collect_calls(&entries) {
            let at = chrono::DateTime::from_timestamp_millis(c.start_ms)
                .unwrap()
                .format("%Y-%m-%d %H:%M:%S");
            let query: Vec<String> = c.params.iter().map(|(k, v)| format!("{k}={v}")).collect();
            csv.push_str(&format!(
                "{at},203.0.113.8,NL,{},{}?{},{}\n",
                c.method,
                c.path,
                query.join("&"),
                c.status
            ));
        }
        // An attack the API never logged must not appear.
        csv.push_str(
            "2026-01-05 02:01:00,203.0.113.9,DE,GET,/Api/Auth/UsersByEmail?email=x'+or+2=2--,200\n",
        );
        let path = std::env::temp_dir().join(format!("edge-{}.csv", std::process::id()));
        std::fs::write(&path, csv).unwrap();
        let edge = crate::cloudflare::load_export(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        let (plain, with) = (analyze(&entries, None), analyze(&entries, Some(&edge)));
        assert_eq!(
            (&plain.sources, &plain.findings),
            (&with.sources, &with.findings)
        );
        let (a, b) = (
            plain.reviewed(&Marks::default()),
            with.reviewed(&Marks::default()),
        );
        assert_eq!(
            (&a.steps, &a.affected, a.way_in),
            (&b.steps, &b.affected, b.way_in)
        );
        assert!(a.addresses.is_empty());
        assert_eq!(b.addresses.len(), 1);
        let who = &b.addresses[0];
        assert_eq!(
            (who.ip.as_str(), who.country.as_str(), who.known_days),
            ("203.0.113.8", "NL", 3)
        );
        assert_eq!(who.calls.len(), b.sources[0].calls.len());

        let mut marks = Marks::default();
        marks.set_verdict(&who.key(), Some(Verdict::Legitimate));
        let cleared = with.reviewed(&marks);
        assert!(
            cleared.steps.is_empty() && cleared.affected.is_empty() && cleared.findings.is_empty()
        );
        assert!(
            with.attack_correlations(&marks).is_empty()
                && !with.attack_correlations(&Marks::default()).is_empty()
        );
    }

    #[test]
    fn failed_token_logins_spread_over_hours_are_suspicious() {
        let mut lines = Vec::new();
        // Failures 20 minutes apart, so the 5-minute burst rule never sees them.
        for s in 0..12u32 {
            let path = format!(
                "/WealthApi/Auth/TokenAuthenticate?token={}",
                jwt(&format!("user-{s}"))
            );
            lines.push(line(s * 20 * 60, "POST", &path, 500, None));
        }
        lines.push(line(
            30,
            "GET",
            "/WealthApi/Auth/LinkedCrmAccounts",
            200,
            None,
        ));
        let entries = parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries;
        let inv = analyze(&entries, None);
        let suspicious: Vec<_> = inv.sources.iter().filter(|s| s.suspicious()).collect();
        assert_eq!(suspicious.len(), 1);
        assert!(!suspicious[0].identified);
        let finding = inv
            .findings
            .iter()
            .find(|f| f.title == "Failed authentication")
            .unwrap();
        assert_eq!(finding.severity, Severity::High);
        assert!(finding.detail.contains("12 failed logins"));
        assert!(finding.detail.contains("12 different tokens"));
        assert!(finding
            .detail
            .contains("No login on that endpoint succeeded"));
        let incident = inv.incident(Source::suspicious);
        assert!(incident
            .findings
            .iter()
            .any(|f| f.title == "Failed authentication"));
        assert!(incident.steps.iter().any(|s| s.1 == Stage::Probing));
    }

    #[test]
    fn a_few_failed_logins_on_a_busy_day_are_not_suspicious() {
        let mut lines = Vec::new();
        for s in 0..40u32 {
            let path = format!(
                "/WealthApi/Auth/TokenAuthenticate?token={}",
                jwt(&format!("user-{s}"))
            );
            lines.push(line(s * 60, "POST", &path, 200, None));
        }
        for s in 0..3u32 {
            let path = format!(
                "/WealthApi/Auth/TokenAuthenticate?token={}",
                jwt(&format!("bad-{s}"))
            );
            lines.push(line(50 + s * 90, "POST", &path, 500, None));
        }
        let entries = parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries;
        assert!(analyze(&entries, None)
            .sources
            .iter()
            .all(|s| !s.suspicious()));
    }

    #[test]
    fn ordinary_login_failures_among_many_successes_are_not_suspicious() {
        let mut lines = Vec::new();
        for s in 0..80u32 {
            lines.push(line(s * 60, "POST", "/Auth/Account/Login", 200, None));
        }
        for s in 0..22u32 {
            lines.push(line(30 + s * 120, "POST", "/Auth/Account/Login", 500, None));
        }
        let entries = parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries;
        assert!(analyze(&entries, None)
            .findings
            .iter()
            .all(|f| f.title != "Failed authentication"));
    }

    #[test]
    fn ordinary_traffic_has_no_suspicious_source() {
        let mut lines = Vec::new();
        for s in 0..200 {
            let ip = format!("198.51.100.{}", s % 40);
            let status = if s % 25 == 0 { 401 } else { 200 };
            lines.push(line(
                s * 7,
                "GET",
                &format!("/Api/Portfolio/Dashboard?crmNumber=c{}", s % 40),
                status,
                Some(&ip),
            ));
        }
        let entries = parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries;
        assert!(analyze(&entries, None)
            .sources
            .iter()
            .all(|s| !s.suspicious()));
    }

    fn inv(lines: &[String]) -> Investigation {
        analyze(
            &parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries,
            None,
        )
    }

    /// Adds properties to a line made by [`line`].
    fn with(line: String, extra: &str) -> String {
        line.replacen("\"Elapsed\":5.0", &format!("\"Elapsed\":5.0,{extra}"), 1)
    }

    fn titles(inv: &Investigation) -> Vec<&str> {
        inv.findings.iter().map(|f| f.title.as_str()).collect()
    }

    #[test]
    fn body_attacks_are_reported_by_field_and_never_by_value() {
        let body = r#""RequestBody":"{\"filter\":{\"name\":\"zz9' or 1=1--\"}}""#;
        let found = inv(&[with(
            line(1, "POST", "/Api/Search/Find", 200, Some("203.0.113.5")),
            body,
        )]);
        assert_eq!(found.findings[0].severity, Severity::High);
        assert!(
            found.findings[0]
                .detail
                .contains("in the request body, in filter.name"),
            "{}",
            found.findings[0].detail
        );
        assert!(!format!("{:?}", (&found.findings, &found.sources)).contains("zz9"));
    }

    #[test]
    fn an_attack_tool_alone_is_a_weak_sign() {
        let found = inv(&[with(
            line(1, "GET", "/Api/Home", 200, Some("203.0.113.5")),
            "\"UserAgent\":\"sqlmap/1.8\"",
        )]);
        assert_eq!(titles(&found), vec!["Attack tool"]);
        let incident = found.reviewed(&Marks::default());
        assert!(incident.sources.is_empty());
        assert_eq!(incident.weak.len(), 1);
        let mut marks = Marks::default();
        marks.set_verdict("ip:203.0.113.5", Some(Verdict::Legitimate));
        assert!(found.reviewed(&marks).weak.is_empty());
    }

    #[test]
    fn slow_login_attacks_are_found_for_a_source_and_for_an_account() {
        let fail = |n: u32, ip: &str, user: &str| {
            line(
                n * 7200,
                "POST",
                &format!("/Auth/Account/Login?username={user}"),
                400,
                Some(ip),
            )
        };
        let day = |line: String| {
            line.replace("2026-01-05T", "2026-01-06T")
                .replace("\"r", "\"next-r")
        };
        // Two hours apart, so no two failures fall in one cluster.
        let at = |n: u32, ip: &str, user: &str| {
            if n < 9 {
                fail(n, ip, user)
            } else {
                day(fail(n - 9, ip, user))
            }
        };
        let one: Vec<String> = (0..12)
            .map(|n| at(n, "203.0.113.5", &format!("user{n}")))
            .collect();
        let found = inv(&one);
        assert_eq!(titles(&found), vec!["Slow login attack"]);
        assert!(found.sources[0].suspicious());

        let spread: Vec<String> = (0..12)
            .map(|n| at(n, &format!("203.0.113.{n}"), "jane"))
            .collect();
        let found = inv(&spread);
        assert_eq!(found.sources.len(), 1);
        assert_eq!(
            (found.sources[0].key.as_str(), found.sources[0].suspicious()),
            ("account:Email or username:jane", true)
        );

        // Someone who mistypes now and then, but logs in more often.
        let mut normal: Vec<String> = (0..12).map(|n| at(n, "203.0.113.5", "jane")).collect();
        normal.extend((0..12).map(|n| {
            at(n, "203.0.113.5", "jane")
                .replace("\"StatusCode\":400", "\"StatusCode\":200")
                .replace(":00+", ":30+")
        }));
        let found = inv(&normal);
        assert!(
            !titles(&found).contains(&"Slow login attack")
                && found.sources.iter().all(|s| !s.suspicious())
        );
        assert!(inv(&[
            fail(0, "203.0.113.5", "jane"),
            fail(1, "203.0.113.5", "jane")
        ])
        .findings
        .is_empty());
    }

    #[test]
    fn otp_abuse_needs_many_in_a_short_time() {
        let otp = |n: u32, gap: u32, name: &str, status: i64, ip: &str| {
            with(
                line(
                    n * gap,
                    "POST",
                    &format!("/Auth/Account/{name}"),
                    status,
                    Some(ip),
                ),
                "\"RequestBody\":\"{\\\"email\\\":\\\"jane@example.com\\\"}\"",
            )
        };
        let sent: Vec<String> = (0..12)
            .map(|n| otp(n, 30, "ResendOtpSms", 200, "203.0.113.5"))
            .collect();
        let found = inv(&sent);
        let reported = titles(&found)
            .iter()
            .filter(|t| **t == "Many OTP requests")
            .count();
        assert_eq!(
            (reported, found.sources.len()),
            (1, 1),
            "the account is not reported again"
        );
        assert!(found.sources[0].suspicious());

        let guesses: Vec<String> = (0..7)
            .map(|n| otp(n, 60, "LoginVerifyOtp", 500, &format!("203.0.113.{n}")))
            .collect();
        assert_eq!(titles(&inv(&guesses)), vec!["OTP guessing"]);

        let slow: Vec<String> = (0..12)
            .map(|n| otp(n, 1000, "ResendOtpSms", 200, "203.0.113.5"))
            .collect();
        let missing: Vec<String> = (0..12)
            .map(|n| otp(n, 90, "SendTestOtp", 404, "203.0.113.5"))
            .collect();
        let mistyped: Vec<String> = (0..2)
            .map(|n| otp(n, 30, "LoginVerifyOtp", 500, "203.0.113.5"))
            .collect();
        for lines in [slow, missing, mistyped] {
            assert!(
                inv(&lines)
                    .findings
                    .iter()
                    .all(|f| !f.title.contains("OTP")),
                "{:?}",
                titles(&inv(&lines))
            );
        }
    }

    #[test]
    fn security_events_become_findings_and_unknown_ones_stay_weak() {
        let event = |n: u32, kind: &str| {
            with(
                line(
                    n * 60,
                    "GET",
                    &format!("/Api/Clients{n}"),
                    0,
                    Some("203.0.113.5"),
                ),
                &format!("\"Collection\":\"security_events\",\"Operation\":\"{kind}\""),
            )
        };
        let few = inv(&[
            event(0, "authentication.failed"),
            event(1, "account.locked"),
            event(2, "authorization.permit"),
        ]);
        assert_eq!(few.findings.len(), 2);
        assert!(few.sources.iter().all(|s| !s.suspicious()));
        assert_eq!(few.reviewed(&Marks::default()).weak.len(), 2);

        let many: Vec<String> = (0..12).map(|n| event(n, "authentication.failed")).collect();
        let found = inv(&many);
        assert!(found.sources[0].suspicious());
        let incident = found.reviewed(&Marks::default());
        assert!(incident.steps.is_empty() && incident.last_ms > incident.first_ms);
        let unknown: Vec<String> = (0..60).map(|n| event(n, "account.locked")).collect();
        assert!(inv(&unknown).sources.iter().all(|s| !s.suspicious()));
    }

    /// The made-up attack, checked with one changed rule.
    fn with_rule(
        rule: Rule,
        change: impl Fn(&mut crate::attack_rules::RuleSettings),
    ) -> Investigation {
        let mut rules = AttackRules::default();
        let mut settings = rules.get(rule);
        change(&mut settings);
        rules.set(rule, settings);
        analyze_with(&attack_log(Some("203.0.113.5")), None, &rules)
    }

    #[test]
    fn a_rule_that_is_off_finds_nothing_and_leaves_the_map() {
        let found = with_rule(Rule::Injection, |s| s.enabled = false);
        assert!(!titles(&found).contains(&"Query injection"));
        let incident = found.reviewed(&Marks::default());
        assert_eq!(incident.injection_ok, 0);
        let way_in = &found.calls[incident.way_in.unwrap()];
        assert_ne!(way_in.route, "/Api/Auth/UsersByEmail");
        for info in crate::attack_rules::RULES {
            let found = with_rule(info.rule, |s| s.enabled = false);
            assert!(
                found.findings.iter().all(|f| f.rule != info.rule),
                "{} is off",
                info.name
            );
        }
    }

    #[test]
    fn skipped_paths_only_count_for_that_rule() {
        let found = with_rule(Rule::Burst, |s| s.skip = vec!["*/Crm/GetAccounts".into()]);
        assert!(!titles(&found).contains(&"Burst of rejected calls"));
        assert!(titles(&found).contains(&"Rejected, then allowed"));
        let other = with_rule(Rule::Burst, |s| s.skip = vec!["*/Somewhere/Else".into()]);
        assert!(titles(&other).contains(&"Burst of rejected calls"));
    }

    #[test]
    fn own_rules_find_what_the_user_describes() {
        use crate::attack_rules::OwnRule;
        let found = |own: OwnRule, ip: Option<&str>| {
            let mut rules = AttackRules::default();
            rules.own.push(OwnRule {
                id: 7,
                name: "My rule".into(),
                ..own
            });
            let lines: Vec<String> = (0..12)
                .map(|n| {
                    line(
                        n * 60,
                        "GET",
                        &format!("/shop/Export{n}?format=Full"),
                        200,
                        ip,
                    )
                })
                .collect();
            let entries = parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries;
            let inv = analyze_with(&entries, None, &rules);
            let all = inv
                .findings
                .iter()
                .map(|f| (f.rule, f.calls.len()))
                .collect::<Vec<_>>();
            let flagged = inv.sources.iter().any(Source::suspicious);
            (all, flagged)
        };
        let ip = Some("203.0.113.5");
        let paths = || OwnRule {
            paths: vec!["/shop/export*".into()],
            ..Default::default()
        };
        let own = |n: usize| vec![(RuleId::Own(7), n)];
        assert_eq!(found(paths(), ip), (own(12), true));
        assert_eq!(
            found(OwnRule::default(), ip),
            (vec![], false),
            "no condition"
        );
        assert_eq!(
            found(
                OwnRule {
                    points: 10,
                    ..paths()
                },
                ip
            ),
            (own(12), false)
        );
        assert_eq!(
            found(
                OwnRule {
                    enabled: false,
                    ..paths()
                },
                ip
            )
            .0,
            vec![]
        );
        assert_eq!(
            found(
                OwnRule {
                    statuses: vec!["4xx".into()],
                    ..paths()
                },
                ip
            )
            .0,
            vec![]
        );
        assert_eq!(
            found(
                OwnRule {
                    statuses: vec!["2xx".into()],
                    ..paths()
                },
                ip
            )
            .0,
            own(12)
        );
        assert_eq!(
            found(
                OwnRule {
                    methods: vec!["POST".into()],
                    ..paths()
                },
                ip
            )
            .0,
            vec![]
        );
        assert_eq!(
            found(
                OwnRule {
                    text: vec!["format=full".into()],
                    ..paths()
                },
                ip
            )
            .0,
            own(12)
        );
        assert_eq!(
            found(
                OwnRule {
                    text: vec!["secret".into()],
                    ..paths()
                },
                ip
            )
            .0,
            vec![]
        );
        assert_eq!(
            found(
                OwnRule {
                    skip: vec!["*Export1*".into()],
                    ..paths()
                },
                ip
            )
            .0,
            own(9)
        );

        let many = |at_least, window| OwnRule {
            at_least,
            window,
            ..paths()
        };
        assert_eq!(found(many(6, 5), ip).0, own(12));
        assert_eq!(found(many(7, 5), ip).0, vec![]);
        assert_eq!(found(many(4, 60), None).0, own(12));
        assert_eq!(
            found(many(5, 60), None).0,
            vec![],
            "unknown callers need three times as many"
        );
    }

    /// Changes by signed-in users, each from its own address.
    fn by_users(calls: &[(&str, &str)], admins: &[&str]) -> Investigation {
        let lines: Vec<String> = calls
            .iter()
            .enumerate()
            .map(|(n, (user, path))| {
                let user = match *user {
                    "" => String::new(),
                    user => format!(",\"UserId\":\"{user}\""),
                };
                line(
                    n as u32 * 60,
                    "POST",
                    path,
                    200,
                    Some(&format!("203.0.113.{n}")),
                )
                .replacen("\"Elapsed\":5.0", &format!("\"Elapsed\":5.0{user}"), 1)
            })
            .collect();
        let mut rules = AttackRules::default();
        rules.admins = admins.iter().map(|a| a.to_string()).collect();
        let entries = parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries;
        analyze_with(&entries, None, &rules)
    }

    #[test]
    fn the_work_of_a_known_admin_is_not_flagged_but_a_role_change_is_asked_about() {
        let work = [
            ("Boss", "/Api/Admin/EditUser?userId=u-1"),
            ("Boss", "/Api/Admin/ResetPasswordTemp?userId=u-1"),
            ("Boss", "/Api/Admin/AddUserRoles?userId=u-1"),
        ];
        let found = by_users(&work, &["boss"]);
        assert_eq!(titles(&found), vec!["Roles changed"]);
        assert_eq!(found.role_changes.len(), 1);
        assert!(found.sources.iter().all(|s| !s.suspicious()));
        assert_eq!(
            found.done_by(&found.findings[0], false).as_deref(),
            Some("Done by boss (known admin).")
        );
        // Without the list the same work counts.
        assert_eq!(by_users(&work, &[]).findings.len(), 3);
    }

    #[test]
    fn someone_else_using_an_admin_function_is_flagged() {
        let found = by_users(
            &[
                ("boss", "/Api/Admin/EditUser?userId=u-1"),
                ("jane@example.com", "/Api/Admin/EditUser?userId=u-2"),
                ("jane@example.com", "/Api/Admin/getWebsiteFaqByCategory"),
                ("", "/Api/Admin/EditUser?userId=u-3"),
            ],
            &["boss"],
        );
        let flagged: Vec<_> = found.sources.iter().filter(|s| s.suspicious()).collect();
        assert_eq!(flagged.len(), 1);
        let finding = found
            .findings
            .iter()
            .find(|f| f.rule == Rule::AdminWork)
            .unwrap();
        assert_eq!((finding.calls.len(), &finding.source), (1, &flagged[0].key));
        assert!(
            !finding.detail.contains("jane"),
            "a user can be an email address"
        );
        let by = found.done_by(finding, true).unwrap();
        assert!(by.starts_with("Done by j***@example.com"), "{by}");
    }

    #[test]
    fn every_role_change_needs_its_own_answer() {
        let found = by_users(
            &[
                ("boss", "/Api/Admin/AddUserRoles?userId=u-1"),
                ("", "/Api/Admin/AddUserRoles?userId=u-2"),
            ],
            &["boss"],
        );
        let mut marks = Marks::default();
        assert_eq!(found.open_role_changes(&marks), 2);
        let key = |n: usize| role_key(&found.calls[found.role_changes[n]]);
        marks.set_verdict(&key(0), Some(Verdict::Legitimate));
        assert_eq!(found.open_role_changes(&marks), 1);
        assert_eq!(marks.verdict(&key(1)), None);

        // One that is OK also leaves an incident it was part of.
        let attack = analyze(&attack_log(Some("203.0.113.5")), None);
        let role = role_key(&attack.calls[attack.role_changes[0]]);
        marks.set_verdict(&role, Some(Verdict::Legitimate));
        let after = attack.reviewed(&marks);
        assert!(after.findings.iter().all(|f| f.rule != Rule::RoleChange));
        assert!(after.steps.iter().all(|s| s.1 != Stage::Changed));
    }

    #[test]
    fn limits_and_points_decide_what_is_flagged() {
        assert!(titles(&with_rule(Rule::Burst, |s| s.at_least = 20))
            .contains(&"Burst of rejected calls"));
        assert!(!titles(&with_rule(Rule::Burst, |s| s.at_least = 21))
            .contains(&"Burst of rejected calls"));

        let lines = [line(
            1,
            "GET",
            "/Api/Find?q=x'+or+1=1--",
            500,
            Some("203.0.113.5"),
        )];
        let entries = parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries;
        let flagged = |points: u32, flag_at: u32| {
            let mut rules = AttackRules::default();
            rules.flag_at = flag_at;
            let mut settings = rules.get(Rule::Injection);
            settings.points = points;
            rules.set(Rule::Injection, settings);
            let found = analyze_with(&entries, None, &rules);
            !found.reviewed(&Marks::default()).sources.is_empty()
        };
        assert!(flagged(40, 40));
        assert!(!flagged(30, 40));
        assert!(!flagged(40, 50));
        assert!(flagged(30, 30));
    }

    #[test]
    fn empty_logs_are_fine() {
        let inv = analyze(&[], None);
        assert_eq!(inv.incident(|_| true), Incident::default());
    }

    /// Checks a real incident without storing any of its data here. Prints masked totals.
    /// Set `INCIDENT_LOGS` to files split by `;`, and optionally `INCIDENT_CLOUDFLARE`.
    #[test]
    #[ignore = "needs real incident files"]
    fn real_incident_totals() {
        let logs = std::env::var("INCIDENT_LOGS").expect("INCIDENT_LOGS");
        let paths: Vec<_> = logs.split(';').map(Into::into).collect();
        let loaded = crate::load::load_paths(&paths);
        let edge = std::env::var("INCIDENT_CLOUDFLARE")
            .ok()
            .map(|p| crate::cloudflare::load_export(Path::new(&p)).expect("export"));
        println!(
            "events {} | copies {}",
            loaded.entries.len(),
            loaded.duplicates
        );
        let started = std::time::Instant::now();
        let inv = analyze(&loaded.entries, edge.as_ref());
        println!(
            "calls {} | {:?} | {:?}",
            inv.calls.len(),
            inv.matched,
            started.elapsed()
        );
        let clock = |ms: i64| {
            chrono::DateTime::from_timestamp_millis(ms + 2 * 3_600_000)
                .unwrap()
                .format("%d %H:%M")
                .to_string()
        };
        println!(
            "role changes {} | with a user {}",
            inv.role_changes.len(),
            inv.role_changes
                .iter()
                .filter(|&&i| inv.calls[i].actor().is_some())
                .count()
        );
        println!(
            "sources with findings {} | suspicious {}",
            inv.sources.len(),
            inv.sources.iter().filter(|s| s.suspicious()).count()
        );
        for (n, s) in inv.sources.iter().take(25).enumerate() {
            let titles: Vec<_> = inv
                .findings
                .iter()
                .filter(|f| f.source == s.key)
                .map(|f| f.title.as_str())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let kind = if s.identified { "address" } else { "unknown" };
            println!(
                "#{n} {kind} score {} calls {} {}-{} {titles:?} {:?}",
                s.score,
                s.calls.len(),
                clock(s.first_ms),
                clock(s.last_ms),
                s.notes
            );
        }
        let incident = inv.incident(Source::suspicious);
        for f in incident
            .findings
            .iter()
            .filter(|f| {
                f.source == ACROSS_SOURCES
                    || f.title == "Query injection"
                    || f.title == "Failed authentication"
            })
            .take(14)
        {
            println!("[{}] {} {}", clock(f.first_ms), f.title, f.detail);
        }
        let emails: Vec<usize> = (0..inv.calls.len())
            .filter(|&i| {
                inv.calls[i].attack == Some(INJECTION)
                    && inv.calls[i].route_key.contains("usersbyemail")
            })
            .collect();
        println!(
            "UsersByEMail injection {} | {}",
            emails.len(),
            outcomes(&inv.calls, &emails)
        );
        for stage in [
            Stage::Probing,
            Stage::WayIn,
            Stage::Access,
            Stage::Changed,
            Stage::Data,
        ] {
            println!(
                "{} {}",
                stage.label(),
                incident.steps.iter().filter(|s| s.1 == stage).count()
            );
        }
        for impact in Impact::ALL {
            let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
            for a in incident.affected.iter().filter(|a| a.impact == impact) {
                *kinds.entry(a.record.kind.label()).or_default() += 1;
            }
            println!(
                "{} {} {kinds:?}",
                impact.label(),
                incident
                    .affected
                    .iter()
                    .filter(|a| a.impact == impact)
                    .count()
            );
        }
        println!(
            "way in {:?} | {}-{}",
            incident
                .way_in
                .map(|i| (inv.calls[i].route.clone(), clock(inv.calls[i].time_ms))),
            clock(incident.first_ms),
            clock(incident.last_ms)
        );
        println!(
            "addresses {} | their calls {}",
            incident.addresses.len(),
            incident
                .addresses
                .iter()
                .map(|a| a.calls.len())
                .sum::<usize>()
        );
        println!(
            "untargeted {} | injection ok {} | sample {:?}",
            incident.untargeted_changes,
            incident.injection_ok,
            incident.affected.first().map(|a| mask_record(&a.record))
        );
    }
}
