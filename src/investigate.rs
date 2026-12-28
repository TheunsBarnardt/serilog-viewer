//! Finds likely attack activity in the loaded calls, and works out the path taken and
//! which records were changed or exposed. Every result keeps the calls behind it.

use crate::cloudflare::{match_calls, EdgeExport, MatchStats};
use crate::evidence::{
    collect_calls, uses_odata, Call, Effect, IpLink, OtpStep, Record, RecordKind, SecurityKind,
    COMMAND, INJECTION, INTERNAL_URL,
};
use crate::marks::{Marks, Verdict};
use crate::model::LogEntry;
use crate::ui::format_count;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;
/// Sources at or above this score are shown as suspicious.
const SUSPICIOUS_SCORE: u32 = 40;
const BURST_CALLS: usize = 10;
const BURST_WINDOW: i64 = 5 * MINUTE;
/// Failed logins needed before an endpoint looks like someone trying to get in.
const AUTH_FAILS: usize = 10;
/// Calls with no known source are split into separate windows after this much quiet.
const WINDOW_GAP: i64 = 15 * MINUTE;
/// Failed logins can be spaced out, so they stay in one window across a longer quiet gap.
const AUTH_GAP: i64 = 90 * MINUTE;
/// Longest gap between the last rejection and the first success that still counts as linked.
const ALLOWED_WITHIN: i64 = 12 * 60 * MINUTE;
const HOUR: i64 = 60 * MINUTE;
const OTP_WINDOW: i64 = 15 * MINUTE;
/// OTP requests, or wrong OTPs, from one source or for one account within [`OTP_WINDOW`].
const OTP_BY_SOURCE: usize = 10;
const OTP_BY_ACCOUNT: usize = 6;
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
    /// Context that is not a finding, such as when the address was first seen.
    pub notes: Vec<String>,
    pub calls: Vec<usize>,
    pub first_ms: i64,
    pub last_ms: i64,
}

impl Source {
    pub fn suspicious(&self) -> bool {
        self.score >= SUSPICIOUS_SCORE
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
    pub calls: Vec<Call>,
    /// Highest score first. Includes sources below the suspicious level that had a finding.
    pub sources: Vec<Source>,
    pub findings: Vec<Finding>,
    pub matched: Option<MatchStats>,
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
pub fn analyze(entries: &[LogEntry], edge: Option<&EdgeExport>) -> Investigation {
    let calls = collect_calls(entries);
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
    let mut out = Investigation::default();
    for (key, idx) in by_source {
        let mut found = detect(&calls, &idx, true, &history);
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
            found.score = found.score.saturating_sub(15);
        }
        out.first_allowed.extend(&found.first_allowed);
        out.push_source(key, label, true, idx, found, notes, &calls);
    }

    for (idx, found) in unknown_windows(&calls, &open, &history) {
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
    target_accounts(&calls, &mut out);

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

/// Whole days the source was active before `flagged_from`.
fn days_known(calls: &[Call], idx: &[usize], flagged_from: i64) -> Option<i64> {
    let days = (flagged_from - calls[*idx.first()?].time_ms) / DAY;
    (days >= 1).then_some(days)
}

impl Investigation {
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
            notes,
            first_ms: idx.first().map(|&i| calls[i].time_ms).unwrap_or(0),
            last_ms: idx.last().map(|&i| calls[i].time_ms).unwrap_or(0),
            calls: idx,
        });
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
            let mut across = Detected::default();
            find_allowed(&self.calls, &by_route, BURST_CALLS, &mut across);
            find_walks(&self.calls, &by_route, 25, 10 * MINUTE, &mut across);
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

        // Calls from an address marked as legitimate or ruled out.
        let cleared: HashSet<usize> = sources
            .iter()
            .flat_map(|s| s.calls.iter().copied())
            .filter(|&i| {
                self.calls[i]
                    .ip
                    .ip()
                    .is_some_and(|ip| exclude(&format!("ip:{ip}")))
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
    id: String,
    title: String,
    detail: String,
    severity: Severity,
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
    fn add(
        &mut self,
        calls: &[Call],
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
            id: id.into(),
            title: title.into(),
            detail,
            severity,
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
fn detect(calls: &[Call], idx: &[usize], identified: bool, history: &History) -> Detected {
    let mut out = Detected::default();

    let mut attacks: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for &i in idx {
        if let Some(reason) = calls[i].attack {
            attacks.entry(reason).or_default().push(i);
        }
    }
    for (reason, at) in attacks {
        let ok = at.iter().any(|&i| calls[i].ok());
        let (severity, score) = match reason {
            INJECTION if ok => (Severity::High, 60),
            COMMAND | INTERNAL_URL if ok => (Severity::High, 50),
            "Scanner path" => (Severity::Low, 25),
            _ => (Severity::Medium, 40),
        };
        let mut detail = format!(
            "{} on {}. {}",
            count(at.len(), "request"),
            routes(calls, &at),
            outcomes(calls, &at)
        );
        let odata = at.iter().filter(|&&i| uses_odata(&calls[i])).count();
        if odata > 0 {
            detail.push_str(&format!(
                " {} OData syntax, the filter language Dynamics uses.",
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
        out.add(calls, reason, reason, detail, severity, score, at);
    }
    let scanned: Vec<usize> = idx
        .iter()
        .copied()
        .filter(|&i| calls[i].scanner.is_some())
        .collect();
    if !scanned.is_empty() {
        let tools: BTreeSet<&str> = scanned.iter().filter_map(|&i| calls[i].scanner).collect();
        let detail = format!(
            "{} from {}. {} Your own security test can also look like this.",
            count(scanned.len(), "request"),
            tools.into_iter().collect::<Vec<_>>().join(", "),
            outcomes(calls, &scanned)
        );
        out.add(
            calls,
            "scanner-agent",
            "Attack tool",
            detail,
            Severity::Low,
            25,
            scanned,
        );
    }
    find_security_events(calls, idx, identified, &mut out);

    let by_route = group_by_route(calls, idx);

    // Bursts of rejected calls. For an unknown source, only within one endpoint.
    let rejected: Vec<Vec<usize>> = if identified {
        vec![idx
            .iter()
            .copied()
            .filter(|&i| calls[i].rejected())
            .collect()]
    } else {
        by_route
            .values()
            .map(|r| r.iter().copied().filter(|&i| calls[i].rejected()).collect())
            .collect()
    };
    let burst: Vec<usize> = rejected.iter().flat_map(|r| in_bursts(calls, r)).collect();
    if !burst.is_empty() {
        let detail = format!(
            "{} within {} minutes of each other, on {}. {}",
            count(burst.len(), "rejected call"),
            BURST_WINDOW / MINUTE,
            routes(calls, &burst),
            outcomes(calls, &burst)
        );
        out.add(
            calls,
            "burst",
            "Burst of rejected calls",
            detail,
            Severity::Medium,
            20,
            burst,
        );
    }

    find_failed_auth(calls, &by_route, &mut out);
    if identified {
        let covered: HashSet<usize> = out
            .findings
            .iter()
            .filter(|d| d.id.starts_with("failed-auth:"))
            .flat_map(|d| d.calls.iter().copied())
            .collect();
        find_slow_logins(calls, idx, &covered, &mut out);
        find_otp_abuse(calls, idx, OTP_BY_SOURCE, &mut out);
    }
    find_allowed(
        calls,
        &by_route,
        if identified { 5 } else { BURST_CALLS },
        &mut out,
    );
    if !out.first_allowed.is_empty() {
        out.score += 30;
    }

    let (distinct, window) = if identified {
        (15, 10 * MINUTE)
    } else {
        (25, 2 * MINUTE)
    };
    if find_walks(calls, &by_route, distinct, window, &mut out) {
        out.score += if identified { 35 } else { 15 };
    }

    // Changes to roles, logins and accounts.
    const CHANGES: [(Effect, &str); 4] = [
        (Effect::ChangeRole, "Roles changed"),
        (Effect::ChangeEmail, "Email or phone changed"),
        (Effect::ChangePassword, "Password reset"),
        (Effect::ChangeAccount, "User or account changed"),
    ];
    for (effect, title) in CHANGES {
        let at: Vec<usize> = idx
            .iter()
            .copied()
            .filter(|&i| calls[i].effect == effect && calls[i].ok())
            .collect();
        if at.is_empty() {
            continue;
        }
        let targets: HashSet<&Record> = at.iter().flat_map(|&i| &calls[i].records).collect();
        let many = targets.len() >= 3 || at.len() >= 5;
        let mut score = if effect == Effect::ChangeRole || many {
            25
        } else {
            10
        };
        let mut detail = format!(
            "{} on {}.",
            count(at.len(), "successful call"),
            routes(calls, &at)
        );
        if at.iter().any(|&i| history.is_new_route(&calls[i])) {
            detail.push_str(" Nobody used this in the loaded logs before that day.");
            score += 10;
        }
        let severity = if score >= 25 {
            Severity::High
        } else {
            Severity::Medium
        };
        out.add(
            calls,
            format!("change:{title}"),
            title,
            detail,
            severity,
            score,
            at,
        );
    }

    let with_token = |test: &dyn Fn(&crate::evidence::Token) -> bool| -> Vec<usize> {
        idx.iter()
            .copied()
            .filter(|&i| calls[i].token.as_ref().is_some_and(test))
            .collect()
    };
    let unsigned = with_token(&|t| t.unsigned);
    if !unsigned.is_empty() {
        let detail = format!(
            "{} with a token that has no signature. {}",
            count(unsigned.len(), "call"),
            outcomes(calls, &unsigned)
        );
        out.add(
            calls,
            "unsigned",
            "Unsigned token",
            detail,
            Severity::High,
            60,
            unsigned,
        );
    }
    if identified {
        let shared = with_token(&|t| {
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
            let (severity, score) = if most > 2 {
                (Severity::High, 25)
            } else {
                (Severity::Medium, 15)
            };
            out.add(
                calls,
                "shared-token",
                "Token used from several addresses",
                detail,
                severity,
                score,
                shared,
            );
        }
        let mut users: BTreeSet<&str> = BTreeSet::new();
        let tokens = with_token(&|t| t.user.is_some());
        users.extend(
            tokens
                .iter()
                .filter_map(|&i| calls[i].token.as_ref()?.user.as_deref()),
        );
        if users.len() >= 3 {
            let detail = format!(
                "Tokens for {} different users came from this one source. An office network can also look like this.",
                users.len()
            );
            out.add(
                calls,
                "many-users",
                "Tokens for many users",
                detail,
                Severity::Medium,
                15,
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
fn find_failed_auth(calls: &[Call], by_route: &BTreeMap<&str, Vec<usize>>, out: &mut Detected) {
    for (route, at) in by_route {
        let mut failed: Vec<usize> = at
            .iter()
            .copied()
            .filter(|&i| failed_login(&calls[i]))
            .collect();
        failed.sort_by_key(|&i| calls[i].time_ms);
        if failed.len() < AUTH_FAILS {
            continue;
        }
        for cluster in auth_clusters(calls, &failed) {
            if cluster.len() < AUTH_FAILS {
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
            // Mixed logs hide a password spray behind ordinary successes, so a raw count of 20
            // is not enough. Failures have to dominate, or the tokens themselves look sprayed.
            let unusual = cluster.len() >= ok.len()
                || tokens.len() >= AUTH_FAILS
                || users.len() >= 8
                || cluster.len() >= 30;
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
            let storm = cluster.len() >= 20 || tokens.len() >= AUTH_FAILS;
            let (severity, score) = if storm {
                (Severity::High, 50)
            } else {
                (Severity::Medium, 40)
            };
            out.add(
                calls,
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
fn find_security_events(calls: &[Call], idx: &[usize], identified: bool, out: &mut Detected) {
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for &i in idx {
        for name in &calls[i].security {
            by_name.entry(name).or_default().push(i);
        }
    }
    // Without a source these come from many callers, so more of them are normal.
    let scale = if identified { 1 } else { 3 };
    for (name, at) in by_name {
        let most = busiest(calls, &at, HOUR).len() / scale;
        let (title, severity, score) = match SecurityKind::of(name) {
            SecurityKind::Ordinary => continue,
            SecurityKind::Failed => {
                let (severity, score) = match most {
                    10.. => (Severity::Medium, 40),
                    5.. => (Severity::Medium, 20),
                    _ => (Severity::Low, 5),
                };
                ("Sign-in refused", severity, score)
            }
            SecurityKind::Denied if most >= 3 => ("Access denied", Severity::Medium, 20),
            SecurityKind::Denied => ("Access denied", Severity::Low, 5),
            // Expired sessions cause these all day.
            SecurityKind::Challenge if most < 10 => continue,
            SecurityKind::Challenge => ("Many requests without a sign-in", Severity::Low, 10),
            SecurityKind::Unknown => ("Other security event", Severity::Low, 0),
        };
        let detail = format!(
            "{} of type {name}, on {}.",
            count(at.len(), "security event"),
            routes(calls, &at)
        );
        out.add(
            calls,
            format!("security:{name}"),
            title,
            detail,
            severity,
            score,
            at,
        );
    }
}

/// Failed logins spread over a day, too far apart for [`find_failed_auth`].
fn find_slow_logins(calls: &[Call], idx: &[usize], covered: &HashSet<usize>, out: &mut Detected) {
    let failed: Vec<usize> = idx
        .iter()
        .copied()
        .filter(|&i| failed_login(&calls[i]) && !covered.contains(&i))
        .collect();
    let at = busiest(calls, &failed, DAY);
    if at.len() < AUTH_FAILS {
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
    let (severity, score) = if at.len() >= 20 {
        (Severity::High, 50)
    } else {
        (Severity::Medium, 40)
    };
    out.add(
        calls,
        format!("slow-login:{start}"),
        "Slow login attack",
        detail,
        severity,
        score,
        at,
    );
}

/// Many OTP requests, or many wrong OTPs, in a short time.
fn find_otp_abuse(calls: &[Call], idx: &[usize], needed: usize, out: &mut Detected) {
    for (step, id, title, noun) in [
        (
            OtpStep::Send,
            "otp-send",
            "Many OTP requests",
            "OTP request",
        ),
        (OtpStep::Check, "otp-check", "OTP guessing", "rejected OTP"),
    ] {
        let at: Vec<usize> = idx
            .iter()
            .copied()
            .filter(|&i| {
                let call = &calls[i];
                // 404 and 405 mean the endpoint does not exist, so no OTP was sent or checked.
                call.otp_step() == Some(step)
                    && !matches!(call.status, 0 | 404 | 405)
                    && (step == OtpStep::Send || call.status >= 400)
            })
            .collect();
        let at = busiest(calls, &at, OTP_WINDOW);
        if at.len() < needed {
            continue;
        }
        let start = calls[at[0]].time_ms;
        let detail = format!(
            "{} within {} minutes, on {}. {}",
            count(at.len(), noun),
            OTP_WINDOW / MINUTE,
            routes(calls, &at),
            outcomes(calls, &at)
        );
        let (severity, score) = if at.len() >= 2 * needed {
            (Severity::High, 50)
        } else {
            (Severity::Medium, 40)
        };
        out.add(
            calls,
            format!("{id}:{start}"),
            title,
            detail,
            severity,
            score,
            at,
        );
    }
}

/// Attacks on one account from changing or unknown addresses. They only show when the calls
/// are grouped by the account they are about.
fn target_accounts(calls: &[Call], out: &mut Investigation) {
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
            [
                "Failed authentication",
                "Slow login attack",
                "Many OTP requests",
                "OTP guessing",
            ]
            .contains(&f.title.as_str())
        })
        .flat_map(|f| f.calls.iter().copied())
        .collect();
    for ((kind, value), idx) in by_account {
        let mut found = Detected::default();
        find_slow_logins(calls, &idx, &HashSet::new(), &mut found);
        find_otp_abuse(calls, &idx, OTP_BY_ACCOUNT, &mut found);
        let mut dropped = 0;
        found.findings.retain(|d| {
            let known = d.calls.iter().all(|i| covered.contains(i));
            if known {
                dropped += if d.severity == Severity::High { 50 } else { 40 };
            }
            !known
        });
        found.score -= dropped;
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

/// Failed logins stay in one cluster while the gap between them is at most [`AUTH_GAP`].
fn auth_clusters(calls: &[Call], failed: &[usize]) -> Vec<Vec<usize>> {
    let mut clusters = Vec::new();
    let mut current = Vec::new();
    for &i in failed {
        if current
            .last()
            .is_some_and(|&prev: &usize| calls[i].time_ms - calls[prev].time_ms > AUTH_GAP)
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

/// Endpoints that were rejected again and again, then allowed.
fn find_allowed(
    calls: &[Call],
    by_route: &BTreeMap<&str, Vec<usize>>,
    needed: usize,
    out: &mut Detected,
) {
    for (route, at) in by_route {
        let failed = |c: &Call| c.denied() || (c.effect == Effect::Login && c.status == 400);
        let mut denied = Vec::new();
        let mut allowed = None;
        for &i in at {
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
        if gap > ALLOWED_WITHIN || calls[allowed].effect == Effect::Other {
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
            format!("allowed:{route}"),
            title,
            detail,
            Severity::High,
            0,
            evidence,
        );
    }
}

/// One endpoint called with many different IDs in a short time.
fn find_walks(
    calls: &[Call],
    by_route: &BTreeMap<&str, Vec<usize>>,
    distinct: usize,
    window: i64,
    out: &mut Detected,
) -> bool {
    let before = out.findings.len();
    for (route, at) in by_route {
        let mut by_kind: BTreeMap<RecordKind, Vec<(usize, &str)>> = BTreeMap::new();
        for &i in at {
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
) -> Vec<(Vec<usize>, Detected)> {
    let mut found = detect(calls, open, false, history);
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
    let mut windows: Vec<(i64, i64, bool)> = Vec::new();
    for &i in &flagged {
        let t = calls[i].time_ms;
        let auth = failed_login(&calls[i]);
        match windows.last_mut() {
            Some((_, end, last_auth))
                if t - *end
                    <= if auth && *last_auth {
                        AUTH_GAP
                    } else {
                        WINDOW_GAP
                    } =>
            {
                *end = t;
                *last_auth = auth;
            }
            _ => windows.push((t, t, auth)),
        }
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
            let mut found = detect(calls, &members, false, history);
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

/// Calls that have at least [`BURST_CALLS`] of the group around them within the burst window.
fn in_bursts(calls: &[Call], idx: &[usize]) -> Vec<usize> {
    let mut keep = BTreeSet::new();
    let mut from = 0;
    for to in 0..idx.len() {
        while calls[idx[to]].time_ms - calls[idx[from]].time_ms > BURST_WINDOW {
            from += 1;
        }
        if to - from + 1 >= BURST_CALLS {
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
fn routes(calls: &[Call], idx: &[usize]) -> String {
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
    use crate::evidence::mask_record;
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
