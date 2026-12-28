//! Groups failed requests by their cause, and compares them with calls that worked.
//!
//! One failed request often writes several error events: the outer ones only say that
//! something went wrong, and one of them holds the real exception.

use crate::evidence::Call;
use crate::filter::EventSet;
use crate::model::{path_template, LogEntry};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

const HOUR: i64 = 3_600_000;
pub const HISTORY: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trend {
    Spiking,
    New,
    Ongoing,
    Quiet,
}

impl Trend {
    pub const ALL: [Trend; 4] = [Self::Spiking, Self::New, Self::Ongoing, Self::Quiet];

    pub fn label(self) -> &'static str {
        match self {
            Self::Spiking => "Spiking",
            Self::New => "New",
            Self::Ongoing => "Ongoing",
            Self::Quiet => "Stopped",
        }
    }

    pub fn css(self) -> &'static str {
        match self {
            Self::Spiking => "spiking",
            Self::New => "new",
            Self::Ongoing => "ongoing",
            Self::Quiet => "quiet",
        }
    }
}

/// Something that is more common in failed calls than in successful ones.
#[derive(Debug, Clone, PartialEq)]
pub enum Factor {
    Server(String),
    Missing(String),
    Empty(String),
    Value(String, String),
    Injected,
    /// Start of the hour, epoch milliseconds.
    Hour(i64),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Difference {
    pub factor: Factor,
    /// Share of failed calls, 0 to 1.
    pub failed: f64,
    pub worked: f64,
}

/// Failed and successful calls to the busiest endpoint of a group.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Comparison {
    pub failed: usize,
    pub worked: usize,
    pub differences: Vec<Difference>,
    /// Median duration in milliseconds, when failed calls are much slower or faster.
    pub duration: Option<(i64, i64)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ErrorCluster {
    pub fingerprint: String,
    pub exception_type: String,
    pub message: String,
    pub frame: String,
    /// Busiest first.
    pub endpoints: Vec<(String, usize)>,
    pub sql: bool,
    /// Failed requests, not log events.
    pub count: usize,
    pub events: usize,
    /// Different clients, accounts or users named in the failed requests.
    pub affected: usize,
    pub first_ms: i64,
    pub last_ms: i64,
    pub trend: Trend,
    /// Failed requests over the loaded period.
    pub history: [usize; HISTORY],
    /// When each failed request happened, oldest first.
    pub times: Vec<i64>,
    /// [`EventSet`] keys.
    pub requests: Arc<HashSet<String>>,
    pub sample_id: usize,
    pub comparison: Comparison,
}

impl ErrorCluster {
    pub fn endpoint(&self) -> &str {
        self.endpoints
            .first()
            .map(|(e, _)| e.as_str())
            .unwrap_or("")
    }
}

pub fn cluster_errors(entries: &[LogEntry], calls: &[Call]) -> Vec<ErrorCluster> {
    // One entry per failed request, in log order.
    let mut order: Vec<String> = Vec::new();
    let mut requests: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, entry) in entries.iter().enumerate() {
        if !matches!(entry.level.as_str(), "Error" | "Fatal") && entry.exception.is_none() {
            continue;
        }
        requests
            .entry(EventSet::key_of(entry))
            .or_insert_with_key(|key| {
                order.push(key.clone());
                Vec::new()
            })
            .push(i);
    }
    let by_request: HashMap<&str, &Call> = calls
        .iter()
        .filter_map(|c| Some((c.correlation.as_deref()?, c)))
        .collect();
    let time = |i: usize| entries[i].timestamp.map(|t| t.timestamp_millis());
    let start = (0..entries.len()).filter_map(time).min().unwrap_or(0);
    let end = (0..entries.len()).filter_map(time).max().unwrap_or(0);

    let mut groups: BTreeMap<String, Vec<(String, Cause)>> = BTreeMap::new();
    for key in order {
        let cause = find_cause(entries, &requests[&key]);
        groups
            .entry(cause.fingerprint())
            .or_default()
            .push((key, cause));
    }

    let mut out: Vec<ErrorCluster> = groups
        .into_iter()
        .map(|(fingerprint, members)| {
            let mut endpoints: HashMap<&str, usize> = HashMap::new();
            let mut affected = HashSet::new();
            let mut times: Vec<i64> = Vec::new();
            for (key, cause) in &members {
                *endpoints.entry(&cause.endpoint).or_default() += 1;
                times.extend(time(cause.event));
                affected.extend(by_request.get(key.as_str()).iter().flat_map(|c| &c.records));
            }
            let mut endpoints: Vec<(String, usize)> = endpoints
                .into_iter()
                .map(|(e, n)| (e.to_string(), n))
                .collect();
            endpoints.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            times.sort_unstable();
            let failed: Vec<&Call> = members
                .iter()
                .filter_map(|(key, _)| by_request.get(key.as_str()).copied())
                .collect();
            let mut history = [0; HISTORY];
            for t in &times {
                let slot = (t - start) * HISTORY as i64 / (end - start + 1).max(1);
                history[slot.clamp(0, HISTORY as i64 - 1) as usize] += 1;
            }
            let last = &members[members.len() - 1].1;
            ErrorCluster {
                fingerprint,
                exception_type: last.kind.clone(),
                message: last.message.clone(),
                frame: last.frame.clone().unwrap_or_default(),
                comparison: compare(calls, &failed, &endpoints),
                endpoints,
                sql: last.sql,
                count: members.len(),
                events: members.iter().map(|(key, _)| requests[key].len()).sum(),
                affected: affected.len(),
                first_ms: times.first().copied().unwrap_or(0),
                last_ms: times.last().copied().unwrap_or(0),
                trend: trend(&times, start, end),
                history,
                times,
                sample_id: last.event,
                requests: Arc::new(members.into_iter().map(|(key, _)| key).collect()),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then(b.affected.cmp(&a.affected))
            .then(b.last_ms.cmp(&a.last_ms))
    });
    out
}

/// Compare the most recent part of the loaded period with everything before it.
fn trend(times: &[i64], start: i64, end: i64) -> Trend {
    let span = end - start;
    let window = match span / HOUR {
        72.. => 24 * HOUR,
        3.. => HOUR,
        _ => span / 4,
    };
    let from = end - window;
    let recent = times.iter().filter(|t| **t >= from).count();
    let before = times.len() - recent;
    if recent == 0 {
        return Trend::Quiet;
    }
    if before == 0 {
        // Loading only a few minutes of logs would make everything look new.
        return if span >= 10 * 60_000 {
            Trend::New
        } else {
            Trend::Ongoing
        };
    }
    let earlier_windows = ((span - window) as f64 / window.max(1) as f64).max(1.0);
    let usual = before as f64 / earlier_windows;
    if recent >= 5 && recent as f64 >= usual * 3.0 {
        Trend::Spiking
    } else {
        Trend::Ongoing
    }
}

// ---- Finding the cause of one failed request ----

#[derive(Debug)]
struct Cause {
    event: usize,
    kind: String,
    message: String,
    frame: Option<String>,
    endpoint: String,
    sql: bool,
}

impl Cause {
    fn fingerprint(&self) -> String {
        // Without a place in the code, the endpoint is the best hint of a shared cause.
        let place = self.frame.as_deref().unwrap_or(&self.endpoint);
        format!("{} · {} · {place}", self.kind, self.message)
    }
}

fn find_cause(entries: &[LogEntry], events: &[usize]) -> Cause {
    let endpoint = events
        .iter()
        .find_map(|&i| entries[i].request_path_base())
        .map(path_template)
        .unwrap_or_else(|| "(no endpoint)".into());
    let mut best: Option<(u8, Cause)> = None;
    for &i in events {
        let entry = &entries[i];
        let texts = [
            entry.exception.as_deref(),
            reported_exception(&entry.message),
        ];
        for text in texts.into_iter().flatten() {
            let (kind, message) = split_exception(text);
            let frame = own_frame(text);
            let specific = !matches!(kind.as_str(), "System.Exception" | "Exception" | "");
            let rank = 1 + 2 * u8::from(specific) + u8::from(frame.is_some());
            if best.as_ref().is_none_or(|(r, _)| rank > *r) {
                let sql = is_sql(entry) || kind.contains("Sql");
                best = Some((
                    rank,
                    Cause {
                        event: i,
                        kind,
                        message,
                        frame,
                        endpoint: endpoint.clone(),
                        sql,
                    },
                ));
            }
        }
    }
    best.map(|(_, cause)| cause).unwrap_or_else(|| {
        let entry = &entries[events[0]];
        let kind = match entry.effective_status() {
            Some(status) => format!("HTTP {status}, no exception logged"),
            None => "No exception logged".into(),
        };
        let message = if entry.effective_status().is_some() {
            String::new()
        } else {
            clean_message(entry.message.lines().next().unwrap_or(""))
        };
        Cause {
            event: events[0],
            kind,
            message,
            frame: None,
            endpoint,
            sql: is_sql(entry),
        }
    })
}

/// Value after a `<b>Name</b>:` label, which is how the API formats its error reports.
pub fn report_field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let label = format!("<b>{name}</b>");
    let rest = &text[text.find(&label)? + label.len()..];
    let rest = rest.trim_start_matches([' ', ':']);
    let value = rest[..rest.find(['<', '\r', '\n']).unwrap_or(rest.len())].trim();
    (!value.is_empty()).then_some(value)
}

fn reported_exception(text: &str) -> Option<&str> {
    const LABEL: &str = "<b>Exception</b>";
    let rest = text[text.find(LABEL)? + LABEL.len()..].trim_start_matches([' ', ':', '\r', '\n']);
    (!rest.is_empty()).then_some(rest)
}

/// Exception type and cleaned message. An inner exception says more than its wrapper.
fn split_exception(text: &str) -> (String, String) {
    let inner = text
        .rfind("---> ")
        .map(|i| text[i + 5..].trim_start_matches(|c: char| c == '(' || c == ')'));
    let line = inner.unwrap_or(text).lines().next().unwrap_or("").trim();
    let line = &line[..line.find('<').filter(|i| *i > 0).unwrap_or(line.len())];
    let (kind, message) = line.split_once(':').unwrap_or((line, ""));
    // `SqlException (0x80131904)` carries a code that is the same for every SQL error.
    let kind = kind.split(" (").next().unwrap_or(kind).trim();
    (kind.to_string(), clean_message(message))
}

/// Words that announce a name from the code or database, as in `Parameter 'source'`.
const NAME_WORDS: &[&str] = &[
    "parameter",
    "property",
    "named",
    "type",
    "column",
    "table",
    "object",
    "procedure",
    "function",
    "method",
    "field",
    "constraint",
    "index",
    "service",
    "class",
    "member",
];

/// Remove values so the same problem gives the same text. Names stay, because they point at
/// the cause.
fn clean_message(message: &str) -> String {
    let mut out = String::new();
    let mut rest = message.trim();
    while let Some(open) = rest.find(['\'', '"']) {
        let quote = &rest[open..open + 1];
        let Some(len) = rest[open + 1..].find(quote) else {
            break;
        };
        let value = &rest[open + 1..open + 1 + len];
        let before = rest[..open]
            .split_whitespace()
            .last()
            .unwrap_or("")
            .to_ascii_lowercase();
        let name = !value.is_empty()
            && value.len() <= 80
            && NAME_WORDS.contains(&before.trim_start_matches('('))
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '`'));
        out.push_str(&rest[..open]);
        if name && !(value.contains('@') && !value.starts_with('@')) {
            out.push_str(&rest[open..open + len + 2]);
            rest = &rest[open + len + 2..];
        } else {
            // Values can hold quotes themselves, so cut to the last one.
            out.push('…');
            rest = &rest[rest.rfind(quote).unwrap_or(open + len + 1) + 1..];
        }
    }
    out.push_str(rest);
    let words: Vec<&str> = out
        .split_whitespace()
        .map(|w| match w {
            _ if w.contains('@') && w.contains('.') && !w.starts_with('@') => "…",
            _ if w.contains(['\'', '"']) => w,
            _ if w.chars().any(|c| c.is_ascii_digit()) => "#",
            _ => w,
        })
        .collect();
    let text = words.join(" ");
    // A message that was only a value says nothing once the value is gone.
    if text.chars().filter(|c| c.is_alphabetic()).count() < 3 {
        return String::new();
    }
    text.chars().take(220).collect()
}

const FRAMEWORK: &[&str] = &[
    "System.",
    "Microsoft.",
    "Newtonsoft.",
    "Serilog",
    "Dapper",
    "lambda_method",
    "Swashbuckle",
    "RabbitMQ.",
    "MongoDB.",
    "Polly.",
    "AutoMapper",
    "MediatR",
    "FluentValidation",
    "StackExchange.",
    "Hangfire",
    "Castle.",
    "Npgsql",
    "MySql",
    "Quartz",
    "Azure.",
    "Grpc.",
    "Interop.",
];

/// First stack frame in your own code. Shared base classes only wrap the call that failed,
/// so a later frame is used when there is one.
fn own_frame(text: &str) -> Option<String> {
    let frames: Vec<String> = text
        .split(['\n', '\r'])
        .flat_map(|l| l.split("<br>"))
        .filter_map(|l| l.trim().strip_prefix("at "))
        .filter(|f| !FRAMEWORK.iter().any(|p| f.starts_with(p)))
        .map(tidy_frame)
        .collect();
    let wrapper = |f: &String| {
        f.split('.')
            .rev()
            .nth(1)
            .is_some_and(|class| class.starts_with("Base"))
    };
    frames
        .iter()
        .find(|f| !wrapper(f))
        .or(frames.first())
        .cloned()
}

/// `Shop.Orders.<Load>d__5.MoveNext() in C:\\src\\Orders.cs:line 9` → `Shop.Orders.Load`
fn tidy_frame(frame: &str) -> String {
    let name = frame.split(['(', ' ']).next().unwrap_or(frame);
    let name = name.strip_suffix(".MoveNext").unwrap_or(name);
    if let (Some(a), Some(b)) = (name.rfind(".<"), name.rfind('>')) {
        if a + 2 < b {
            return format!("{}.{}", &name[..a], &name[a + 2..b]);
        }
    }
    name.split('[').next().unwrap_or(name).to_string()
}

fn is_sql(entry: &LogEntry) -> bool {
    let ex = entry.exception.as_deref().unwrap_or("");
    if ex.contains("SqlException") || ex.contains("SQL") {
        return true;
    }
    entry.properties.keys().any(|k| {
        let k = k.to_ascii_lowercase();
        k.contains("commandtext") || k.contains("sql")
    })
}

// ---- What is different ----

/// Shares must differ at least this much to be worth showing.
const NOTABLE: f64 = 0.25;
const ENOUGH: usize = 3;

fn compare(calls: &[Call], failed: &[&Call], endpoints: &[(String, usize)]) -> Comparison {
    let Some((endpoint, _)) = endpoints.first() else {
        return Comparison::default();
    };
    let route = endpoint.to_ascii_lowercase();
    let failed: Vec<&Call> = failed
        .iter()
        .copied()
        .filter(|c| c.route_key == route)
        .collect();
    let Some(method) = failed.first().map(|c| c.method.as_str()) else {
        return Comparison::default();
    };
    let worked: Vec<&Call> = calls
        .iter()
        .filter(|c| c.ok() && c.route_key == route && c.method == method)
        .collect();
    let mut out = Comparison {
        failed: failed.len(),
        worked: worked.len(),
        ..Default::default()
    };
    if failed.len() < ENOUGH || worked.len() < ENOUGH {
        return out;
    }

    let mut factors: Vec<Factor> = vec![Factor::Injected];
    let mut seen = HashSet::new();
    for call in &failed {
        if !call.server.is_empty() && seen.insert(format!("server {}", call.server)) {
            factors.push(Factor::Server(call.server.clone()));
        }
        let hour = call.time_ms - call.time_ms.rem_euclid(HOUR);
        if seen.insert(format!("hour {hour}")) {
            factors.push(Factor::Hour(hour));
        }
    }
    for call in failed.iter().chain(&worked) {
        for (name, value) in &call.params {
            let name = name.to_ascii_lowercase();
            if seen.insert(format!("name {name}")) {
                factors.push(Factor::Missing(name.clone()));
                factors.push(Factor::Empty(name.clone()));
            }
            // One-off values such as IDs never explain a group of failures.
            if call.attack.is_none()
                && !is_empty(value)
                && value.len() <= 60
                && seen.insert(format!("value {name}={value}"))
            {
                factors.push(Factor::Value(name, value.clone()));
            }
        }
    }
    let share = |list: &[&Call], factor: &Factor| {
        list.iter().filter(|c| has_factor(c, factor)).count() as f64 / list.len() as f64
    };
    let mut differences: Vec<Difference> = factors
        .into_iter()
        .map(|factor| {
            let (failed, worked) = (share(&failed, &factor), share(&worked, &factor));
            Difference {
                factor,
                failed,
                worked,
            }
        })
        .filter(|d| d.failed - d.worked >= NOTABLE)
        .collect();
    differences.sort_by(|a, b| (b.failed - b.worked).total_cmp(&(a.failed - a.worked)));
    differences.truncate(4);
    out.differences = differences;

    let median = |list: &[&Call]| {
        let mut ms: Vec<i64> = list.iter().map(|c| c.time_ms - c.start_ms).collect();
        ms.sort_unstable();
        ms[ms.len() / 2]
    };
    let (a, b) = (median(&failed), median(&worked));
    if (a - b).abs() >= 500 && a.max(b) >= 3 * a.min(b).max(1) {
        out.duration = Some((a, b));
    }
    out
}

fn is_empty(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "null" | "undefined"
    )
}

fn has_factor(call: &Call, factor: &Factor) -> bool {
    let param = |name: &str| {
        call.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    match factor {
        Factor::Server(server) => &call.server == server,
        Factor::Missing(name) => param(name).is_none(),
        Factor::Empty(name) => param(name).is_some_and(is_empty),
        Factor::Value(name, value) => param(name) == Some(value.as_str()),
        Factor::Injected => call.attack.is_some(),
        Factor::Hour(start) => (*start..start + HOUR).contains(&call.time_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::collect_calls;
    use crate::parse::parse_ndjson;
    use std::path::Path;

    fn event(minute: u32, request: &str, props: &str, message: &str, exception: &str) -> String {
        let exception = if exception.is_empty() {
            String::new()
        } else {
            format!(",\"Exception\":{}", serde_json::json!(exception))
        };
        format!(
            "{{\"Timestamp\":\"2026-01-05T{:02}:{:02}:00Z\",\"Level\":\"Error\",\"MessageTemplate\":{}{exception},\"Properties\":{{\"RequestId\":\"{request}\"{props}}}}}",
            minute / 60, minute % 60, serde_json::json!(message)
        )
    }

    fn http(minute: u32, request: &str, query: &str, status: i64, server: &str) -> String {
        event(minute, request, &format!(",\"RequestMethod\":\"GET\",\"RequestPath\":\"/Shop/Orders{query}\",\"StatusCode\":{status},\"MachineName\":\"{server}\""), "HTTP", "")
            .replace("\"Error\"", if status < 400 { "\"Information\"" } else { "\"Error\"" })
    }

    fn clusters(lines: &[String]) -> Vec<ErrorCluster> {
        let entries = parse_ndjson(&lines.join("\n"), Path::new("t.json"), 0).entries;
        cluster_errors(&entries, &collect_calls(&entries))
    }

    const GENERIC: &str = "System.Exception: Something went wrong.\r\n   at Shop.Api.BaseController`1.WebCall[T](Func`1 f)\r\n   at Shop.Api.OrdersController.List()";

    #[test]
    fn events_of_one_request_count_once_and_show_the_real_cause() {
        let report = "<b>Path</b>: /Shop/Orders<br>\r\n<b>Exception</b>: System.ArgumentNullException: Value cannot be null. (Parameter 'source')\r\n   at System.Linq.Enumerable.First()\r\n   at Shop.Data.Orders.Load(Int32 id) in C:\\src\\Orders.cs:line 9";
        let mut lines = Vec::new();
        for n in 0..3 {
            let id = format!("r{n}");
            lines.push(event(n, &id, "", report, ""));
            lines.push(event(n, &id, "", "Unhandled", GENERIC));
            lines.push(http(n, &id, "", 500, "web1"));
        }
        let found = clusters(&lines);
        assert_eq!(found.len(), 1);
        let c = &found[0];
        assert_eq!((c.count, c.events), (3, 9));
        assert_eq!(c.exception_type, "System.ArgumentNullException");
        assert_eq!(c.message, "Value cannot be null. (Parameter 'source')");
        assert_eq!(c.frame, "Shop.Data.Orders.Load");
        assert_eq!(c.endpoint(), "/Shop/Orders");
        assert_eq!(c.requests.len(), 3);
    }

    #[test]
    fn base_class_wrappers_and_framework_frames_are_skipped() {
        assert_eq!(
            own_frame(GENERIC).as_deref(),
            Some("Shop.Api.OrdersController.List")
        );
        assert_eq!(own_frame("x\n at System.A.B()"), None);
        assert_eq!(
            tidy_frame("Shop.Orders.<Load>d__5.MoveNext() in C:\\a.cs:line 9"),
            "Shop.Orders.Load"
        );
        assert_eq!(
            tidy_frame("Shop.Orders.Load[T](Int32 id)"),
            "Shop.Orders.Load"
        );
    }

    #[test]
    fn messages_group_when_only_values_differ() {
        let same = [
            "Order 'A-17' was not found for jane@example.com after 3 tries",
            "Order 'B-9 x' was not found for joe@example.com after 12 tries",
        ];
        assert_eq!(clean_message(same[0]), clean_message(same[1]));
        assert_eq!(
            clean_message(same[0]),
            "Order … was not found for … after # tries"
        );
        assert_eq!(
            clean_message("at position 5 in 'x' or 'a'='a'"),
            clean_message("at position 19 in 'zz' or '1'='1'")
        );
        assert_ne!(
            clean_message("Parameter 'source'"),
            clean_message("Parameter 'userId'")
        );
        assert_eq!(clean_message("'jane@example.com'."), "");
    }

    #[test]
    fn inner_exception_is_the_cause() {
        let text = "System.AggregateException: One or more errors ---> Shop.StockException (0x80): Out of stock\n at Shop.Stock.Take()";
        assert_eq!(
            split_exception(text),
            ("Shop.StockException".into(), "Out of stock".into())
        );
    }

    #[test]
    fn finds_what_failed_calls_have_in_common() {
        let mut lines = Vec::new();
        for n in 0..10 {
            lines.push(http(
                n,
                &format!("ok{n}"),
                &format!("?customer={n}&page=1"),
                200,
                if n % 2 == 0 { "web1" } else { "web2" },
            ));
            lines.push(http(
                n + 20,
                &format!("bad{n}"),
                "?customer=&page=1",
                500,
                "web2",
            ));
        }
        let found = clusters(&lines);
        let c = &found[0].comparison;
        assert_eq!((c.failed, c.worked), (10, 10));
        assert_eq!(c.differences[0].factor, Factor::Empty("customer".into()));
        assert!(c
            .differences
            .iter()
            .any(|d| d.factor == Factor::Server("web2".into()) && d.worked == 0.5));
        assert!(!c
            .differences
            .iter()
            .any(|d| matches!(d.factor, Factor::Value(..))));
    }

    #[test]
    fn trends_compare_the_last_hour_with_before() {
        let end = 10 * HOUR;
        let at = |hours: &[f64]| {
            hours
                .iter()
                .map(|h| (h * HOUR as f64) as i64)
                .collect::<Vec<_>>()
        };
        assert_eq!(trend(&at(&[9.2, 9.8]), 0, end), Trend::New);
        assert_eq!(trend(&at(&[1.0, 2.0]), 0, end), Trend::Quiet);
        assert_eq!(trend(&at(&[1.0, 5.0, 9.5]), 0, end), Trend::Ongoing);
        assert_eq!(
            trend(&at(&[1.0, 9.1, 9.2, 9.3, 9.4, 9.5]), 0, end),
            Trend::Spiking
        );
        assert_eq!(trend(&at(&[0.01]), 0, HOUR / 60), Trend::Quiet);
    }

    #[test]
    fn failures_without_an_exception_group_by_endpoint() {
        let found = clusters(&[
            http(0, "a", "", 500, "web1"),
            http(1, "b", "?x=1", 500, "web1"),
        ]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].exception_type, "HTTP 500, no exception logged");
    }

    /// Prints group totals for real logs named in `INCIDENT_LOGS`. Messages are already cleaned.
    #[test]
    #[ignore = "needs real incident files"]
    fn real_error_groups() {
        let logs = std::env::var("INCIDENT_LOGS").expect("INCIDENT_LOGS");
        let paths: Vec<_> = logs.split(';').map(Into::into).collect();
        let entries = crate::load::load_paths(&paths).entries;
        let calls = collect_calls(&entries);
        let started = std::time::Instant::now();
        let found = cluster_errors(&entries, &calls);
        println!(
            "groups {} | requests {} | events {} | {:?}",
            found.len(),
            found.iter().map(|c| c.count).sum::<usize>(),
            found.iter().map(|c| c.events).sum::<usize>(),
            started.elapsed()
        );
        for c in found.iter().take(12) {
            let factors: Vec<String> = c
                .comparison
                .differences
                .iter()
                .map(|d| {
                    let name = match &d.factor {
                        Factor::Value(n, _) => format!("Value({n})"),
                        f => format!("{f:?}"),
                    };
                    format!("{name} {:.0}%/{:.0}%", d.failed * 100.0, d.worked * 100.0)
                })
                .collect();
            println!(
                "{} {:?} {} | {} | {} | {} endpoints | {}/{} {factors:?}",
                c.count,
                c.trend,
                c.exception_type,
                c.message.chars().take(70).collect::<String>(),
                c.frame,
                c.endpoints.len(),
                c.comparison.failed,
                c.comparison.worked
            );
        }
    }
}
