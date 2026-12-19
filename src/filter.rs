use crate::model::{LogEntry, LogLevel};
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveTime, TimeZone};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Default)]
pub struct EventColumnFilters {
    pub sast: String,
    pub ray_id: String,
    pub source_ip: String,
    pub method: String,
    pub path: String,
    pub edge: String,
    pub origin: String,
    pub query: String,
}

impl EventColumnFilters {
    pub fn is_empty(&self) -> bool {
        self.sast.trim().is_empty()
            && self.ray_id.trim().is_empty()
            && self.source_ip.trim().is_empty()
            && self.method.trim().is_empty()
            && self.path.trim().is_empty()
            && self.edge.trim().is_empty()
            && self.origin.trim().is_empty()
            && self.query.trim().is_empty()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LogFilters {
    pub levels: HashSet<String>,
    pub search: String,
    pub source_context: String,
    pub date_from: String,
    pub date_to: String,
    pub property_key: String,
    pub property_value: String,
    /// Per-column Events table filters (Excel-style).
    pub columns: EventColumnFilters,
}

impl Default for LogFilters {
    fn default() -> Self {
        let mut levels = HashSet::new();
        for level in LogLevel::all_known() {
            levels.insert(level.as_str().to_string());
        }
        Self {
            levels,
            search: String::new(),
            source_context: String::new(),
            date_from: String::new(),
            date_to: String::new(),
            property_key: String::new(),
            property_value: String::new(),
            columns: EventColumnFilters::default(),
        }
    }
}

impl LogFilters {
    /// True when every entry would match — skip per-row work.
    pub fn is_passthrough(&self) -> bool {
        let all_levels = self.levels.is_empty()
            || self.levels.len() >= LogLevel::all_known().len();
        all_levels
            && self.search.trim().is_empty()
            && self.source_context.trim().is_empty()
            && self.date_from.trim().is_empty()
            && self.date_to.trim().is_empty()
            && self.property_key.trim().is_empty()
            && self.columns.is_empty()
    }

    /// Drill-down from Summary: only the given level(s).
    pub fn for_levels(levels: &[&str]) -> Self {
        let mut f = Self::default();
        f.levels.clear();
        for level in levels {
            f.levels.insert((*level).to_string());
        }
        f
    }

    pub fn for_level(level: &str) -> Self {
        Self::for_levels(&[level])
    }

    pub fn for_path(path: &str) -> Self {
        let mut f = Self::default();
        f.columns.path = path.to_string();
        f
    }

    /// Analytics drill-down: `METHOD /path` or bare `/path`.
    pub fn for_endpoint(key: &str) -> Self {
        let mut f = Self::default();
        let key = key.trim();
        let (method, path) = split_endpoint_key(key);
        if let Some(method) = method {
            f.columns.method = method.to_string();
        }
        if !path.is_empty() {
            f.columns.path = path.to_string();
        } else if !key.is_empty() {
            f.columns.path = key.to_string();
        }
        f
    }

    pub fn for_search(query: &str) -> Self {
        let mut f = Self::default();
        f.search = query.to_string();
        f
    }

    pub fn for_source_context(ctx: &str) -> Self {
        let mut f = Self::default();
        f.source_context = ctx.to_string();
        f
    }

    /// Short label for the Events “active filter” chip (None = only default levels).
    pub fn drill_summary(&self) -> Option<String> {
        let mut parts = Vec::new();
        let all_levels = self.levels.is_empty()
            || self.levels.len() >= LogLevel::all_known().len();
        if !all_levels {
            let mut lv: Vec<_> = self.levels.iter().cloned().collect();
            lv.sort();
            parts.push(format!("Level: {}", lv.join(", ")));
        }
        if !self.search.trim().is_empty() {
            parts.push(format!("Search: {}", self.search.trim()));
        }
        if !self.source_context.trim().is_empty() {
            parts.push(format!("SourceContext: {}", self.source_context.trim()));
        }
        if !self.columns.method.trim().is_empty() {
            parts.push(format!("Method: {}", self.columns.method.trim()));
        }
        if !self.columns.path.trim().is_empty() {
            parts.push(format!("Path: {}", self.columns.path.trim()));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" · "))
        }
    }

    #[cfg(test)]
    pub fn matches(&self, entry: &LogEntry) -> bool {
        PreparedFilters::from(self).matches(entry)
    }
}

/// Precomputed needle/bounds so we don't re-lowercase or re-parse per row.
struct PreparedFilters<'a> {
    levels: Option<&'a HashSet<String>>,
    search: Option<SearchPattern>,
    source_context: Option<String>,
    date_from: Option<DateTime<FixedOffset>>,
    date_to: Option<DateTime<FixedOffset>>,
    property_key: Option<&'a str>,
    property_value: Option<SearchPattern>,
    col_sast: Option<SearchPattern>,
    col_ray_id: Option<SearchPattern>,
    col_source_ip: Option<SearchPattern>,
    col_method: Option<SearchPattern>,
    col_path: Option<SearchPattern>,
    col_edge: Option<SearchPattern>,
    col_origin: Option<SearchPattern>,
    col_query: Option<SearchPattern>,
}

impl<'a> PreparedFilters<'a> {
    fn from(filters: &'a LogFilters) -> Self {
        let levels = if filters.levels.is_empty()
            || filters.levels.len() >= LogLevel::all_known().len()
        {
            None
        } else {
            Some(&filters.levels)
        };

        let search = SearchPattern::parse(&filters.search);

        let source_context = {
            let c = filters.source_context.trim();
            if c.is_empty() {
                None
            } else {
                Some(c.to_lowercase())
            }
        };

        let property_key = {
            let k = filters.property_key.trim();
            if k.is_empty() {
                None
            } else {
                Some(k)
            }
        };

        let property_value = property_key.and_then(|_| SearchPattern::parse(&filters.property_value));
        let cols = &filters.columns;

        Self {
            levels,
            search,
            source_context,
            date_from: parse_day_bound(&filters.date_from, false),
            date_to: parse_day_bound(&filters.date_to, true),
            property_key,
            property_value,
            col_sast: SearchPattern::parse(&cols.sast),
            col_ray_id: SearchPattern::parse(&cols.ray_id),
            col_source_ip: SearchPattern::parse(&cols.source_ip),
            col_method: SearchPattern::parse(&cols.method),
            col_path: SearchPattern::parse(&cols.path),
            col_edge: SearchPattern::parse(&cols.edge),
            col_origin: SearchPattern::parse(&cols.origin),
            col_query: SearchPattern::parse(&cols.query),
        }
    }

    fn matches(&self, entry: &LogEntry) -> bool {
        if let Some(levels) = self.levels {
            if !levels.contains(entry.level.as_str()) {
                return false;
            }
        }

        if let Some(ref want_ctx) = self.source_context {
            let ctx = entry.source_context().unwrap_or("");
            // Dashboard "Top SourceContext" uses "(none)" for missing values.
            if want_ctx == "(none)" {
                if !ctx.trim().is_empty() {
                    return false;
                }
            } else if !contains_ignore_case(ctx, want_ctx) {
                return false;
            }
        }

        if let Some(ref pattern) = self.search {
            if !matches_message_or_detail(entry, pattern) {
                return false;
            }
        }

        if let Some(from) = self.date_from {
            match entry.timestamp {
                Some(ts) if ts < from => return false,
                None => return false,
                _ => {}
            }
        }

        if let Some(to) = self.date_to {
            match entry.timestamp {
                Some(ts) if ts > to => return false,
                None => return false,
                _ => {}
            }
        }

        if let Some(key) = self.property_key {
            match entry.properties.get(key) {
                None => return false,
                Some(val) => {
                    if let Some(ref want) = self.property_value {
                        let owned;
                        let text = match val {
                            serde_json::Value::String(s) => s.as_str(),
                            other => {
                                owned = other.to_string();
                                owned.as_str()
                            }
                        };
                        if !want.is_match(text) {
                            return false;
                        }
                    }
                }
            }
        }

        if !matches_column(self.col_sast.as_ref(), &entry.timestamp_sast_display()) {
            return false;
        }
        if !matches_column(self.col_ray_id.as_ref(), display_or_dash(entry.ray_id())) {
            return false;
        }
        if !matches_column(self.col_source_ip.as_ref(), display_or_dash(entry.source_ip())) {
            return false;
        }
        if !matches_column(
            self.col_method.as_ref(),
            display_or_dash(entry.request_method()),
        ) {
            return false;
        }
        if !matches_column(
            self.col_path.as_ref(),
            display_or_dash(entry.request_path_base()),
        ) {
            return false;
        }
        if !matches_column(
            self.col_edge.as_ref(),
            &status_display(entry.edge_status(), true),
        ) {
            return false;
        }
        if !matches_column(
            self.col_origin.as_ref(),
            &status_display(entry.origin_status(), false),
        ) {
            return false;
        }
        if !matches_column(
            self.col_query.as_ref(),
            entry.query_string().as_deref().unwrap_or(""),
        ) {
            return false;
        }

        true
    }
}

fn matches_column(pattern: Option<&SearchPattern>, value: &str) -> bool {
    match pattern {
        None => true,
        Some(p) => p.is_match(value),
    }
}

fn display_or_dash(value: Option<&str>) -> &str {
    value.filter(|s| !s.is_empty()).unwrap_or("—")
}

fn status_display(code: Option<i64>, dash_when_missing: bool) -> String {
    match code {
        Some(c) => c.to_string(),
        None if dash_when_missing => "—".to_string(),
        None => String::new(),
    }
}

/// Public helper for column / UI text filters (`*` / `?` wildcards, or plain contains).
pub fn matches_text(pattern: &str, haystack: &str) -> bool {
    SearchPattern::parse(pattern)
        .map(|p| p.is_match(haystack))
        .unwrap_or(true)
}

const HTTP_METHODS: &[&str] = &[
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT",
];

/// Split `"GET /api/x"` into method + path; bare paths keep method as `None`.
fn split_endpoint_key(key: &str) -> (Option<&str>, &str) {
    let Some((maybe_method, rest)) = key.split_once(' ') else {
        return (None, key);
    };
    if HTTP_METHODS.iter().any(|m| maybe_method.eq_ignore_ascii_case(m)) {
        (Some(maybe_method), rest.trim_start())
    } else {
        (None, key)
    }
}

/// Case-insensitive substring / wildcard match against message fields and raw event detail.
fn matches_message_or_detail(entry: &LogEntry, pattern: &SearchPattern) -> bool {
    if pattern.is_match(&entry.message) || pattern.is_match(&entry.message_template) {
        return true;
    }
    if let Some(ex) = entry.exception.as_deref() {
        if pattern.is_match(ex) {
            return true;
        }
    }
    if let Some(path) = entry.source_file.to_str() {
        if pattern.is_match(path) {
            return true;
        }
    }
    // Detail: full NDJSON event (properties, rendered fields, etc.)
    let detail = entry.raw.to_string();
    pattern.is_match(&detail)
}

/// Lowercased search pattern. Supports `*` (any run) and `?` (one char).
/// Plain text (no wildcards) is a substring contains match.
#[derive(Debug, Clone)]
struct SearchPattern {
    pattern: String,
    has_wildcards: bool,
}

impl SearchPattern {
    fn parse(raw: &str) -> Option<Self> {
        let mut pattern = raw.trim().to_lowercase();
        if pattern.is_empty() {
            return None;
        }
        // `*UsernameExist` (no trailing *) means "ends with" in glob terms and misses
        // JSON/detail hits. Treat a lone leading/trailing * as contains by padding.
        if pattern.contains('*') || pattern.contains('?') {
            if pattern.starts_with('*') && !pattern.ends_with('*') && !pattern.ends_with('?') {
                pattern.push('*');
            }
            if pattern.ends_with('*') && !pattern.starts_with('*') && !pattern.starts_with('?') {
                pattern.insert(0, '*');
            }
        }
        let has_wildcards = pattern.contains('*') || pattern.contains('?');
        Some(Self {
            pattern,
            has_wildcards,
        })
    }

    fn is_match(&self, haystack: &str) -> bool {
        if self.pattern.is_empty() {
            return true;
        }
        let hay = haystack.to_lowercase();
        if self.has_wildcards {
            glob_match(&hay, &self.pattern)
        } else {
            hay.contains(&self.pattern)
        }
    }
}

/// `needle_lower` must already be lowercased.
fn contains_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    haystack.to_lowercase().contains(needle_lower)
}

/// Glob match: `*` = any sequence, `?` = any single character. Both sides should be lowercased.
fn glob_match(text: &str, pattern: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn parse_day_bound(s: &str, end_of_day: bool) -> Option<DateTime<FixedOffset>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let date = NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()?;
    let time = if end_of_day {
        NaiveTime::from_hms_milli_opt(23, 59, 59, 999).unwrap()
    } else {
        NaiveTime::from_hms_opt(0, 0, 0).unwrap()
    };
    let naive = date.and_time(time);
    // Assume +02:00 to match sample logs; still comparable if offsets differ via absolute instant.
    FixedOffset::east_opt(2 * 3600)?
        .from_local_datetime(&naive)
        .single()
}

/// Returns indices into `entries` that match `filters` (no entry clones).
pub fn filter_indices(entries: &[LogEntry], filters: &LogFilters) -> Vec<usize> {
    if filters.is_passthrough() {
        return (0..entries.len()).collect();
    }
    let prepared = PreparedFilters::from(filters);
    entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| prepared.matches(e).then_some(i))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LogLevel;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn entry(id: usize, level: LogLevel, message: &str) -> LogEntry {
        LogEntry {
            id,
            timestamp: None,
            level,
            message_template: message.to_string(),
            message: message.to_string(),
            exception: None,
            properties: BTreeMap::new(),
            trace_id: None,
            span_id: None,
            source_file: PathBuf::from("t.json"),
            raw: json!({}),
        }
    }

    #[test]
    fn passthrough_returns_all_indices() {
        let entries = vec![
            entry(0, LogLevel::Information, "a"),
            entry(1, LogLevel::Error, "b"),
        ];
        let filters = LogFilters::default();
        assert!(filters.is_passthrough());
        assert_eq!(filter_indices(&entries, &filters), vec![0, 1]);
    }

    #[test]
    fn search_filters_without_cloning_entries() {
        let entries = vec![
            entry(0, LogLevel::Information, "health ok"),
            entry(1, LogLevel::Error, "timeout failed"),
        ];
        let mut filters = LogFilters::default();
        filters.search = "timeout".into();
        assert_eq!(filter_indices(&entries, &filters), vec![1]);
        assert!(filters.matches(&entries[1]));
        assert!(!filters.matches(&entries[0]));
    }

    #[test]
    fn wildcard_search_message() {
        let entries = vec![
            entry(0, LogLevel::Information, "User completed password change"),
            entry(1, LogLevel::Information, "Token refresh ok"),
        ];
        let mut filters = LogFilters::default();
        filters.search = "*password*change*".into();
        assert_eq!(filter_indices(&entries, &filters), vec![0]);
    }

    #[test]
    fn wildcard_search_in_detail_raw_json() {
        let mut e = entry(0, LogLevel::Information, "HTTP POST responded 200");
        e.raw = json!({
            "MessageTemplate": "HTTP {RequestMethod} {RequestPath} responded {StatusCode}",
            "Properties": {
                "RequestPath": "/WealthApi/Auth/ChangePassword",
                "Action": "password-change"
            }
        });
        let entries = vec![e, entry(1, LogLevel::Information, "unrelated")];
        let mut filters = LogFilters::default();
        filters.search = "*ChangePassword*".into();
        assert_eq!(filter_indices(&entries, &filters), vec![0]);

        filters.search = "*password?change*".into();
        assert_eq!(filter_indices(&entries, &filters), vec![0]);
    }

    #[test]
    fn glob_match_basics() {
        assert!(glob_match("password change", "*password*"));
        assert!(glob_match("password change", "password*change"));
        assert!(glob_match("password-change", "password?change"));
        assert!(!glob_match("token refresh", "*password*"));
        assert!(glob_match("abc", "a?c"));
        assert!(glob_match("abc", "*"));
    }

    #[test]
    fn leading_star_matches_contains_in_detail() {
        let mut e = entry(0, LogLevel::Information, "HTTP POST responded 200");
        e.raw = json!({
            "Properties": { "Code": "UsernameExist", "Message": "already taken" }
        });
        let entries = vec![e];
        let mut filters = LogFilters::default();
        // Same shape users type — without trailing * — must still hit mid-JSON text.
        filters.search = "*UsernameExist".into();
        assert_eq!(filter_indices(&entries, &filters), vec![0]);
    }

    #[test]
    fn column_filters_match_http_fields() {
        let mut a = entry(0, LogLevel::Information, "ok");
        a.properties.insert("RequestMethod".into(), json!("POST"));
        a.properties.insert(
            "RequestPath".into(),
            json!("/WealthOnlineApi/Auth/Account/Login?x=1"),
        );
        a.properties.insert("StatusCode".into(), json!(401));
        a.properties.insert("ClientIP".into(), json!("185.99.7.32"));
        a.properties.insert("RayId".into(), json!("a6b36e19b882b27a"));

        let mut b = entry(1, LogLevel::Information, "ok");
        b.properties.insert("RequestMethod".into(), json!("GET"));
        b.properties
            .insert("RequestPath".into(), json!("/Dynamics.Api/Client/GetById"));
        b.properties.insert("StatusCode".into(), json!(200));

        let entries = vec![a, b];
        let mut filters = LogFilters::default();
        filters.columns.method = "POST".into();
        assert_eq!(filter_indices(&entries, &filters), vec![0]);

        filters.columns.method.clear();
        filters.columns.path = "*Login*".into();
        assert_eq!(filter_indices(&entries, &filters), vec![0]);

        filters.columns.path.clear();
        filters.columns.edge = "200".into();
        assert_eq!(filter_indices(&entries, &filters), vec![1]);

        filters.columns.edge.clear();
        filters.columns.source_ip = "185.99*".into();
        assert_eq!(filter_indices(&entries, &filters), vec![0]);
    }

    #[test]
    fn for_endpoint_sets_method_and_path() {
        let f = LogFilters::for_endpoint("POST /WealthOnlineApi/Auth/Account/Login");
        assert_eq!(f.columns.method, "POST");
        assert_eq!(f.columns.path, "/WealthOnlineApi/Auth/Account/Login");

        let path_only = LogFilters::for_endpoint("/Dynamics.Api/Client/GetById");
        assert!(path_only.columns.method.is_empty());
        assert_eq!(path_only.columns.path, "/Dynamics.Api/Client/GetById");
    }
}
