use chrono::{DateTime, FixedOffset};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Verbose,
    Debug,
    Information,
    Warning,
    Error,
    Fatal,
    Other(String),
}

impl LogLevel {
    pub fn parse(s: &str) -> Self {
        match s {
            "Verbose" | "Trace" => Self::Verbose,
            "Debug" => Self::Debug,
            "Information" | "Info" => Self::Information,
            "Warning" | "Warn" => Self::Warning,
            "Error" => Self::Error,
            "Fatal" | "Critical" => Self::Fatal,
            other => Self::Other(other.to_string()),
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Self::Verbose => 0,
            Self::Debug => 1,
            Self::Information => 2,
            Self::Warning => 3,
            Self::Error => 4,
            Self::Fatal => 5,
            Self::Other(_) => 6,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Verbose => "Verbose",
            Self::Debug => "Debug",
            Self::Information => "Information",
            Self::Warning => "Warning",
            Self::Error => "Error",
            Self::Fatal => "Fatal",
            Self::Other(s) => s.as_str(),
        }
    }

    pub fn css_class(&self) -> &'static str {
        match self {
            Self::Verbose => "verbose",
            Self::Debug => "debug",
            Self::Information => "information",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Fatal => "fatal",
            Self::Other(_) => "debug",
        }
    }

    pub fn all_known() -> &'static [LogLevel] {
        &[
            Self::Verbose,
            Self::Debug,
            Self::Information,
            Self::Warning,
            Self::Error,
            Self::Fatal,
        ]
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LogEntry {
    pub id: usize,
    pub timestamp: Option<DateTime<FixedOffset>>,
    pub timestamp_label: String,
    pub timestamp_sast_label: String,
    pub level: LogLevel,
    pub message_template: String,
    pub message: String,
    pub exception: Option<String>,
    pub properties: BTreeMap<String, Value>,
    /// OpenTelemetry / ASP.NET Core activity id (top-level Serilog field).
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub source_file: Arc<PathBuf>,
    /// Original NDJSON line. Detail/export pretty-print this on demand.
    pub raw_line: String,
    /// Lowercased search haystack built at parse time.
    pub search_blob: String,
}

impl LogEntry {
    pub fn source_context(&self) -> Option<&str> {
        self.properties
            .get("SourceContext")
            .and_then(|v| v.as_str())
    }

    pub fn collection_name(&self) -> Option<&str> {
        self.properties
            .get("Collection")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    }

    pub fn tenant_id(&self) -> Option<&str> {
        self.properties
            .get("TenantId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    }

    /// The signed-in user. Audit events name the same user `ActorId`.
    pub fn user_id(&self) -> Option<&str> {
        ["UserId", "ActorId"].iter().find_map(|k| {
            self.properties
                .get(*k)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        })
    }

    pub fn source_label(&self) -> String {
        if let Some(collection) = self.collection_name() {
            collection.to_string()
        } else {
            self.source_file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_else(|| self.source_file.to_str().unwrap_or(""))
                .to_string()
        }
    }

    pub fn timestamp_display(&self) -> String {
        self.timestamp_label.clone()
    }

    /// Timestamp without fractional seconds (Excel / SAST column style).
    #[allow(dead_code)]
    pub fn timestamp_sast_display(&self) -> String {
        self.timestamp_sast_label.clone()
    }

    pub fn source_path(&self) -> &Path {
        self.source_file.as_path()
    }

    pub fn raw_value(&self) -> Value {
        serde_json::from_str(&self.raw_line).unwrap_or(Value::Null)
    }

    pub fn raw_pretty(&self) -> String {
        match serde_json::from_str::<Value>(&self.raw_line) {
            Ok(value) => {
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| self.raw_line.clone())
            }
            Err(_) => self.raw_line.clone(),
        }
    }

    pub fn fill_cached_fields(&mut self) {
        self.timestamp_label = format_timestamp_display(self.timestamp.as_ref());
        self.timestamp_sast_label = format_timestamp_sast(self.timestamp.as_ref());
        self.search_blob = build_search_blob(self);
    }

    #[cfg(test)]
    pub fn test_entry(id: usize, level: LogLevel, message: &str) -> Self {
        let mut entry = Self {
            id,
            timestamp: None,
            timestamp_label: String::new(),
            timestamp_sast_label: String::new(),
            level,
            message_template: message.to_string(),
            message: message.to_string(),
            exception: None,
            properties: BTreeMap::new(),
            trace_id: None,
            span_id: None,
            source_file: Arc::new(PathBuf::from("t.json")),
            raw_line: "{}".into(),
            search_blob: String::new(),
        };
        entry.fill_cached_fields();
        entry
    }
}

pub fn format_timestamp_display(timestamp: Option<&DateTime<FixedOffset>>) -> String {
    match timestamp {
        Some(ts) => ts.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
        None => "—".to_string(),
    }
}

pub fn format_timestamp_sast(timestamp: Option<&DateTime<FixedOffset>>) -> String {
    match timestamp {
        Some(ts) => ts.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => "—".to_string(),
    }
}

fn build_search_blob(entry: &LogEntry) -> String {
    let mut blob = String::with_capacity(
        entry.message.len()
            + entry.message_template.len()
            + entry.exception.as_ref().map(|s| s.len()).unwrap_or(0)
            + 64,
    );
    push_lower(&mut blob, &entry.message);
    blob.push('\n');
    push_lower(&mut blob, &entry.message_template);
    if let Some(ex) = entry.exception.as_deref() {
        blob.push('\n');
        push_lower(&mut blob, ex);
    }
    if let Some(path) = entry.source_file.to_str() {
        blob.push('\n');
        push_lower(&mut blob, path);
    }
    for (key, value) in &entry.properties {
        blob.push('\n');
        push_lower(&mut blob, key);
        blob.push('=');
        match value {
            Value::String(s) => push_lower(&mut blob, s),
            other => push_lower(&mut blob, &other.to_string()),
        }
    }
    if let Some(trace) = entry.trace_id.as_deref() {
        blob.push('\n');
        push_lower(&mut blob, trace);
    }
    if let Some(span) = entry.span_id.as_deref() {
        blob.push('\n');
        push_lower(&mut blob, span);
    }
    blob
}

fn push_lower(out: &mut String, text: &str) {
    for ch in text.chars() {
        for lower in ch.to_lowercase() {
            out.push(lower);
        }
    }
}

impl LogEntry {
    pub fn elapsed_ms(&self) -> Option<f64> {
        prop_f64(&self.properties, "Elapsed")
            .or_else(|| prop_f64(&self.properties, "ElapsedMilliseconds"))
            .or_else(|| prop_f64(&self.properties, "ElapsedMs"))
    }

    pub fn request_path(&self) -> Option<&str> {
        prop_str(
            &self.properties,
            &["RequestPath", "Path", "ClientRequestPath", "Uri", "Url"],
        )
    }

    /// Request path with query string / fragment stripped.
    /// `/WealthApi/Auth/TokenAuthenticate?token=…` → `/WealthApi/Auth/TokenAuthenticate`
    pub fn request_path_base(&self) -> Option<&str> {
        self.request_path().map(strip_path_params)
    }

    pub fn request_method(&self) -> Option<&str> {
        prop_str(
            &self.properties,
            &[
                "RequestMethod",
                "Method",
                "ClientRequestMethod",
                "HttpMethod",
            ],
        )
    }

    pub fn status_code(&self) -> Option<i64> {
        prop_i64(&self.properties, &["StatusCode"])
    }

    /// StatusCode, then Edge/Origin when the origin status is missing.
    pub fn effective_status(&self) -> Option<i64> {
        self.status_code()
            .or_else(|| self.edge_status().filter(|_| self.status_code().is_none()))
            .or_else(|| {
                prop_i64(
                    &self.properties,
                    &["EdgeResponseStatus", "EdgeStatus", "Edge"],
                )
            })
            .or_else(|| self.origin_status())
    }

    pub fn is_http_failure(&self) -> bool {
        matches!(self.level.as_str(), "Error" | "Fatal")
            || self.effective_status().is_some_and(|c| c >= 400)
    }

    pub fn bookmark_key(&self) -> String {
        format!("{}:{}", self.source_path().display(), self.raw_line)
    }

    /// Cloudflare / CDN ray id when present; otherwise TraceId / RequestId.
    pub fn ray_id(&self) -> Option<&str> {
        prop_str(
            &self.properties,
            &[
                "RayId",
                "RayID",
                "CfRay",
                "CF-Ray",
                "cf-ray",
                "CloudflareRayId",
            ],
        )
        .or_else(|| self.trace_id.as_deref().filter(|s| !s.is_empty()))
        .or_else(|| self.request_id())
    }

    /// The caller's address. Behind a proxy the logged `ClientIp` can be the proxy's own,
    /// so the forwarding headers come first.
    pub fn source_ip(&self) -> Option<&str> {
        self.forwarded_ip().or_else(|| {
            prop_str(
                &self.properties,
                &[
                    "SourceIp",
                    "SourceIP",
                    "ClientIP",
                    "ClientIp",
                    "RemoteIpAddress",
                    "ConnectionRemoteIpAddress",
                    "ClientAddress",
                ],
            )
            // The API's Serilog sink stores string properties with their quotes.
            .map(|s| s.trim_matches('"'))
        })
    }

    fn forwarded_ip(&self) -> Option<&str> {
        let headers = self
            .properties
            .get("RequestHeaders")
            .and_then(Value::as_object);
        let header = |name: &str| {
            let (_, value) = headers?
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))?;
            value.as_str().or_else(|| value.get(0)?.as_str())
        };
        header("CF-Connecting-IP")
            .and_then(first_ip)
            .or_else(|| header("True-Client-IP").and_then(first_ip))
            .or_else(|| header("X-Forwarded-For").and_then(first_ip))
            .or_else(|| prop_str(&self.properties, &["ForwardedFor"]).and_then(first_ip))
    }

    pub fn server_name(&self) -> Option<&str> {
        prop_str(&self.properties, &["Server", "MachineName"]).map(|s| s.trim_matches('"'))
    }

    /// Edge / CDN status when present; falls back to StatusCode.
    pub fn edge_status(&self) -> Option<i64> {
        prop_i64(
            &self.properties,
            &["EdgeResponseStatus", "EdgeStatus", "Edge"],
        )
        .or_else(|| self.status_code())
    }

    /// Origin / upstream status when present (not the same as Edge).
    pub fn origin_status(&self) -> Option<i64> {
        prop_i64(
            &self.properties,
            &["OriginResponseStatus", "OriginStatus", "Origin"],
        )
    }

    /// Query string including leading `?` when available.
    pub fn query_string(&self) -> Option<String> {
        if let Some(q) = prop_str(
            &self.properties,
            &[
                "QueryString",
                "Query",
                "ClientRequestQuery",
                "ClientRequestURIQuery",
            ],
        ) {
            let q = q.trim();
            if q.is_empty() {
                return None;
            }
            return Some(if q.starts_with('?') {
                q.to_string()
            } else {
                format!("?{q}")
            });
        }

        let path = self.request_path()?;
        let no_frag = path.split('#').next().unwrap_or(path);
        let q = no_frag.split_once('?')?.1;
        if q.is_empty() {
            None
        } else {
            Some(format!("?{q}"))
        }
    }

    pub fn request_id(&self) -> Option<&str> {
        self.properties
            .get("RequestId")
            .and_then(|v| v.as_str())
            .or_else(|| self.properties.get("ConnectionId").and_then(|v| v.as_str()))
    }

    /// Prefer TraceId, then RequestId — used to find all related events for one call.
    pub fn correlation_id(&self) -> Option<&str> {
        self.trace_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.request_id())
    }

    pub fn exception_type(&self) -> Option<&str> {
        self.exception.as_deref().and_then(|ex| {
            let first = ex.lines().next()?.trim();
            if first.is_empty() {
                return None;
            }
            Some(first.split(':').next().unwrap_or(first).trim())
        })
    }

    pub fn http_label(&self) -> String {
        match (self.request_method(), self.request_path_base()) {
            (Some(m), Some(p)) => format!("{m} {p}"),
            (None, Some(p)) => p.to_string(),
            _ => self.message.clone(),
        }
    }

    /// Stage label for a related event in the call flow.
    pub fn flow_kind(&self) -> &'static str {
        match self.collection_name() {
            Some("api_requests") if self.message.to_ascii_lowercase().contains("outbound") => {
                "HTTP"
            }
            Some("api_requests") if self.status_code().is_some() => "Completed",
            Some("api_requests") => "Request",
            Some("security_events") => "Security",
            Some("database_operations") => "Database",
            Some("api_exceptions") => "Exception",
            Some("performance_metrics") => "Performance",
            _ => match self.level.as_str() {
                "Error" | "Fatal" => "Error",
                "Warning" => "Warning",
                _ => "Log",
            },
        }
    }

    /// What this step actually did: the rendered message, then the HTTP call.
    pub fn flow_action(&self) -> String {
        let message = self
            .message
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("");
        let message = message
            .split(" StackTrace:")
            .next()
            .unwrap_or(message)
            .trim();
        if message.is_empty() {
            self.http_label()
        } else {
            message.to_string()
        }
    }

    /// Stable key for "Error causes" — path + exception, never unique Parameters payloads.
    pub fn error_cause_key(&self) -> String {
        let path = self
            .request_path_base()
            .map(|s| s.to_string())
            .or_else(|| extract_path_from_text(&self.message))
            .or_else(|| extract_path_from_text(&self.message_template));

        match (self.exception_type(), path) {
            (Some(ex), Some(path)) => format!("{ex} · {path}"),
            (None, Some(path)) => path,
            (Some(ex), None) => ex.to_string(),
            (None, None) => {
                if !self.message_template.is_empty() {
                    normalize_error_message(&self.message_template)
                } else {
                    normalize_error_message(&self.message)
                }
            }
        }
    }
}

/// Collapse numeric and GUID path segments so `/Orders/123` and `/Orders/456` share a row.
pub fn path_template(path: &str) -> String {
    strip_path_params(path)
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                return seg.to_string();
            }
            if seg.chars().all(|c| c.is_ascii_digit()) {
                return "{id}".to_string();
            }
            if is_guid(seg) {
                return "{id}".to_string();
            }
            seg.to_string()
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn is_guid(seg: &str) -> bool {
    let s = seg.trim_matches(|c| c == '{' || c == '}');
    s.len() == 36
        && s.as_bytes().iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Drop `?query` and `#fragment` so tokens/ids don't split the same endpoint.
/// Also trims a trailing `/` (except root) so `/Foo/` and `/Foo` aggregate together.
pub fn strip_path_params(path: &str) -> &str {
    let no_frag = path.split('#').next().unwrap_or(path);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    if no_query.len() > 1 && no_query.ends_with('/') {
        &no_query[..no_query.len() - 1]
    } else {
        no_query
    }
}

/// Pull `/Auth/TokenAuthenticate` out of HTML-ish error dumps that embed Path.
fn extract_path_from_text(text: &str) -> Option<String> {
    const MARKERS: &[&str] = &["<b>Path</b>:", "<b>Path</b> :", "Path:", "Path :"];
    for marker in MARKERS {
        if let Some(i) = text.find(marker) {
            let rest = text[i + marker.len()..].trim_start();
            let raw = rest
                .split(|c: char| c.is_whitespace() || c == '<' || c == '\r' || c == '\n')
                .next()
                .unwrap_or("")
                .trim();
            if raw.starts_with('/') {
                return Some(strip_path_params(raw).to_string());
            }
        }
    }
    None
}

/// Drop per-call Parameters / query strings so the same endpoint collapses.
fn normalize_error_message(msg: &str) -> String {
    let mut s = msg;
    for marker in ["<b>Parameters</b>", "Parameters :", "Parameters:"] {
        if let Some(i) = s.find(marker) {
            s = s[..i].trim_end();
            break;
        }
    }
    let s = s.trim();
    if s.chars().count() <= 100 {
        s.to_string()
    } else {
        let t: String = s.chars().take(99).collect();
        format!("{t}…")
    }
}

fn prop_f64(props: &BTreeMap<String, Value>, key: &str) -> Option<f64> {
    props.get(key).and_then(|v| match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    })
}

fn prop_str<'a>(props: &'a BTreeMap<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = props
            .get(*key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            return Some(s);
        }
    }
    None
}

/// First address of an `X-Forwarded-For` style list, without the port some proxies add.
fn first_ip(list: &str) -> Option<&str> {
    let first = list.trim_matches('"').split(',').next()?.trim();
    let bare = if let Some(rest) = first.strip_prefix('[') {
        rest.split(']').next()?
    } else if first.matches(':').count() == 1 {
        first.split(':').next()?
    } else {
        first
    };
    bare.parse::<std::net::IpAddr>().ok().map(|_| bare)
}

fn prop_i64(props: &BTreeMap<String, Value>, keys: &[&str]) -> Option<i64> {
    for key in keys {
        if let Some(n) = props.get(*key).and_then(|v| match v {
            Value::Number(n) => n.as_i64().or_else(|| n.as_u64().map(|u| u as i64)),
            Value::String(s) => s.parse().ok(),
            _ => None,
        }) {
            return Some(n);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{extract_path_from_text, normalize_error_message, strip_path_params};

    #[test]
    fn strips_query_and_fragment() {
        assert_eq!(
            strip_path_params("/WealthApi/Auth/TokenAuthenticate?token=abc.def"),
            "/WealthApi/Auth/TokenAuthenticate"
        );
        assert_eq!(strip_path_params("/Auth/Login?x=1&y=2#frag"), "/Auth/Login");
        assert_eq!(strip_path_params("/Auth/Login"), "/Auth/Login");
        assert_eq!(strip_path_params("/Auth/Login/"), "/Auth/Login");
        assert_eq!(strip_path_params("/"), "/");
    }

    #[test]
    fn extracts_path_from_html_dump() {
        let msg = "<pre><b>Path</b>: /Auth/TokenAuthenticate\n<b>Parameters</b> : token=abc";
        assert_eq!(
            extract_path_from_text(msg).as_deref(),
            Some("/Auth/TokenAuthenticate")
        );
    }

    #[test]
    fn normalize_drops_parameters_section() {
        let a = "<pre><b>Path</b>: /Auth/TokenAuthenticate\n<b>Parameters</b> : token=aaa";
        let b = "<pre><b>Path</b>: /Auth/TokenAuthenticate\n<b>Parameters</b> : token=bbb";
        assert_eq!(normalize_error_message(a), normalize_error_message(b));
    }
}
