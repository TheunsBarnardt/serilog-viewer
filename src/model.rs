use chrono::{DateTime, FixedOffset};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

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
    pub level: LogLevel,
    pub message_template: String,
    pub message: String,
    pub exception: Option<String>,
    pub properties: BTreeMap<String, Value>,
    /// OpenTelemetry / ASP.NET Core activity id (top-level Serilog field).
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub source_file: PathBuf,
    pub raw: Value,
}

impl LogEntry {
    pub fn source_context(&self) -> Option<&str> {
        self.properties
            .get("SourceContext")
            .and_then(|v| v.as_str())
    }

    pub fn timestamp_display(&self) -> String {
        match &self.timestamp {
            Some(ts) => ts.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            None => "—".to_string(),
        }
    }

    /// Timestamp without fractional seconds (Excel / SAST column style).
    pub fn timestamp_sast_display(&self) -> String {
        match &self.timestamp {
            Some(ts) => ts.format("%Y-%m-%d %H:%M:%S").to_string(),
            None => "—".to_string(),
        }
    }

    pub fn elapsed_ms(&self) -> Option<f64> {
        prop_f64(&self.properties, "Elapsed")
            .or_else(|| prop_f64(&self.properties, "ElapsedMilliseconds"))
            .or_else(|| prop_f64(&self.properties, "ElapsedMs"))
    }

    pub fn request_path(&self) -> Option<&str> {
        prop_str(
            &self.properties,
            &[
                "RequestPath",
                "Path",
                "ClientRequestPath",
                "Uri",
                "Url",
            ],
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
            &["RequestMethod", "Method", "ClientRequestMethod", "HttpMethod"],
        )
    }

    pub fn status_code(&self) -> Option<i64> {
        prop_i64(&self.properties, &["StatusCode"])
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

    pub fn source_ip(&self) -> Option<&str> {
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
    }

    /// Edge / CDN status when present; falls back to StatusCode.
    pub fn edge_status(&self) -> Option<i64> {
        prop_i64(
            &self.properties,
            &["EdgeResponseStatus", "EdgeStatus", "Edge", "StatusCode"],
        )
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
            .or_else(|| {
                self.properties
                    .get("ConnectionId")
                    .and_then(|v| v.as_str())
            })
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
        if let Some(s) = props.get(*key).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            return Some(s);
        }
    }
    None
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
        assert_eq!(
            strip_path_params("/Auth/Login?x=1&y=2#frag"),
            "/Auth/Login"
        );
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
