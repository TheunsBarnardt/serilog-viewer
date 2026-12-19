use crate::format::render_message;
use crate::model::{LogEntry, LogLevel};
use chrono::{DateTime, FixedOffset};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Default)]
pub struct ParseResult {
    pub entries: Vec<LogEntry>,
    pub skipped_lines: usize,
}

pub fn parse_ndjson(text: &str, source_file: &Path, id_start: usize) -> ParseResult {
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut next_id = id_start;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        match parse_line(trimmed, source_file, next_id) {
            Ok(entry) => {
                entries.push(entry);
                next_id += 1;
            }
            Err(_) => skipped += 1,
        }
    }

    ParseResult {
        entries,
        skipped_lines: skipped,
    }
}

fn parse_line(line: &str, source_file: &Path, id: usize) -> Result<LogEntry, ()> {
    let raw: Value = serde_json::from_str(line).map_err(|_| ())?;
    let obj = raw.as_object().ok_or(())?;

    let level_str = obj
        .get("Level")
        .and_then(|v| v.as_str())
        .unwrap_or("Information");
    let level = LogLevel::parse(level_str);

    let message_template = obj
        .get("MessageTemplate")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let exception = obj
        .get("Exception")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let timestamp = obj
        .get("Timestamp")
        .and_then(|v| v.as_str())
        .and_then(parse_timestamp);

    let mut properties: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(Value::Object(map)) = obj.get("Properties") {
        for (k, v) in map {
            properties.insert(k.clone(), v.clone());
        }
    }

    // TraceId / SpanId are often top-level (Serilog enrichers), sometimes under Properties.
    let trace_id = string_field(obj, "TraceId")
        .or_else(|| {
            properties
                .get("TraceId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });
    let span_id = string_field(obj, "SpanId").or_else(|| {
        properties
            .get("SpanId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    });

    let message = render_message(&message_template, &properties);

    Ok(LogEntry {
        id,
        timestamp,
        level,
        message_template,
        message,
        exception,
        properties,
        trace_id,
        span_id,
        source_file: source_file.to_path_buf(),
        raw,
    })
}

fn string_field(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

fn parse_timestamp(s: &str) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .or_else(|| DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z").ok())
        .or_else(|| DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%z").ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn parses_trace_id_and_elapsed() {
        let line = r#"{"Timestamp":"2026-12-15T13:25:00.8608306+02:00","Level":"Error","MessageTemplate":"HTTP {RequestMethod} {RequestPath} responded {StatusCode} in {Elapsed:0.0000} ms","TraceId":"abc123","SpanId":"span9","Exception":"AuthException: Unauthorized.\r\n   at Foo","Properties":{"RequestMethod":"POST","RequestPath":"/Auth/Account/Refresh","StatusCode":500,"Elapsed":37.2608,"SourceContext":"Serilog.AspNetCore.RequestLoggingMiddleware","RequestId":"req-1"}}"#;
        let entry = parse_line(line, Path::new("t.json"), 0).expect("parse");
        assert_eq!(entry.trace_id.as_deref(), Some("abc123"));
        assert_eq!(entry.correlation_id(), Some("abc123"));
        assert!((entry.elapsed_ms().unwrap() - 37.2608).abs() < 0.0001);
        assert_eq!(entry.request_path(), Some("/Auth/Account/Refresh"));
        assert_eq!(entry.request_path_base(), Some("/Auth/Account/Refresh"));
        assert_eq!(entry.exception_type(), Some("AuthException"));
    }

    #[test]
    fn strips_query_params_from_request_path() {
        let line = r#"{"Timestamp":"2026-12-15T13:25:00.8608306+02:00","Level":"Information","MessageTemplate":"HTTP {RequestMethod} {RequestPath} responded {StatusCode} in {Elapsed:0.0000} ms","Properties":{"RequestMethod":"POST","RequestPath":"/WealthApi/Auth/TokenAuthenticate?token=eyJhbGciOi.abc","StatusCode":200,"Elapsed":14.2,"SourceContext":"Serilog.AspNetCore.RequestLoggingMiddleware"}}"#;
        let entry = parse_line(line, Path::new("t.json"), 0).expect("parse");
        assert_eq!(
            entry.request_path(),
            Some("/WealthApi/Auth/TokenAuthenticate?token=eyJhbGciOi.abc")
        );
        assert_eq!(
            entry.request_path_base(),
            Some("/WealthApi/Auth/TokenAuthenticate")
        );
        assert_eq!(
            entry.http_label(),
            "POST /WealthApi/Auth/TokenAuthenticate"
        );
    }
}
