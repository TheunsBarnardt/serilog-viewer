use crate::blackbox_crypto::decrypt_key;
use crate::blackbox_log::{is_blackbox_event, map_line};
use crate::format::render_message;
use crate::model::{format_timestamp_display, format_timestamp_sast, LogEntry, LogLevel};
use chrono::{DateTime, FixedOffset};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const PARALLEL_PARSE_MIN_BYTES: usize = 256 * 1024;
const PARSE_CHUNK_BYTES: usize = 128 * 1024;

const MAX_SKIPPED_SAMPLES: usize = 40;

#[derive(Debug, Clone, PartialEq)]
pub struct SkippedLine {
    pub source_file: String,
    pub text: String,
}

#[derive(Debug, Default)]
pub struct ParseResult {
    pub entries: Vec<LogEntry>,
    pub skipped_lines: usize,
    pub skipped_samples: Vec<SkippedLine>,
}

fn record_skip(result_samples: &mut Vec<SkippedLine>, source: &Path, line: &str) {
    if result_samples.len() >= MAX_SKIPPED_SAMPLES {
        return;
    }
    let mut text = line.trim().to_string();
    if text.len() > 240 {
        text.truncate(240);
        text.push('…');
    }
    result_samples.push(SkippedLine {
        source_file: source.display().to_string(),
        text,
    });
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn parse_ndjson(text: &str, source_file: &Path, id_start: usize) -> ParseResult {
    parse_ndjson_arc(text, Arc::new(source_file.to_path_buf()), id_start)
}

pub fn parse_ndjson_bytes(bytes: &[u8], source_file: Arc<PathBuf>, id_start: usize) -> ParseResult {
    match std::str::from_utf8(bytes) {
        Ok(text) => parse_ndjson_arc(text, source_file, id_start),
        Err(_) => {
            let lossy = String::from_utf8_lossy(bytes);
            parse_ndjson_arc(&lossy, source_file, id_start)
        }
    }
}

pub fn parse_ndjson_reader<R: BufRead>(
    reader: R,
    source_file: Arc<PathBuf>,
    id_start: usize,
) -> Result<ParseResult, String> {
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut skipped_samples = Vec::new();
    let mut next_id = id_start;

    for line in reader.lines() {
        let line = line.map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                "file is not valid UTF-8".to_string()
            } else {
                e.to_string()
            }
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_line(trimmed, source_file.clone(), next_id) {
            Ok(entry) => {
                entries.push(entry);
                next_id += 1;
            }
            Err(_) => {
                skipped += 1;
                record_skip(&mut skipped_samples, source_file.as_path(), trimmed);
            }
        }
    }

    Ok(ParseResult {
        entries,
        skipped_lines: skipped,
        skipped_samples,
    })
}

fn parse_ndjson_arc(text: &str, source_file: Arc<PathBuf>, id_start: usize) -> ParseResult {
    if text.len() >= PARALLEL_PARSE_MIN_BYTES {
        parse_ndjson_parallel(text, source_file, id_start)
    } else {
        parse_ndjson_range(text, source_file, id_start)
    }
}

fn parse_ndjson_parallel(text: &str, source_file: Arc<PathBuf>, id_start: usize) -> ParseResult {
    let ranges = split_line_chunks(text, PARSE_CHUNK_BYTES);
    let parts: Vec<ParseResult> = ranges
        .into_par_iter()
        .map(|(start, end)| parse_ndjson_range(&text[start..end], source_file.clone(), 0))
        .collect();

    let mut entries = Vec::with_capacity(parts.iter().map(|p| p.entries.len()).sum());
    let mut skipped = 0usize;
    let mut skipped_samples = Vec::new();
    let mut next_id = id_start;
    for mut part in parts {
        skipped += part.skipped_lines;
        for sample in part.skipped_samples.drain(..) {
            if skipped_samples.len() < MAX_SKIPPED_SAMPLES {
                skipped_samples.push(sample);
            }
        }
        for entry in &mut part.entries {
            entry.id = next_id;
            next_id += 1;
        }
        entries.append(&mut part.entries);
    }
    ParseResult {
        entries,
        skipped_lines: skipped,
        skipped_samples,
    }
}

fn parse_ndjson_range(text: &str, source_file: Arc<PathBuf>, id_start: usize) -> ParseResult {
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut skipped_samples = Vec::new();
    let mut next_id = id_start;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        match parse_line(trimmed, source_file.clone(), next_id) {
            Ok(entry) => {
                entries.push(entry);
                next_id += 1;
            }
            Err(_) => {
                skipped += 1;
                record_skip(&mut skipped_samples, source_file.as_path(), trimmed);
            }
        }
    }

    ParseResult {
        entries,
        skipped_lines: skipped,
        skipped_samples,
    }
}

fn split_line_chunks(text: &str, chunk_bytes: usize) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut ranges = Vec::new();
    let mut start = 0usize;
    while start < bytes.len() {
        let mut end = (start + chunk_bytes).min(bytes.len());
        if end < bytes.len() {
            if let Some(rel) = bytes[end..].iter().position(|&b| b == b'\n') {
                end += rel + 1;
            } else {
                end = bytes.len();
            }
        }
        ranges.push((start, end));
        start = end;
    }
    ranges
}

fn parse_line(line: &str, source_file: Arc<PathBuf>, id: usize) -> Result<LogEntry, ()> {
    let mut raw: Value = serde_json::from_str(line).map_err(|_| ())?;
    let obj = raw.as_object_mut().ok_or(())?;
    if is_blackbox_event(obj) {
        return Ok(map_line(obj, &decrypt_key(), source_file, id));
    }
    let clef = obj.contains_key("@t") || obj.contains_key("@mt") || obj.contains_key("@m");

    let level_str = if clef {
        obj.get("@l")
            .and_then(|v| v.as_str())
            .unwrap_or("Information")
    } else {
        obj.get("Level")
            .and_then(|v| v.as_str())
            .unwrap_or("Information")
    };
    let level = LogLevel::parse(level_str);

    let mut message_template = if clef {
        obj.get("@mt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        obj.get("MessageTemplate")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };

    let rendered_fallback = if clef {
        obj.get("@m")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    } else {
        obj.get("Message")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };
    if message_template.is_empty() {
        if let Some(fallback) = rendered_fallback.as_deref() {
            message_template = fallback.to_string();
        }
    }

    if !clef
        && message_template.is_empty()
        && obj.get("Level").is_none()
        && obj.get("Timestamp").is_none()
    {
        return Err(());
    }
    if clef && obj.get("@t").is_none() && message_template.is_empty() {
        return Err(());
    }

    let exception = if clef {
        obj.get("@x")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    } else {
        obj.get("Exception")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };

    let timestamp = if clef {
        obj.get("@t")
            .and_then(|v| v.as_str())
            .and_then(parse_timestamp)
    } else {
        obj.get("Timestamp")
            .and_then(|v| v.as_str())
            .and_then(parse_timestamp)
    };

    let properties = if clef {
        take_clef_properties(obj)
    } else {
        take_properties(obj)
    };

    let trace_id = string_field(obj, "TraceId")
        .or_else(|| string_field(obj, "@tr"))
        .or_else(|| {
            properties
                .get("TraceId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });
    let span_id = string_field(obj, "SpanId")
        .or_else(|| string_field(obj, "@sp"))
        .or_else(|| {
            properties
                .get("SpanId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });

    let message = if message_template.contains('{') {
        render_message(&message_template, &properties)
    } else if let Some(rendered) = rendered_fallback {
        rendered
    } else {
        render_message(&message_template, &properties)
    };

    let mut entry = LogEntry {
        id,
        timestamp,
        timestamp_label: format_timestamp_display(timestamp.as_ref()),
        timestamp_sast_label: format_timestamp_sast(timestamp.as_ref()),
        level,
        message_template,
        message,
        exception,
        properties,
        trace_id,
        span_id,
        source_file,
        raw_line: line.to_string(),
        search_blob: String::new(),
    };
    entry.fill_cached_fields();
    Ok(entry)
}

fn take_properties(obj: &mut serde_json::Map<String, Value>) -> BTreeMap<String, Value> {
    match obj.get_mut("Properties") {
        Some(Value::Object(map)) => std::mem::take(map).into_iter().collect(),
        _ => BTreeMap::new(),
    }
}

fn take_clef_properties(obj: &mut serde_json::Map<String, Value>) -> BTreeMap<String, Value> {
    let keys: Vec<String> = obj
        .keys()
        .filter(|k| !k.starts_with('@'))
        .cloned()
        .collect();
    let mut props = BTreeMap::new();
    for key in keys {
        if let Some(value) = obj.remove(&key) {
            props.insert(key, value);
        }
    }
    props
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
        let entry = parse_ndjson(line, Path::new("t.json"), 0)
            .entries
            .into_iter()
            .next()
            .expect("parse");
        assert_eq!(entry.trace_id.as_deref(), Some("abc123"));
        assert_eq!(entry.correlation_id(), Some("abc123"));
        assert!((entry.elapsed_ms().unwrap() - 37.2608).abs() < 0.0001);
        assert_eq!(entry.request_path(), Some("/Auth/Account/Refresh"));
        assert_eq!(entry.request_path_base(), Some("/Auth/Account/Refresh"));
        assert_eq!(entry.exception_type(), Some("AuthException"));
        assert!(entry.search_blob.contains("auth/account/refresh"));
        assert_eq!(
            entry.raw_value()["Properties"]["StatusCode"],
            serde_json::json!(500)
        );
    }

    #[test]
    fn strips_query_params_from_request_path() {
        let line = r#"{"Timestamp":"2026-12-15T13:25:00.8608306+02:00","Level":"Information","MessageTemplate":"HTTP {RequestMethod} {RequestPath} responded {StatusCode} in {Elapsed:0.0000} ms","Properties":{"RequestMethod":"POST","RequestPath":"/WealthApi/Auth/TokenAuthenticate?token=eyJhbGciOi.abc","StatusCode":200,"Elapsed":14.2,"SourceContext":"Serilog.AspNetCore.RequestLoggingMiddleware"}}"#;
        let entry = parse_ndjson(line, Path::new("t.json"), 0)
            .entries
            .into_iter()
            .next()
            .expect("parse");
        assert_eq!(
            entry.request_path(),
            Some("/WealthApi/Auth/TokenAuthenticate?token=eyJhbGciOi.abc")
        );
        assert_eq!(
            entry.request_path_base(),
            Some("/WealthApi/Auth/TokenAuthenticate")
        );
        assert_eq!(entry.http_label(), "POST /WealthApi/Auth/TokenAuthenticate");
    }

    #[test]
    fn parallel_parse_keeps_all_lines() {
        let mut text = String::new();
        for i in 0..4000 {
            text.push_str(&format!(
                "{{\"Timestamp\":\"2026-12-15T12:00:00Z\",\"Level\":\"Information\",\"MessageTemplate\":\"n{i}\",\"Properties\":{{\"SourceContext\":\"T\"}}}}\n"
            ));
        }
        assert!(text.len() >= PARALLEL_PARSE_MIN_BYTES);
        let parsed = parse_ndjson(&text, Path::new("big.json"), 0);
        assert_eq!(parsed.entries.len(), 4000);
        assert_eq!(parsed.skipped_lines, 0);
        assert_eq!(parsed.entries[0].message, "n0");
        assert_eq!(parsed.entries[3999].message, "n3999");
    }

    #[test]
    fn parses_clef_and_message_fallback() {
        let clef = r#"{"@t":"2026-12-15T13:25:00.8608306+02:00","@l":"Error","@mt":"HTTP {RequestPath}","@m":"HTTP /Auth","RequestPath":"/Auth","TraceId":"abc"}"#;
        let entry = parse_ndjson(clef, Path::new("t.json"), 0)
            .entries
            .into_iter()
            .next()
            .expect("clef");
        assert_eq!(entry.level.as_str(), "Error");
        assert_eq!(entry.request_path(), Some("/Auth"));
        assert_eq!(entry.trace_id.as_deref(), Some("abc"));

        let collector = r#"{"@t":"2026-12-28T05:00:00.000Z","@l":"Information","@mt":"HTTP {RequestMethod} {RequestPath}","@m":"HTTP GET /orders","RequestMethod":"GET","RequestPath":"/orders","StatusCode":200,"TraceId":"ui-trace","Application":"Checkout.Ui"}"#;
        let entry = parse_ndjson(collector, Path::new("collector.json"), 0)
            .entries
            .into_iter()
            .next()
            .expect("collector");
        assert_eq!(entry.trace_id.as_deref(), Some("ui-trace"));
        assert_eq!(entry.request_path(), Some("/orders"));

        let fallback = r#"{"Timestamp":"2026-12-15T13:25:00.8608306+02:00","Level":"Warning","Message":"disk almost full","Properties":{}}"#;
        let entry = parse_ndjson(fallback, Path::new("t.json"), 0)
            .entries
            .into_iter()
            .next()
            .expect("fallback");
        assert_eq!(entry.message, "disk almost full");
    }
}
