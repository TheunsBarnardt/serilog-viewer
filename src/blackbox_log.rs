//! Read Blackbox log lines: one JSON event per line, written by `Serilog.Sinks.Blackbox` and
//! Wealth.Online.Api. Sensitive fields sit encrypted in `Enc`.

use crate::blackbox_crypto::decrypt_object;
use crate::format::render_message;
use crate::model::{LogEntry, LogLevel};
use chrono::{DateTime, FixedOffset, Utc};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// Kinds of Blackbox event, in the `Collection` field.
pub const COLLECTIONS: &[&str] = &[
    "api_requests",
    "api_exceptions",
    "database_operations",
    "security_events",
    "performance_metrics",
];

/// True for a Blackbox line. Other Serilog lines have no `EventId` with `TimestampUtc`.
pub fn is_blackbox_event(obj: &Map<String, Value>) -> bool {
    obj.contains_key("EventId") && obj.contains_key("TimestampUtc")
}

/// Decrypt and map one Blackbox line. When the key is missing or wrong the readable fields still
/// show, with the reason in `DecryptError`.
pub fn map_line(
    obj: &mut Map<String, Value>,
    decrypt_key: &str,
    source_file: Arc<PathBuf>,
    id: usize,
) -> LogEntry {
    let _ = decrypt_object(obj, decrypt_key);
    map_event(obj, source_file, id)
}

fn map_event(obj: &Map<String, Value>, source_file: Arc<PathBuf>, id: usize) -> LogEntry {
    let collection = string_field(obj, &["Collection"]).unwrap_or("api_requests");
    let mut properties =
        properties_from_value(obj.get("Properties").or_else(|| obj.get("properties")));
    flatten_top_level(&mut properties, obj);
    enrich_common_properties(&mut properties, obj, collection);
    apply_collection_defaults(&mut properties, obj, collection);

    let level = LogLevel::parse(
        string_field(obj, &["Severity", "Level", "severity", "level"]).unwrap_or_else(|| {
            if collection == "api_exceptions" {
                "Error"
            } else {
                "Information"
            }
        }),
    );

    let method = prop_string(&properties, "RequestMethod")
        .or_else(|| prop_string(&properties, "Method"))
        .unwrap_or_default();
    let path = prop_string(&properties, "RequestPath")
        .or_else(|| prop_string(&properties, "Path"))
        .or_else(|| prop_string(&properties, "Endpoint"))
        .or_else(|| prop_string(&properties, "Route"))
        .unwrap_or_default();
    let operation = string_field(
        obj,
        &["Operation", "operation", "StoredProcedure", "ProcedureName"],
    )
    .unwrap_or("")
    .to_string();

    let message_template = string_field(obj, &["MessageTemplate", "messageTemplate"])
        .unwrap_or("")
        .to_string();
    let message =
        if let Some(rendered) = string_field(obj, &["RenderedMessage", "Message", "message"]) {
            rendered.to_string()
        } else if !message_template.is_empty() {
            render_message(&message_template, &properties)
        } else if !method.is_empty() || !path.is_empty() {
            format!("{method} {path}").trim().to_string()
        } else if !operation.is_empty() {
            operation.clone()
        } else {
            collection.replace('_', " ")
        };

    let exception = exception_text(
        obj.get("Exception")
            .or_else(|| obj.get("exception"))
            .or_else(|| obj.get("ExceptionDetails")),
    );
    let timestamp = event_timestamp(obj);
    let trace_id = string_field(obj, &["TraceId", "traceId"])
        .map(|s| s.to_string())
        .or_else(|| prop_string(&properties, "TraceId"));
    let span_id = string_field(obj, &["SpanId", "spanId"])
        .map(|s| s.to_string())
        .or_else(|| prop_string(&properties, "SpanId"));

    if let Some(request_id) = string_field(obj, &["RequestId", "requestId"]) {
        properties
            .entry("RequestId".into())
            .or_insert_with(|| json!(request_id));
    }

    finish_entry(
        id,
        timestamp,
        level,
        if message_template.is_empty() {
            message.clone()
        } else {
            message_template
        },
        message,
        exception,
        properties,
        trace_id,
        span_id,
        source_file,
        obj,
    )
}

fn finish_entry(
    id: usize,
    timestamp: Option<DateTime<FixedOffset>>,
    level: LogLevel,
    message_template: String,
    message: String,
    exception: Option<String>,
    properties: BTreeMap<String, Value>,
    trace_id: Option<String>,
    span_id: Option<String>,
    source_file: Arc<PathBuf>,
    obj: &Map<String, Value>,
) -> LogEntry {
    let raw_line =
        serde_json::to_string(&Value::Object(obj.clone())).unwrap_or_else(|_| "{}".into());
    let mut entry = LogEntry {
        id,
        timestamp,
        timestamp_label: String::new(),
        timestamp_sast_label: String::new(),
        level,
        message_template,
        message,
        exception,
        properties,
        trace_id,
        span_id,
        source_file,
        raw_line,
        search_blob: String::new(),
    };
    show_client_ip(&mut entry);
    explain_lost_exception(&mut entry);
    entry.fill_cached_fields();
    entry
}

/// Make the ClientIp column the caller, and keep a logged proxy address as ProxyIp.
fn show_client_ip(entry: &mut LogEntry) {
    let Some(ip) = entry.source_ip().map(str::to_string) else {
        return;
    };
    let logged = entry
        .properties
        .get("ClientIp")
        .and_then(Value::as_str)
        .map(|s| s.trim_matches('"').to_string());
    if let Some(proxy) = logged.filter(|s| !s.is_empty() && *s != ip) {
        entry
            .properties
            .entry("ProxyIp".into())
            .or_insert_with(|| json!(proxy));
    }
    entry.properties.insert("ClientIp".into(), json!(ip));
}

/// Older browser loggers stored `[object Object]` instead of the error. The original text
/// is gone, so show what the event still says about the failure.
fn explain_lost_exception(entry: &mut LogEntry) {
    if entry.exception.as_deref().map(str::trim) != Some("[object Object]") {
        return;
    }
    let status = match entry.status_code() {
        Some(0) => "no response from the server, ".to_string(),
        Some(code) => format!("HTTP {code}, "),
        None => String::new(),
    };
    entry.exception = Some(format!(
        "Error details were not recorded: {status}{}",
        entry.message
    ));
}

fn apply_collection_defaults(
    properties: &mut BTreeMap<String, Value>,
    obj: &Map<String, Value>,
    collection: &str,
) {
    let category = match collection {
        "api_requests" => "Http",
        "api_exceptions" => "Exception",
        "database_operations" => "Database",
        "security_events" => "Security",
        "performance_metrics" => "Performance",
        other => other,
    };
    properties
        .entry("Category".into())
        .or_insert_with(|| json!(category));
    properties
        .entry("SourceContext".into())
        .or_insert_with(|| json!(format!("Blackbox.{collection}")));

    copy_alias(
        properties,
        obj,
        "RequestMethod",
        &["RequestMethod", "Method", "HttpMethod", "method"],
    );
    copy_alias(
        properties,
        obj,
        "RequestPath",
        &[
            "RequestPath",
            "Path",
            "Endpoint",
            "Route",
            "path",
            "endpoint",
        ],
    );
    copy_alias(
        properties,
        obj,
        "QueryString",
        &["QueryString", "Query", "queryString"],
    );
    copy_alias(
        properties,
        obj,
        "StatusCode",
        &["StatusCode", "statusCode", "Status"],
    );
    copy_alias(
        properties,
        obj,
        "Elapsed",
        &[
            "Elapsed",
            "Duration",
            "DurationMs",
            "ElapsedMilliseconds",
            "duration",
        ],
    );

    if collection == "database_operations" {
        copy_alias(
            properties,
            obj,
            "Operation",
            &["Operation", "StoredProcedure", "ProcedureName", "operation"],
        );
        if !properties.contains_key("RequestPath") {
            if let Some(op) = properties.get("Operation").cloned() {
                properties.insert("RequestPath".into(), op);
            }
        }
    }
}

fn enrich_common_properties(
    properties: &mut BTreeMap<String, Value>,
    obj: &Map<String, Value>,
    collection: &str,
) {
    properties.insert("Collection".into(), json!(collection));
    copy_alias(properties, obj, "TenantId", &["TenantId", "tenantId"]);
    copy_alias(properties, obj, "UserId", &["UserId", "userId"]);
    copy_alias(
        properties,
        obj,
        "Application",
        &["Application", "application"],
    );
    copy_alias(
        properties,
        obj,
        "Environment",
        &["Environment", "environment"],
    );
    copy_alias(
        properties,
        obj,
        "Server",
        &["Server", "MachineName", "server"],
    );
    copy_alias(
        properties,
        obj,
        "Category",
        &["Category", "EventCategory", "category"],
    );
    copy_alias(properties, obj, "RequestId", &["RequestId", "requestId"]);
}

fn flatten_top_level(properties: &mut BTreeMap<String, Value>, obj: &Map<String, Value>) {
    for (key, value) in obj {
        if matches!(
            key.as_str(),
            "Properties" | "properties" | "Exception" | "exception" | "ExceptionDetails"
        ) {
            continue;
        }
        properties
            .entry(key.clone())
            .or_insert_with(|| value.clone());
    }
}

fn copy_alias(
    properties: &mut BTreeMap<String, Value>,
    obj: &Map<String, Value>,
    dest: &str,
    aliases: &[&str],
) {
    if properties.contains_key(dest) {
        return;
    }
    for alias in aliases {
        if let Some(value) = obj.get(*alias) {
            if !value.is_null() {
                properties.insert(dest.to_string(), value.clone());
                return;
            }
        }
        if let Some(value) = properties.get(*alias).cloned() {
            if !value.is_null() {
                properties.insert(dest.to_string(), value);
                return;
            }
        }
    }
}

fn properties_from_value(value: Option<&Value>) -> BTreeMap<String, Value> {
    match value {
        Some(Value::Object(map)) => map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        _ => BTreeMap::new(),
    }
}

fn exception_text(value: Option<&Value>) -> Option<String> {
    let value = value?;
    match value {
        Value::Null => None,
        Value::String(s) if s.trim().is_empty() => None,
        Value::String(s) => Some(s.clone()),
        Value::Object(map) => {
            let typ = map
                .get("Type")
                .or_else(|| map.get("type"))
                .and_then(|v| v.as_str())
                .unwrap_or("Exception");
            let message = map
                .get("Message")
                .or_else(|| map.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let stack = map
                .get("StackTrace")
                .or_else(|| map.get("stackTrace"))
                .or_else(|| map.get("Stack"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let mut text = if message.is_empty() {
                typ.to_string()
            } else {
                format!("{typ}: {message}")
            };
            if !stack.is_empty() {
                text.push('\n');
                text.push_str(stack);
            }
            if let Some(inner) = map.get("Inner").or_else(|| map.get("InnerException")) {
                if let Some(inner_text) = exception_text(Some(inner)) {
                    text.push_str("\n---> ");
                    text.push_str(&inner_text);
                }
            }
            Some(text)
        }
        other => Some(other.to_string()),
    }
}

fn event_timestamp(obj: &Map<String, Value>) -> Option<DateTime<FixedOffset>> {
    let text = string_field(obj, &["TimestampUtc", "Timestamp"])?;
    let parsed = DateTime::parse_from_rfc3339(text).ok()?;
    Some(parsed.with_timezone(&Utc).fixed_offset())
}

fn string_field<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = obj
            .get(*key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            return Some(s);
        }
    }
    None
}

fn prop_string(properties: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    properties.get(key).and_then(|v| match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

/// Rank related Blackbox events: request → security → DB → exception → response.
pub fn blackbox_stage(entry: &LogEntry) -> u8 {
    let collection = entry
        .properties
        .get("Collection")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match collection {
        "api_requests" if entry.status_code().is_some() => 4,
        "api_requests" => 0,
        "security_events" => 1,
        "database_operations" => 2,
        "api_exceptions" => 3,
        "performance_metrics" => 5,
        _ => 6,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(collection: &str, doc: &Value) -> LogEntry {
        let mut obj = doc.as_object().unwrap().clone();
        obj.insert("Collection".into(), json!(collection));
        map_event(&obj, Arc::new(PathBuf::from("blackbox-20261230.json")), 0)
    }

    #[test]
    fn maps_encrypted_api_request_after_decrypt() {
        let doc = json!({
            "Collection": "api_requests",
            "EventId": "a1b2c3d4e5f64789a1b2c3d4e5f64789",
            "TimestampUtc": "2026-12-24T08:00:00Z",
            "Severity": "Information",
            "TraceId": "trace-abc",
            "Method": "POST",
            "Path": "/Auth/Account/Login",
            "StatusCode": 200,
            "Enc": {
                "v": 1,
                "alg": "A256GCM",
                "nonce": "ERERERERERERERER",
                "data": "Y70PYO2paajpADN2MjqpgfYZIyi7WsJIm+gUMicpqMunmT+26jjr1H65vZBAZISf99QQBsLkTvboCfHiXYaw2Q91MC5NVIgZk8vNkFqL69Y55V9A4DyoXHqGrqyE4/Qw6/2NscmYM8hs1cTgwDPMcRnun6rAqi0li1PAmAl9qegUkbjm2cUka+Hl5hMxXPo8X6VB1JkcqX+WenPjW9GiR3bK6Ok8+NciQLko6gSL1qlaL8W3L5huX0hqmiEZ6WXmc4OZowpUhsKx/bw45+b7oHgBiJy+HgpN8n/J/LfY91y26+ZMaa3ucPM6P4fgiSuFeA=="
            }
        });
        let read = |key: &str| {
            let mut obj = doc.as_object().unwrap().clone();
            assert!(is_blackbox_event(&obj));
            map_line(&mut obj, key, Arc::new(PathBuf::from("a.json")), 0)
        };

        let locked = read("");
        assert_eq!(locked.status_code(), Some(200));
        assert!(locked.properties.contains_key("DecryptError"));
        assert!(!locked.properties.contains_key("RequestBody"));

        let entry = read("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=");
        assert_eq!(entry.trace_id.as_deref(), Some("trace-abc"));
        assert_eq!(
            entry.properties.get("RequestBody").and_then(|v| v.as_str()),
            Some("{\"password\":\"secret\"}")
        );
        assert!(entry.raw_line.contains("password"));
        assert!(!entry.raw_line.contains("Enc"));
    }

    #[test]
    fn maps_api_request_fields() {
        let doc = json!({
            "Timestamp": "2026-12-24T08:00:00Z",
            "Severity": "Information",
            "Application": "OttoAPI",
            "Environment": "Development",
            "TenantId": "tenant-1",
            "UserId": "user-9",
            "RequestId": "req-1",
            "TraceId": "trace-abc",
            "RequestMethod": "POST",
            "RequestPath": "/Auth/Account/Login",
            "QueryString": "?x=1",
            "StatusCode": 200,
            "Duration": 42.5,
            "Operation": "POST /Auth/Account/Login"
        });
        let entry = event("api_requests", &doc);
        assert_eq!(entry.trace_id.as_deref(), Some("trace-abc"));
        assert_eq!(entry.request_method(), Some("POST"));
        assert_eq!(entry.request_path_base(), Some("/Auth/Account/Login"));
        assert_eq!(entry.status_code(), Some(200));
        assert!((entry.elapsed_ms().unwrap() - 42.5).abs() < 0.001);
        assert_eq!(
            entry.properties.get("TenantId").and_then(|v| v.as_str()),
            Some("tenant-1")
        );
        assert_eq!(
            entry.properties.get("UserId").and_then(|v| v.as_str()),
            Some("user-9")
        );
        assert_eq!(
            entry.properties.get("Collection").and_then(|v| v.as_str()),
            Some("api_requests")
        );
        assert!(entry.request_id() == Some("req-1"));
    }

    #[test]
    fn maps_exception_object_and_database_operation() {
        let ex = json!({
            "Timestamp": "2026-12-24T08:00:01Z",
            "Severity": "Error",
            "TraceId": "trace-abc",
            "Exception": {
                "Type": "System.InvalidOperationException",
                "Message": "boom",
                "StackTrace": "   at Foo.Bar()",
                "Inner": { "Type": "System.Exception", "Message": "inner" }
            }
        });
        let entry = event("api_exceptions", &ex);
        assert_eq!(entry.level.as_str(), "Error");
        let text = entry.exception.unwrap();
        assert!(text.contains("System.InvalidOperationException: boom"));
        assert!(text.contains("at Foo.Bar()"));
        assert!(text.contains("inner"));

        let db = json!({
            "Timestamp": "2026-12-24T08:00:00.500Z",
            "Severity": "Information",
            "TraceId": "trace-abc",
            "StoredProcedure": "dbo.GetClient",
            "DurationMs": 12.0,
            "TenantId": "tenant-1"
        });
        let db_entry = event("database_operations", &db);
        assert_eq!(db_entry.request_path(), Some("dbo.GetClient"));
        assert!((db_entry.elapsed_ms().unwrap() - 12.0).abs() < 0.001);
        assert_eq!(db_entry.message, "dbo.GetClient");
    }

    #[test]
    fn client_ip_is_the_caller_and_the_proxy_is_kept() {
        let map = |doc: Value| event("api_requests", &doc);
        let cloudflare = map(json!({
            "ClientIp": "172.68.0.1",
            "ForwardedFor": "198.51.100.1",
            "RequestHeaders": { "cf-connecting-ip": "203.0.113.5" }
        }));
        assert_eq!(cloudflare.source_ip(), Some("203.0.113.5"));
        assert_eq!(cloudflare.properties["ClientIp"], "203.0.113.5");
        assert_eq!(cloudflare.properties["ProxyIp"], "172.68.0.1");

        let forwarded =
            map(json!({ "ClientIp": "10.0.0.4", "ForwardedFor": "203.0.113.5:51000, 172.68.0.1" }));
        assert_eq!(forwarded.source_ip(), Some("203.0.113.5"));

        let quoted = map(json!({ "Properties": { "ClientIp": "\"203.0.113.5\"" } }));
        assert_eq!(quoted.properties["ClientIp"], "203.0.113.5");
        assert!(!quoted.properties.contains_key("ProxyIp"));

        let server_only = map(json!({ "Server": "WEB01" }));
        assert_eq!(server_only.source_ip(), None);
        assert_eq!(server_only.server_name(), Some("WEB01"));
    }

    #[test]
    fn lost_browser_exception_says_what_is_known() {
        let entry = event(
            "api_exceptions",
            &json!({
                "Severity": "Error",
                "Message": "HTTP POST /Auth/Account/Login",
                "StatusCode": 503,
                "Exception": "[object Object]"
            }),
        );
        assert_eq!(
            entry.exception.as_deref(),
            Some("Error details were not recorded: HTTP 503, HTTP POST /Auth/Account/Login")
        );
        assert!(entry.raw_line.contains("[object Object]"));
    }

    #[test]
    fn maps_critical_severity_to_fatal() {
        let doc = json!({
            "Timestamp": "2026-12-24T08:00:00Z",
            "Severity": "Critical",
            "TraceId": "t"
        });
        let entry = event("api_exceptions", &doc);
        assert_eq!(entry.level.as_str(), "Fatal");
    }

    #[test]
    fn related_stage_order_is_request_security_db_exception_response() {
        let request = event(
            "api_requests",
            &json!({"Timestamp":"2026-12-24T08:00:00Z","RequestMethod":"GET","RequestPath":"/x","TraceId":"t"}),
        );
        let response = event(
            "api_requests",
            &json!({"Timestamp":"2026-12-24T08:00:03Z","RequestMethod":"GET","RequestPath":"/x","StatusCode":500,"TraceId":"t"}),
        );
        let security = event(
            "security_events",
            &json!({"Timestamp":"2026-12-24T08:00:01Z","TraceId":"t","Operation":"Authorize"}),
        );
        assert!(blackbox_stage(&request) < blackbox_stage(&security));
        assert!(blackbox_stage(&security) < blackbox_stage(&response));
    }
}
