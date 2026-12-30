//! Map Serilog CLEF / JSON events onto Blackbox documents.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use uuid::Uuid;

pub const COL_API_REQUESTS: &str = "api_requests";
pub const COL_API_EXCEPTIONS: &str = "api_exceptions";
pub const COL_DATABASE: &str = "database_operations";
pub const COL_SECURITY: &str = "security_events";
pub const COL_METRICS: &str = "performance_metrics";

pub fn collection_for(category: &str) -> &'static str {
    match category {
        "exception" => COL_API_EXCEPTIONS,
        "database" => COL_DATABASE,
        "security" => COL_SECURITY,
        "performance" => COL_METRICS,
        _ => COL_API_REQUESTS,
    }
}

pub fn is_ingest_event(event: &Value) -> bool {
    let path = string_field(event, &["Path", "RequestPath", "path", "requestPath"]).unwrap_or_default();
    let url = string_field(event, &["Url", "url"]).unwrap_or_default();
    let message = string_field(event, &["@m", "Message", "message"]).unwrap_or_default();
    let hay = format!("{path} {url} {message}").to_ascii_lowercase();
    hay.contains("/v1/events")
        || hay.contains("/v1/clef")
        || hay.contains("/blackbox/")
        || (hay.contains("/health") && hay.contains("blackbox"))
        || hay.contains(":4319")
}

pub fn to_blackbox_document(event: &Value) -> Result<(String, Map<String, Value>), String> {
    let obj = event
        .as_object()
        .ok_or_else(|| "Blackbox event must be a JSON object.".to_string())?;

    let mut doc = Map::new();
    let event_id = string_field(event, &["EventId", "eventId"])
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
    doc.insert("EventId".into(), Value::String(event_id));

    let timestamp = string_field(event, &["TimestampUtc", "@t", "Timestamp", "timestamp"])
        .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);
    doc.insert(
        "TimestampUtc".into(),
        Value::String(timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
    );

    let severity = string_field(event, &["Severity", "@l", "Level", "level"])
        .unwrap_or_else(|| "Information".into());
    doc.insert("Severity".into(), Value::String(severity));

    copy_string(&mut doc, event, "Application", &["Application", "application"]);
    copy_string(&mut doc, event, "ApiSurface", &["ApiSurface", "apiSurface"]);
    copy_string(&mut doc, event, "Environment", &["Environment", "environment"]);
    let server = string_field(event, &["Server", "MachineName", "server"])
        .unwrap_or_else(|| hostname());
    doc.insert("Server".into(), Value::String(server));

    copy_string(&mut doc, event, "TenantId", &["TenantId", "tenantId"]);
    copy_string(&mut doc, event, "UserId", &["UserId", "userId"]);
    copy_string(&mut doc, event, "RequestId", &["RequestId", "requestId"]);
    let trace = string_field(event, &["TraceId", "@tr", "traceId"]);
    if let Some(trace) = trace {
        doc.insert("TraceId".into(), Value::String(trace));
    }
    copy_string(&mut doc, event, "Operation", &["Operation", "SourceContext", "operation"]);
    copy_string(&mut doc, event, "ClientIp", &["ClientIp", "clientIp"]);
    copy_string(&mut doc, event, "ForwardedFor", &["ForwardedFor"]);
    copy_string(&mut doc, event, "UserAgent", &["UserAgent"]);
    copy_string(&mut doc, event, "Host", &["Host"]);
    copy_string(&mut doc, event, "Scheme", &["Scheme"]);
    copy_string(&mut doc, event, "Method", &["Method", "RequestMethod", "method"]);
    copy_string(
        &mut doc,
        event,
        "Path",
        &["Path", "RequestPath", "path", "requestPath"],
    );
    copy_string(&mut doc, event, "Route", &["Route"]);
    copy_string(&mut doc, event, "Query", &["Query", "QueryString"]);
    copy_string(&mut doc, event, "Url", &["Url", "url"]);
    copy_string(
        &mut doc,
        event,
        "Message",
        &["Message", "@m", "@mt", "message"],
    );
    copy_string(&mut doc, event, "RequestBody", &["RequestBody", "requestBody"]);
    copy_string(&mut doc, event, "ResponseBody", &["ResponseBody", "responseBody"]);
    copy_string(&mut doc, event, "SqlCommandText", &["SqlCommandText"]);
    copy_string(&mut doc, event, "SqlCommandType", &["SqlCommandType"]);
    copy_string(&mut doc, event, "SqlDatabase", &["SqlDatabase"]);
    copy_string(&mut doc, event, "StoredProcedure", &["StoredProcedure"]);
    copy_string(
        &mut doc,
        event,
        "AuthenticationScheme",
        &["AuthenticationScheme"],
    );

    copy_value(&mut doc, event, "DurationMs", &["DurationMs", "Elapsed"]);
    copy_value(&mut doc, event, "StatusCode", &["StatusCode", "statusCode"]);
    copy_value(&mut doc, event, "RequestSize", &["RequestSize"]);
    copy_value(&mut doc, event, "ResponseSize", &["ResponseSize"]);
    copy_value(&mut doc, event, "Authenticated", &["Authenticated"]);
    copy_value(&mut doc, event, "Success", &["Success"]);
    copy_value(&mut doc, event, "RequestHeaders", &["RequestHeaders"]);
    copy_value(&mut doc, event, "ResponseHeaders", &["ResponseHeaders"]);
    copy_value(&mut doc, event, "RouteValues", &["RouteValues"]);
    copy_value(&mut doc, event, "SqlParameters", &["SqlParameters"]);
    copy_value(&mut doc, event, "Exception", &["Exception", "@x"]);

    let mut properties = Map::new();
    if let Some(Value::Object(existing)) = obj.get("Properties").or_else(|| obj.get("properties")) {
        properties.extend(existing.clone());
    }
    for (key, value) in obj {
        if is_reserved(key) {
            continue;
        }
        properties.entry(key.clone()).or_insert_with(|| value.clone());
    }
    if !properties.is_empty() {
        doc.insert("Properties".into(), Value::Object(properties));
    }

    let mut category = string_field(event, &["EventCategory", "Category", "category"])
        .unwrap_or_else(|| "application".into());
    if category == "application" {
        if doc.contains_key("Exception") || obj.contains_key("@x") {
            category = "exception".into();
        } else if doc.contains_key("Path") && doc.contains_key("StatusCode") {
            category = "api_request".into();
        }
    }
    doc.insert("EventCategory".into(), Value::String(category.clone()));
    let collection = collection_for(&category).to_string();
    doc.insert("Collection".into(), Value::String(collection.clone()));
    Ok((collection, doc))
}

fn is_reserved(key: &str) -> bool {
    matches!(
        key,
        "@t" | "@m"
            | "@mt"
            | "@l"
            | "@x"
            | "@tr"
            | "@sp"
            | "EventId"
            | "TimestampUtc"
            | "Timestamp"
            | "Severity"
            | "Level"
            | "Application"
            | "Environment"
            | "Server"
            | "Collection"
            | "EventCategory"
            | "TraceId"
            | "Message"
            | "Properties"
            | "Enc"
    )
}

fn copy_string(doc: &mut Map<String, Value>, event: &Value, dest: &str, keys: &[&str]) {
    if let Some(value) = string_field(event, keys) {
        if !value.is_empty() {
            doc.insert(dest.into(), Value::String(value));
        }
    }
}

fn copy_value(doc: &mut Map<String, Value>, event: &Value, dest: &str, keys: &[&str]) {
    for key in keys {
        if let Some(value) = event.get(*key) {
            if !value.is_null() {
                doc.insert(dest.into(), value.clone());
                return;
            }
        }
        if let Some(props) = event.get("Properties").and_then(|v| v.get(*key)) {
            if !props.is_null() {
                doc.insert(dest.into(), props.clone());
                return;
            }
        }
    }
}

fn string_field(event: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = event.get(*key) {
            if let Some(text) = value_to_string(value) {
                return Some(text);
            }
        }
        if let Some(props) = event.get("Properties") {
            if let Some(value) = props.get(*key) {
                if let Some(text) = value_to_string(value) {
                    return Some(text);
                }
            }
        }
    }
    None
}

fn value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn maps_clef_http_event() {
        let event = json!({
            "@t": "2026-12-28T05:00:00.000Z",
            "@l": "Information",
            "@mt": "HTTP {RequestMethod} {RequestPath}",
            "@m": "HTTP GET /orders",
            "RequestMethod": "GET",
            "RequestPath": "/orders",
            "StatusCode": 200,
            "TraceId": "abc",
            "Application": "Checkout.Ui",
            "EventCategory": "api_request"
        });
        let (collection, doc) = to_blackbox_document(&event).unwrap();
        assert_eq!(collection, "api_requests");
        assert_eq!(doc["Path"], "/orders");
        assert_eq!(doc["Method"], "GET");
        assert_eq!(doc["TraceId"], "abc");
        assert_eq!(doc["Application"], "Checkout.Ui");
    }

    #[test]
    fn ingest_paths_are_detected() {
        let event = json!({ "Path": "/v1/events", "Message": "POST /v1/events" });
        assert!(is_ingest_event(&event));
        let real = json!({ "Path": "/Auth/Account/Login", "Message": "HTTP POST /Auth/Account/Login" });
        assert!(!is_ingest_event(&real));
    }
}
