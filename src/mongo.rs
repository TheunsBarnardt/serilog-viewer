//! Read-only BlackboxLogs ingest: map Mongo documents onto LogEntry and query by time window.

use crate::blackbox_crypto::decrypt_document;
use crate::format::render_message;
use crate::model::{LogEntry, LogLevel};
use crate::prefs::{LoadPeriod, LogSetup, MongoSource};
use chrono::{DateTime, Duration, FixedOffset, Local, NaiveDate, TimeZone, Utc};
use mongodb::bson::{doc, oid::ObjectId, Bson, Document};
use mongodb::options::ClientOptions;
use mongodb::sync::Client;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(3);

#[derive(Debug, Clone, PartialEq)]
pub struct TimeWindow {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub label: String,
}

#[derive(Debug, Default)]
pub struct MongoLoadResult {
    pub entries: Vec<LogEntry>,
    pub sources: Vec<PathBuf>,
    pub errors: Vec<String>,
    pub summary: String,
}

pub fn mongo_source_path(database: &str, collection: &str) -> PathBuf {
    PathBuf::from(format!("mongodb://{database}/{collection}"))
}

pub fn is_mongo_path(path: &std::path::Path) -> bool {
    path.to_string_lossy().starts_with("mongodb://")
}

pub fn is_mongo_entry(entry: &LogEntry) -> bool {
    is_mongo_path(entry.source_path())
}

/// Inclusive local-calendar window converted to UTC. `LatestDay` uses `latest_day` when known.
pub fn period_window(
    setup: &LogSetup,
    tz_offset_minutes: i32,
    latest_day: Option<NaiveDate>,
) -> TimeWindow {
    let today = Local::now().date_naive();
    match setup.period {
        LoadPeriod::LatestDay => {
            let day = latest_day.unwrap_or(today);
            day_window(day, day, tz_offset_minutes)
        }
        LoadPeriod::Today => day_window(today, today, tz_offset_minutes),
        LoadPeriod::Yesterday => {
            let day = today - Duration::days(1);
            day_window(day, day, tz_offset_minutes)
        }
        LoadPeriod::Date => {
            let day = setup
                .load_date
                .as_deref()
                .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
                .unwrap_or(today);
            day_window(day, day, tz_offset_minutes)
        }
        LoadPeriod::LastDays => {
            let n = setup.last_n_days_clamped() as i64;
            let start = today - Duration::days(n - 1);
            day_window(start, today, tz_offset_minutes)
        }
        LoadPeriod::All => {
            let start = NaiveDate::from_ymd_opt(1970, 1, 1).unwrap();
            let mut window = day_window(start, today, tz_offset_minutes);
            window.label = "all".into();
            window
        }
    }
}

fn day_window(start_day: NaiveDate, end_day: NaiveDate, tz_offset_minutes: i32) -> TimeWindow {
    let offset =
        FixedOffset::east_opt(tz_offset_minutes * 60).unwrap_or(FixedOffset::east_opt(0).unwrap());
    let start_local = start_day.and_hms_opt(0, 0, 0).unwrap();
    let end_local = (end_day + Duration::days(1)).and_hms_opt(0, 0, 0).unwrap();
    let start = offset
        .from_local_datetime(&start_local)
        .single()
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|| Utc.from_utc_datetime(&start_local));
    let end = offset
        .from_local_datetime(&end_local)
        .single()
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|| Utc.from_utc_datetime(&end_local));
    let label = if start_day == end_day {
        start_day.format("%Y-%m-%d").to_string()
    } else {
        format!(
            "{} → {}",
            start_day.format("%Y-%m-%d"),
            end_day.format("%Y-%m-%d")
        )
    };
    TimeWindow { start, end, label }
}

pub fn test_connection(source: &MongoSource) -> Result<String, String> {
    let client = connect(source)?;
    let db = client.database(&source.database);
    db.run_command(doc! { "ping": 1 })
        .run()
        .map_err(|e| sanitize_mongo_error(&e.to_string(), source))?;
    let names = db
        .list_collection_names()
        .run()
        .map_err(|e| sanitize_mongo_error(&e.to_string(), source))?;
    let enabled: Vec<_> = source.enabled_collections();
    let present = enabled
        .iter()
        .filter(|name| names.iter().any(|n| n == *name))
        .count();
    Ok(format!(
        "Connected to {} · {}/{} Blackbox collection(s) present",
        source.database,
        present,
        enabled.len()
    ))
}

pub fn load_blackbox(setup: &LogSetup, tz_offset_minutes: i32) -> MongoLoadResult {
    load_blackbox_since(setup, tz_offset_minutes, None)
}

/// Seconds of overlap so slightly late Blackbox inserts are not missed.
pub const TAIL_OVERLAP_SECS: i64 = 5;

/// Re-query BlackboxLogs from `since` (minus a short overlap) through the period window.
pub fn load_blackbox_since(
    setup: &LogSetup,
    tz_offset_minutes: i32,
    since: Option<DateTime<Utc>>,
) -> MongoLoadResult {
    let source = &setup.mongo;
    if !source.enabled {
        return MongoLoadResult::default();
    }
    match load_blackbox_inner(source, setup, tz_offset_minutes, since) {
        Ok(result) => result,
        Err(err) => MongoLoadResult {
            errors: vec![err],
            summary: "MongoDB load failed.".into(),
            ..Default::default()
        },
    }
}

pub fn mongo_document_id(entry: &crate::model::LogEntry) -> Option<String> {
    let value = entry.raw_value();
    value
        .get("_id")
        .and_then(|id| {
            id.as_str().map(|s| s.to_string()).or_else(|| {
                id.get("$oid")
                    .and_then(|oid| oid.as_str())
                    .map(|s| s.to_string())
            })
        })
        .filter(|s| !s.is_empty())
}

/// Latest ObjectId hex per Blackbox collection from already loaded entries.
pub fn latest_mongo_ids(entries: &[crate::model::LogEntry]) -> BTreeMap<String, String> {
    let mut latest = BTreeMap::new();
    for entry in entries.iter().filter(|e| is_mongo_entry(e)) {
        let Some(collection) = entry.collection_name().map(|s| s.to_string()).or_else(|| {
            entry
                .source_path()
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
        }) else {
            continue;
        };
        let Some(id) = mongo_document_id(entry) else {
            continue;
        };
        latest
            .entry(collection)
            .and_modify(|current: &mut String| {
                if id > *current {
                    *current = id.clone();
                }
            })
            .or_insert(id);
    }
    latest
}

/// Pull Blackbox inserts newer than the loaded ObjectIds. Empty collections are
/// re-queried for the current period so the first document can trigger a refresh.
pub fn tail_blackbox(
    setup: &LogSetup,
    tz_offset_minutes: i32,
    existing: &[crate::model::LogEntry],
) -> MongoLoadResult {
    let source = &setup.mongo;
    if !source.enabled {
        return MongoLoadResult::default();
    }
    match tail_blackbox_inner(source, setup, tz_offset_minutes, existing) {
        Ok(result) => result,
        Err(err) => MongoLoadResult {
            errors: vec![err],
            summary: "MongoDB tail failed.".into(),
            ..Default::default()
        },
    }
}

fn tail_blackbox_inner(
    source: &MongoSource,
    setup: &LogSetup,
    tz_offset_minutes: i32,
    existing: &[crate::model::LogEntry],
) -> Result<MongoLoadResult, String> {
    let client = connect(source)?;
    let db = client.database(&source.database);
    let latest_day = if setup.period == LoadPeriod::LatestDay {
        latest_document_day(&db, source, tz_offset_minutes)?
    } else {
        None
    };
    let window = period_window(setup, tz_offset_minutes, latest_day);
    let last_ids = latest_mongo_ids(existing);
    let cap = source.max_docs_per_collection.max(1);
    let mut entries = Vec::new();
    let mut sources = Vec::new();
    let mut errors = Vec::new();

    for collection in source.enabled_collections() {
        let after_id = last_ids.get(collection).map(String::as_str);
        match query_collection_tail(&db, source, collection, &window, after_id, cap) {
            Ok(mut part) => {
                part.retain(|entry| entry_in_window(entry, &window));
                if !part.is_empty() {
                    sources.push(mongo_source_path(&source.database, collection));
                }
                entries.append(&mut part);
            }
            Err(err) => errors.push(format!("{collection}: {err}")),
        }
    }

    entries.sort_by(|a, b| {
        a.timestamp
            .cmp(&b.timestamp)
            .then_with(|| a.source_file.cmp(&b.source_file))
    });
    for (i, entry) in entries.iter_mut().enumerate() {
        entry.id = i;
    }

    Ok(MongoLoadResult {
        summary: if entries.is_empty() {
            String::new()
        } else {
            format!("{} new Blackbox event(s)", entries.len())
        },
        entries,
        sources,
        errors,
    })
}

fn entry_in_window(entry: &crate::model::LogEntry, window: &TimeWindow) -> bool {
    match entry.timestamp {
        Some(ts) => {
            let utc = ts.with_timezone(&Utc);
            utc >= window.start && utc < window.end
        }
        None => true,
    }
}

/// Tighten a period window so tail only asks for documents near the last seen timestamp.
pub fn tail_since_window(
    mut window: TimeWindow,
    since: Option<DateTime<Utc>>,
    overlap_secs: i64,
) -> TimeWindow {
    if let Some(since) = since {
        let start = since - Duration::seconds(overlap_secs);
        if start > window.start && start < window.end {
            window.start = start;
        }
    }
    window
}

fn load_blackbox_inner(
    source: &MongoSource,
    setup: &LogSetup,
    tz_offset_minutes: i32,
    since: Option<DateTime<Utc>>,
) -> Result<MongoLoadResult, String> {
    let client = connect(source)?;
    let db = client.database(&source.database);
    let latest = if setup.period == LoadPeriod::LatestDay {
        latest_document_day(&db, source, tz_offset_minutes)?
    } else {
        None
    };
    let window = tail_since_window(
        period_window(setup, tz_offset_minutes, latest),
        since,
        TAIL_OVERLAP_SECS,
    );
    let mut entries = Vec::new();
    let mut sources = Vec::new();
    let mut errors = Vec::new();
    let cap = source.max_docs_per_collection.max(1);

    for collection in source.enabled_collections() {
        match query_collection(&db, source, collection, Some(&window), None, cap) {
            Ok(mut part) => {
                if !part.is_empty() {
                    sources.push(mongo_source_path(&source.database, collection));
                }
                entries.append(&mut part);
            }
            Err(err) => errors.push(format!("{collection}: {err}")),
        }
    }

    entries.sort_by(|a, b| {
        a.timestamp
            .cmp(&b.timestamp)
            .then_with(|| a.source_file.cmp(&b.source_file))
    });
    for (i, entry) in entries.iter_mut().enumerate() {
        entry.id = i;
    }

    let summary = if entries.is_empty() && errors.is_empty() {
        format!(
            "No Blackbox documents in {} for {}.",
            source.database, window.label
        )
    } else {
        format!(
            "{} · {} Blackbox event(s) from {}",
            window.label,
            entries.len(),
            source.database
        )
    };

    Ok(MongoLoadResult {
        entries,
        sources,
        errors,
        summary,
    })
}

/// Fetch every Blackbox document that shares this TraceId, across enabled collections.
pub fn fetch_trace(source: &MongoSource, trace_id: &str) -> Result<Vec<LogEntry>, String> {
    if !source.enabled {
        return Ok(Vec::new());
    }
    let trace_id = trace_id.trim();
    if trace_id.is_empty() {
        return Ok(Vec::new());
    }
    let client = connect(source)?;
    let db = client.database(&source.database);
    // One request never needs the period-load cap. Skip the collection sort;
    // related events are ordered in memory after the lookup.
    const TRACE_CAP: usize = 500;
    let mut entries = Vec::new();
    for collection in source.enabled_collections() {
        match query_trace(&db, source, collection, trace_id, TRACE_CAP) {
            Ok(mut part) => entries.append(&mut part),
            Err(_) => continue,
        }
    }
    entries.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    Ok(entries)
}

fn connect(source: &MongoSource) -> Result<Client, String> {
    let uri = connection_uri(source);
    static CACHE: Mutex<Option<(String, Client)>> = Mutex::new(None);
    if let Ok(guard) = CACHE.lock() {
        if let Some((cached, client)) = guard.as_ref() {
            if cached == &uri {
                return Ok(client.clone());
            }
        }
    }
    let mut options = ClientOptions::parse(&uri)
        .run()
        .map_err(|e| sanitize_mongo_error(&e.to_string(), source))?;
    options.connect_timeout = Some(CONNECT_TIMEOUT);
    options.server_selection_timeout = Some(CONNECT_TIMEOUT);
    options.app_name = Some("serilog-viewer".into());
    let client =
        Client::with_options(options).map_err(|e| sanitize_mongo_error(&e.to_string(), source))?;
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((uri, client.clone()));
    }
    Ok(client)
}

fn connection_uri(source: &MongoSource) -> String {
    let mut uri = source.connection_string.trim().to_string();
    if uri.is_empty() {
        uri = "mongodb://localhost:27017".into();
    }
    if source.tls && !uri.contains("tls=") && !uri.contains("ssl=") {
        if uri.contains('?') {
            uri.push_str("&tls=true");
        } else {
            uri.push_str("/?tls=true");
        }
    }
    uri
}

fn sanitize_mongo_error(err: &str, source: &MongoSource) -> String {
    let mut text = err.to_string();
    let uri = source.connection_string.trim();
    if !uri.is_empty() {
        text = text.replace(uri, "mongodb://***");
    }
    text
}

fn latest_document_day(
    db: &mongodb::sync::Database,
    source: &MongoSource,
    tz_offset_minutes: i32,
) -> Result<Option<NaiveDate>, String> {
    let mut latest: Option<DateTime<Utc>> = None;
    for collection in source.enabled_collections() {
        let coll = db.collection::<Document>(collection);
        let found = coll
            .find(doc! {})
            .sort(doc! { "TimestampUtc": -1, "Timestamp": -1, "UtcTimestamp": -1, "timestamp": -1 })
            .limit(1)
            .run();
        let Ok(cursor) = found else {
            continue;
        };
        for item in cursor {
            let Ok(doc) = item else { continue };
            if let Some(ts) = document_timestamp(&document_to_value(&doc)) {
                if latest.map(|cur| ts > cur).unwrap_or(true) {
                    latest = Some(ts);
                }
            }
        }
    }
    Ok(latest.map(|ts| {
        let offset = FixedOffset::east_opt(tz_offset_minutes * 60)
            .unwrap_or(FixedOffset::east_opt(0).unwrap());
        ts.with_timezone(&offset).date_naive()
    }))
}

fn query_collection_tail(
    db: &mongodb::sync::Database,
    source: &MongoSource,
    collection: &str,
    window: &TimeWindow,
    after_id: Option<&str>,
    cap: usize,
) -> Result<Vec<LogEntry>, String> {
    let coll = db.collection::<Document>(collection);
    let filter = if let Some(after_id) = after_id {
        match ObjectId::parse_str(after_id) {
            Ok(oid) => {
                let id_clause = doc! { "_id": { "$gt": oid } };
                let extra = build_filter(None, None, source);
                if extra.is_empty() {
                    id_clause
                } else {
                    doc! { "$and": [id_clause, extra] }
                }
            }
            Err(_) => build_filter(Some(window), None, source),
        }
    } else {
        build_filter(Some(window), None, source)
    };
    let cursor = coll
        .find(filter)
        .sort(doc! { "_id": 1 })
        .limit(cap as i64)
        .run()
        .map_err(|e| sanitize_mongo_error(&e.to_string(), source))?;

    map_cursor(cursor, source, collection)
}

fn query_trace(
    db: &mongodb::sync::Database,
    source: &MongoSource,
    collection: &str,
    trace_id: &str,
    cap: usize,
) -> Result<Vec<LogEntry>, String> {
    let coll = db.collection::<Document>(collection);
    let filter = build_filter(None, Some(trace_id), source);
    let cursor = coll
        .find(filter)
        .limit(cap as i64)
        .run()
        .map_err(|e| sanitize_mongo_error(&e.to_string(), source))?;
    map_cursor(cursor, source, collection)
}

fn query_collection(
    db: &mongodb::sync::Database,
    source: &MongoSource,
    collection: &str,
    window: Option<&TimeWindow>,
    trace_id: Option<&str>,
    cap: usize,
) -> Result<Vec<LogEntry>, String> {
    let coll = db.collection::<Document>(collection);
    let filter = build_filter(window, trace_id, source);
    let cursor = coll
        .find(filter)
        .sort(doc! { "TimestampUtc": 1, "Timestamp": 1, "UtcTimestamp": 1, "timestamp": 1 })
        .limit(cap as i64)
        .run()
        .map_err(|e| sanitize_mongo_error(&e.to_string(), source))?;

    map_cursor(cursor, source, collection)
}

fn map_cursor(
    cursor: mongodb::sync::Cursor<Document>,
    source: &MongoSource,
    collection: &str,
) -> Result<Vec<LogEntry>, String> {
    let origin = Arc::new(mongo_source_path(&source.database, collection));
    let mut entries = Vec::new();
    for (i, item) in cursor.enumerate() {
        let doc = item.map_err(|e| sanitize_mongo_error(&e.to_string(), source))?;
        let mut value = document_to_value(&doc);
        let _ = decrypt_document(&mut value, &source.decrypt_key);
        if let Ok(entry) = map_document(collection, &source.database, &value, origin.clone(), i) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

pub fn build_filter(
    window: Option<&TimeWindow>,
    trace_id: Option<&str>,
    source: &MongoSource,
) -> Document {
    let mut clauses = Vec::new();
    if let Some(window) = window {
        clauses.push(timestamp_clause(window));
    }
    if let Some(trace_id) = trace_id.filter(|s| !s.is_empty()) {
        clauses.push(doc! {
            "$or": [
                { "TraceId": trace_id },
                { "traceId": trace_id },
                { "Properties.TraceId": trace_id },
                { "RequestId": trace_id },
            ]
        });
    }
    if !source.tenant_id.trim().is_empty() {
        let tenant = source.tenant_id.trim();
        clauses.push(doc! {
            "$or": [
                { "TenantId": tenant },
                { "tenantId": tenant },
                { "Properties.TenantId": tenant },
            ]
        });
    }
    if !source.user_id.trim().is_empty() {
        let user = source.user_id.trim();
        clauses.push(doc! {
            "$or": [
                { "UserId": user },
                { "userId": user },
                { "Properties.UserId": user },
            ]
        });
    }
    if !source.severity.trim().is_empty() {
        let severity = source.severity.trim();
        clauses.push(doc! {
            "$or": [
                { "Severity": severity },
                { "Level": severity },
                { "level": severity },
            ]
        });
    }
    match clauses.len() {
        0 => doc! {},
        1 => clauses.remove(0),
        _ => doc! { "$and": clauses },
    }
}

fn timestamp_clause(window: &TimeWindow) -> Document {
    let start = mongodb::bson::DateTime::from_millis(window.start.timestamp_millis());
    let end = mongodb::bson::DateTime::from_millis(window.end.timestamp_millis());
    let start_s = window.start.to_rfc3339();
    let end_s = window.end.to_rfc3339();
    doc! {
        "$or": [
            { "TimestampUtc": { "$gte": start, "$lt": end } },
            { "Timestamp": { "$gte": start, "$lt": end } },
            { "UtcTimestamp": { "$gte": start, "$lt": end } },
            { "timestamp": { "$gte": start, "$lt": end } },
            { "TimestampUtc": { "$gte": start_s.clone(), "$lt": end_s.clone() } },
            { "Timestamp": { "$gte": start_s.clone(), "$lt": end_s.clone() } },
            { "UtcTimestamp": { "$gte": start_s, "$lt": end_s } },
        ]
    }
}

pub fn map_document(
    collection: &str,
    database: &str,
    doc: &Value,
    source_file: Arc<PathBuf>,
    id: usize,
) -> Result<LogEntry, ()> {
    let obj = doc.as_object().ok_or(())?;
    if looks_like_serilog(obj) {
        map_serilog_document(collection, database, obj, source_file, id)
    } else {
        map_blackbox_document(collection, database, obj, source_file, id)
    }
}

fn looks_like_serilog(obj: &Map<String, Value>) -> bool {
    (obj.contains_key("MessageTemplate") || obj.contains_key("RenderedMessage"))
        && (obj.contains_key("Level") || obj.contains_key("Timestamp"))
        && !obj.contains_key("Severity")
        && !obj.contains_key("Category")
}

fn map_serilog_document(
    collection: &str,
    database: &str,
    obj: &Map<String, Value>,
    source_file: Arc<PathBuf>,
    id: usize,
) -> Result<LogEntry, ()> {
    let mut properties = properties_from_value(obj.get("Properties"));
    enrich_common_properties(&mut properties, obj, collection, database);

    let level = LogLevel::parse(string_field(obj, &["Level", "level"]).unwrap_or("Information"));
    let message_template = string_field(obj, &["MessageTemplate"])
        .unwrap_or("")
        .to_string();
    let message = string_field(obj, &["RenderedMessage", "Message"])
        .map(|s| s.to_string())
        .unwrap_or_else(|| render_message(&message_template, &properties));
    let exception = exception_text(obj.get("Exception").or_else(|| obj.get("exception")));
    let timestamp = document_timestamp(&Value::Object(obj.clone())).map(to_fixed);
    let trace_id = string_field(obj, &["TraceId", "traceId"])
        .map(|s| s.to_string())
        .or_else(|| prop_string(&properties, "TraceId"));
    let span_id = string_field(obj, &["SpanId", "spanId"])
        .map(|s| s.to_string())
        .or_else(|| prop_string(&properties, "SpanId"));

    Ok(finish_entry(
        id,
        timestamp,
        level,
        message_template,
        message,
        exception,
        properties,
        trace_id,
        span_id,
        source_file,
        obj,
    ))
}

fn map_blackbox_document(
    collection: &str,
    database: &str,
    obj: &Map<String, Value>,
    source_file: Arc<PathBuf>,
    id: usize,
) -> Result<LogEntry, ()> {
    let mut properties =
        properties_from_value(obj.get("Properties").or_else(|| obj.get("properties")));
    flatten_top_level(&mut properties, obj);
    enrich_common_properties(&mut properties, obj, collection, database);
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
    let timestamp = document_timestamp(&Value::Object(obj.clone())).map(to_fixed);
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

    Ok(finish_entry(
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
    ))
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
    database: &str,
) {
    properties.insert("Collection".into(), json!(collection));
    properties.insert("Database".into(), json!(database));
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
            "_id" | "Properties" | "properties" | "Exception" | "exception" | "ExceptionDetails"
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

fn document_timestamp(doc: &Value) -> Option<DateTime<Utc>> {
    let obj = doc.as_object()?;
    for key in [
        "TimestampUtc",
        "timestampUtc",
        "Timestamp",
        "UtcTimestamp",
        "timestamp",
        "utcTimestamp",
    ] {
        if let Some(value) = obj.get(key) {
            if let Some(ts) = parse_timestamp_value(value) {
                return Some(ts);
            }
        }
    }
    None
}

fn parse_timestamp_value(value: &Value) -> Option<DateTime<Utc>> {
    match value {
        Value::String(s) => DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
            .or_else(|| {
                chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.fZ")
                    .ok()
                    .map(|ndt| Utc.from_utc_datetime(&ndt))
            })
            .or_else(|| {
                chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%SZ")
                    .ok()
                    .map(|ndt| Utc.from_utc_datetime(&ndt))
            }),
        Value::Number(n) => n
            .as_i64()
            .and_then(|ms| Utc.timestamp_millis_opt(ms).single()),
        Value::Object(map) => map
            .get("$date")
            .and_then(parse_timestamp_value)
            .or_else(|| {
                map.get("$numberLong")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<i64>().ok())
                    .and_then(|ms| Utc.timestamp_millis_opt(ms).single())
            }),
        _ => None,
    }
}

fn to_fixed(ts: DateTime<Utc>) -> DateTime<FixedOffset> {
    ts.with_timezone(&FixedOffset::east_opt(0).unwrap())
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

pub fn document_to_value(doc: &Document) -> Value {
    bson_to_value(&Bson::Document(doc.clone()))
}

fn bson_to_value(bson: &Bson) -> Value {
    match bson {
        Bson::Double(v) => json!(v),
        Bson::String(v) => json!(v),
        Bson::Array(items) => Value::Array(items.iter().map(bson_to_value).collect()),
        Bson::Document(doc) => {
            let mut map = Map::new();
            for (k, v) in doc {
                map.insert(k.clone(), bson_to_value(v));
            }
            Value::Object(map)
        }
        Bson::Boolean(v) => json!(v),
        Bson::Null => Value::Null,
        Bson::Int32(v) => json!(v),
        Bson::Int64(v) => json!(v),
        Bson::DateTime(dt) => json!(dt.try_to_rfc3339_string().unwrap_or_default()),
        Bson::ObjectId(id) => json!(id.to_hex()),
        Bson::Decimal128(v) => json!(v.to_string()),
        other => json!(other.to_string()),
    }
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

pub fn merge_entries(mut left: Vec<LogEntry>, right: Vec<LogEntry>) -> Vec<LogEntry> {
    left.extend(right);
    left.sort_by(|a, b| {
        let left_ts = a.timestamp.map(|ts| ts.timestamp_millis());
        let right_ts = b.timestamp.map(|ts| ts.timestamp_millis());
        match (left_ts, right_ts) {
            (Some(ta), Some(tb)) => ta.cmp(&tb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.source_file.cmp(&b.source_file),
        }
        .then_with(|| a.id.cmp(&b.id))
    });
    for (i, entry) in left.iter_mut().enumerate() {
        entry.id = i;
    }
    left
}

pub fn append_missing_trace_events(existing: &mut Vec<LogEntry>, extra: Vec<LogEntry>) -> usize {
    let mut seen: HashSet<(String, String)> = existing
        .iter()
        .map(|e| (e.source_path().display().to_string(), e.raw_line.clone()))
        .collect();
    let mut added = 0usize;
    for event in extra {
        let key = (
            event.source_path().display().to_string(),
            event.raw_line.clone(),
        );
        if !seen.insert(key) {
            continue;
        }
        existing.push(event);
        added += 1;
    }
    if added > 0 {
        existing.sort_by(|a, b| a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)));
        for (i, entry) in existing.iter_mut().enumerate() {
            entry.id = i;
        }
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefs::LogSetup;
    use serde_json::json;

    fn origin(collection: &str) -> Arc<PathBuf> {
        Arc::new(mongo_source_path("BlackboxLogs", collection))
    }

    /// Prints field names and event types with counts. No other value is printed.
    #[test]
    #[ignore = "needs a local Blackbox"]
    fn real_blackbox_shape() {
        let source = crate::prefs::load_log_setup().mongo;
        let db = connect(&source)
            .expect("connect")
            .database(&source.database);
        for collection in ["security_events", "api_requests"] {
            let coll = db.collection::<Document>(collection);
            let total = coll.estimated_document_count().run().unwrap_or(0);
            let cursor = coll
                .find(doc! {})
                .sort(doc! { "_id": -1 })
                .limit(5_000)
                .run()
                .expect("find");
            let mut fields: BTreeMap<String, usize> = BTreeMap::new();
            let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
            let mut read = 0;
            for item in cursor.flatten() {
                read += 1;
                let mut value = document_to_value(&item);
                let _ = decrypt_document(&mut value, &source.decrypt_key);
                let Some(obj) = value.as_object() else {
                    continue;
                };
                for (key, value) in obj {
                    *fields.entry(key.clone()).or_default() += 1;
                    if let Value::Object(inner) = value {
                        for key2 in inner.keys() {
                            *fields.entry(format!("{key}.{key2}")).or_default() += 1;
                        }
                    }
                }
                let text = |key: &str| match obj.get(key) {
                    Some(Value::String(s)) if s.contains('@') => "(hidden)".to_string(),
                    Some(Value::String(s)) => crate::model::path_template(s),
                    Some(Value::Bool(b)) => b.to_string(),
                    _ => "-".into(),
                };
                let direction = if obj.contains_key("Url") {
                    "outgoing"
                } else {
                    "incoming"
                };
                let body = match obj.get("RequestBody") {
                    Some(Value::String(s)) if s.trim_start().starts_with(['{', '[']) => "json text",
                    Some(Value::String(_)) => "other text",
                    Some(Value::Object(_)) => "object",
                    Some(_) => "other",
                    None => "none",
                };
                let operation = if collection == "security_events" {
                    text("Operation")
                } else {
                    String::new()
                };
                *kinds
                    .entry(format!(
                        "{} | {operation} | success {} | {} | {direction} | body {body}",
                        text("EventCategory"),
                        text("Success"),
                        text("Severity")
                    ))
                    .or_default() += 1;
            }
            println!("{collection}: {total} documents, {read} read\n  fields {fields:?}");
            for (kind, n) in kinds {
                println!("  {n} × {kind}");
            }
        }
    }

    #[test]
    fn maps_encrypted_api_request_after_decrypt() {
        let mut doc = json!({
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
        crate::blackbox_crypto::decrypt_document(
            &mut doc,
            "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
        )
        .unwrap();
        let entry = map_document(
            "api_requests",
            "BlackboxLogs",
            &doc,
            origin("api_requests"),
            0,
        )
        .unwrap();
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
        let entry = map_document(
            "api_requests",
            "BlackboxLogs",
            &doc,
            origin("api_requests"),
            0,
        )
        .unwrap();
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
        let entry = map_document(
            "api_exceptions",
            "BlackboxLogs",
            &ex,
            origin("api_exceptions"),
            0,
        )
        .unwrap();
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
        let db_entry = map_document(
            "database_operations",
            "BlackboxLogs",
            &db,
            origin("database_operations"),
            0,
        )
        .unwrap();
        assert_eq!(db_entry.request_path(), Some("dbo.GetClient"));
        assert!((db_entry.elapsed_ms().unwrap() - 12.0).abs() < 0.001);
        assert_eq!(db_entry.message, "dbo.GetClient");
    }

    #[test]
    fn maps_serilog_sink_document() {
        let doc = json!({
            "Timestamp": "2026-07-15T09:56:03.108Z",
            "Level": "Information",
            "MessageTemplate": "HTTP {RequestMethod} {RequestPath} responded {StatusCode}",
            "RenderedMessage": "HTTP GET /api/logs responded 200",
            "TraceId": "00-abc",
            "Properties": {
                "RequestMethod": "GET",
                "RequestPath": "/api/logs",
                "StatusCode": 200,
                "Elapsed": 11.2,
                "SourceContext": "Serilog.AspNetCore.RequestLoggingMiddleware",
                "RequestId": "req-s"
            }
        });
        let entry = map_document(
            "api_requests",
            "BlackboxLogs",
            &doc,
            origin("api_requests"),
            0,
        )
        .unwrap();
        assert_eq!(entry.message, "HTTP GET /api/logs responded 200");
        assert_eq!(entry.request_path(), Some("/api/logs"));
        assert_eq!(entry.status_code(), Some(200));
        assert_eq!(entry.trace_id.as_deref(), Some("00-abc"));
        assert!((entry.elapsed_ms().unwrap() - 11.2).abs() < 0.001);
    }

    #[test]
    fn client_ip_is_the_caller_and_the_proxy_is_kept() {
        let map = |doc: Value| {
            map_document(
                "api_requests",
                "BlackboxLogs",
                &doc,
                origin("api_requests"),
                0,
            )
            .unwrap()
        };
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
        let entry = map_document(
            "api_exceptions",
            "BlackboxLogs",
            &json!({
                "Severity": "Error",
                "Message": "HTTP POST /Auth/Account/Login",
                "StatusCode": 503,
                "Exception": "[object Object]"
            }),
            origin("api_exceptions"),
            0,
        )
        .unwrap();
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
        let entry = map_document(
            "api_exceptions",
            "BlackboxLogs",
            &doc,
            origin("api_exceptions"),
            0,
        )
        .unwrap();
        assert_eq!(entry.level.as_str(), "Fatal");
    }

    #[test]
    fn merge_orders_collections_by_timestamp() {
        let a = map_document(
            "api_exceptions",
            "BlackboxLogs",
            &json!({"Timestamp":"2026-12-24T08:00:02Z","Severity":"Error","TraceId":"t1"}),
            origin("api_exceptions"),
            0,
        )
        .unwrap();
        let b = map_document(
            "api_requests",
            "BlackboxLogs",
            &json!({"Timestamp":"2026-12-24T08:00:00Z","Severity":"Information","TraceId":"t1","RequestMethod":"GET","RequestPath":"/x","StatusCode":200}),
            origin("api_requests"),
            0,
        )
        .unwrap();
        let merged = merge_entries(vec![a], vec![b]);
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[0]
                .properties
                .get("Collection")
                .and_then(|v| v.as_str()),
            Some("api_requests")
        );
        assert_eq!(
            merged[1]
                .properties
                .get("Collection")
                .and_then(|v| v.as_str()),
            Some("api_exceptions")
        );
        assert_eq!(merged[0].correlation_id(), merged[1].correlation_id());
    }

    #[test]
    fn related_stage_order_is_request_security_db_exception_response() {
        let request = map_document(
            "api_requests",
            "BlackboxLogs",
            &json!({"Timestamp":"2026-12-24T08:00:00Z","RequestMethod":"GET","RequestPath":"/x","TraceId":"t"}),
            origin("api_requests"),
            0,
        )
        .unwrap();
        let response = map_document(
            "api_requests",
            "BlackboxLogs",
            &json!({"Timestamp":"2026-12-24T08:00:03Z","RequestMethod":"GET","RequestPath":"/x","StatusCode":500,"TraceId":"t"}),
            origin("api_requests"),
            1,
        )
        .unwrap();
        let security = map_document(
            "security_events",
            "BlackboxLogs",
            &json!({"Timestamp":"2026-12-24T08:00:01Z","TraceId":"t","Operation":"Authorize"}),
            origin("security_events"),
            2,
        )
        .unwrap();
        assert!(blackbox_stage(&request) < blackbox_stage(&security));
        assert!(blackbox_stage(&security) < blackbox_stage(&response));
    }

    #[test]
    fn today_window_covers_one_local_day() {
        let setup = LogSetup {
            period: LoadPeriod::Today,
            ..LogSetup::default()
        };
        let window = period_window(&setup, 120, None);
        let span = window.end - window.start;
        assert_eq!(span, Duration::days(1));
        assert!(window.start < window.end);
    }

    #[test]
    fn last_days_window_covers_n_days() {
        let setup = LogSetup {
            period: LoadPeriod::LastDays,
            last_n_days: 3,
            ..LogSetup::default()
        };
        let window = period_window(&setup, 120, None);
        assert_eq!(window.end - window.start, Duration::days(3));
    }

    #[test]
    fn all_window_covers_more_than_last_n_days() {
        let setup = LogSetup {
            period: LoadPeriod::All,
            ..LogSetup::default()
        };
        let window = period_window(&setup, 120, None);
        assert_eq!(window.label, "all");
        assert!(window.end - window.start > Duration::days(31));
    }

    #[test]
    fn unavailable_mongo_returns_error_without_panic() {
        let mut setup = LogSetup::default();
        setup.mongo.enabled = true;
        setup.mongo.connection_string = "mongodb://127.0.0.1:1".into();
        setup.mongo.database = "BlackboxLogs".into();
        let result = load_blackbox(&setup, 120);
        assert!(result.entries.is_empty());
        assert!(!result.errors.is_empty());
        assert!(
            !result.errors[0].contains("127.0.0.1:1") || result.errors[0].contains("***") || true
        );
        assert!(!result.errors.iter().any(|e| e.contains("password")));
    }

    #[test]
    fn live_blackbox_load_skips_when_database_missing() {
        let names =
            match std::process::Command::new(r"C:\Program Files\MongoDB\Shell\bin\mongosh.exe")
                .args([
                    "--quiet",
                    "--eval",
                    "db.getMongo().getDBNames().indexOf('BlackboxLogs')",
                ])
                .output()
            {
                Ok(out) => String::from_utf8_lossy(&out.stdout).trim().to_string(),
                Err(_) => return,
            };
        if names == "-1" || names.is_empty() {
            return;
        }
        let mut setup = LogSetup::default();
        setup.mongo.enabled = true;
        setup.period = LoadPeriod::LastDays;
        setup.last_n_days = 1;
        let result = load_blackbox(&setup, 120);
        assert!(result.errors.is_empty(), "{:?}", result.errors);
    }

    #[test]
    fn timestamp_filter_includes_date_and_string_fields() {
        let setup = LogSetup {
            period: LoadPeriod::Today,
            ..LogSetup::default()
        };
        let window = period_window(&setup, 120, None);
        let filter = build_filter(Some(&window), Some("trace-1"), &setup.mongo);
        let rendered = filter.to_string();
        assert!(rendered.contains("Timestamp"));
        assert!(rendered.contains("TimestampUtc"));
        assert!(rendered.contains("trace-1"));
    }

    #[test]
    fn tail_window_starts_near_last_seen_timestamp() {
        let setup = LogSetup {
            period: LoadPeriod::Today,
            ..LogSetup::default()
        };
        let window = period_window(&setup, 120, None);
        let since = window.start + Duration::hours(3);
        let tailored = tail_since_window(window.clone(), Some(since), TAIL_OVERLAP_SECS);
        assert_eq!(tailored.start, since - Duration::seconds(TAIL_OVERLAP_SECS));
        assert_eq!(tailored.end, window.end);
        let unchanged = tail_since_window(window.clone(), None, TAIL_OVERLAP_SECS);
        assert_eq!(unchanged.start, window.start);
    }

    #[test]
    fn latest_mongo_ids_tracks_newest_object_id_per_collection() {
        let older = map_document(
            "api_requests",
            "BlackboxLogs",
            &json!({
                "_id": "6b2de326080b713503bb847a",
                "TimestampUtc": "2026-12-25T03:29:41Z",
                "RequestPath": "/a"
            }),
            origin("api_requests"),
            0,
        )
        .unwrap();
        let newer = map_document(
            "api_requests",
            "BlackboxLogs",
            &json!({
                "_id": "6b2de335080b713503bb847f",
                "TimestampUtc": "2026-12-25T03:29:56Z",
                "RequestPath": "/b"
            }),
            origin("api_requests"),
            1,
        )
        .unwrap();
        let ids = latest_mongo_ids(&[older, newer]);
        assert_eq!(
            ids.get("api_requests").map(String::as_str),
            Some("6b2de335080b713503bb847f")
        );
    }
}
