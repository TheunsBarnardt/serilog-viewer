//! Formatted Event analysis PDF: the selected event, exception, waterfall, and related calls.

use crate::export_pdf::{
    assemble_pdf, fill_rect, text, text_width, Layout, CONTENT_BOTTOM, MARGIN, PAGE_W,
};
use crate::model::LogEntry;
use crate::redact::{redact_json_text, redact_text};
use crate::stats::related_indices_with_index;
use crate::watch::parse_query_params;
use std::collections::HashMap;
use std::path::Path;

const INK: (f32, f32, f32) = (0.14, 0.14, 0.16);
const MUTED: (f32, f32, f32) = (0.40, 0.40, 0.43);
const PDF_RELATED: usize = 250;

#[derive(Clone)]
pub struct EventReport {
    pub generated_at: String,
    pub level: String,
    pub message: String,
    pub time: String,
    pub elapsed: String,
    pub status: String,
    pub path: String,
    pub method: String,
    pub trace_id: String,
    pub request_id: String,
    pub source: String,
    pub query: String,
    pub related_count: usize,
    pub error_count: usize,
    pub exception: Option<String>,
    pub raw_json: String,
    pub related: Vec<RelatedEvent>,
    pub redacted: bool,
}

#[derive(Clone)]
pub struct RelatedEvent {
    pub time: String,
    pub short_time: String,
    pub level: String,
    pub label: String,
    pub elapsed: String,
    pub elapsed_ms: Option<f64>,
    pub context: String,
    pub focused: bool,
    pub error: bool,
    pub span: Option<(f64, f64)>,
}

pub fn default_event_pdf_name(report: &EventReport) -> String {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M");
    let id = report
        .trace_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(12)
        .collect::<String>();
    if id.is_empty() {
        format!("event-analysis-{stamp}.pdf")
    } else {
        format!("event-analysis-{id}-{stamp}.pdf")
    }
}

pub fn build_event_report(
    entries: &[LogEntry],
    corr_index: &HashMap<String, Vec<usize>>,
    event_id: usize,
    redact: bool,
) -> Option<EventReport> {
    let entry = entries.get(event_id)?;
    let related_idxs = related_indices_with_index(entries, entry, Some(corr_index));
    let error_count = related_idxs
        .iter()
        .filter(|&&i| matches!(entries[i].level.as_str(), "Error" | "Fatal"))
        .count();
    let hide = |value: &str| {
        if redact {
            redact_text(value)
        } else {
            value.to_string()
        }
    };
    let query = parse_query_params(&entry.query_string().unwrap_or_default())
        .into_iter()
        .map(|(k, v)| hide(&format!("{k}={v}")))
        .collect::<Vec<_>>()
        .join("  ");
    let related = related_idxs
        .iter()
        .take(PDF_RELATED)
        .map(|&i| {
            let e = &entries[i];
            RelatedEvent {
                time: e.timestamp_display(),
                short_time: e
                    .timestamp
                    .map(|ts| ts.format("%H:%M:%S%.3f").to_string())
                    .unwrap_or_else(|| "—".into()),
                level: e.level.as_str().to_string(),
                label: hide(&short_call(e)),
                elapsed: e
                    .elapsed_ms()
                    .map(|ms| format!("{ms:.1} ms"))
                    .unwrap_or_else(|| "—".into()),
                elapsed_ms: e.elapsed_ms(),
                context: e.source_context().unwrap_or("").to_string(),
                focused: e.id == event_id,
                error: matches!(e.level.as_str(), "Error" | "Fatal"),
                span: event_span(e),
            }
        })
        .collect();
    Some(EventReport {
        generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
        level: entry.level.as_str().to_string(),
        message: hide(&short_message(&entry.message)),
        time: entry.timestamp_display(),
        elapsed: entry
            .elapsed_ms()
            .map(|ms| format!("{ms:.1} ms"))
            .unwrap_or_else(|| "—".into()),
        status: entry
            .status_code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "—".into()),
        path: hide(entry.request_path_base().unwrap_or("—")),
        method: entry.request_method().unwrap_or("").to_string(),
        trace_id: entry.correlation_id().unwrap_or("").to_string(),
        request_id: entry.request_id().unwrap_or("").to_string(),
        source: entry.source_label(),
        query,
        related_count: related_idxs.len(),
        error_count,
        exception: stack_text(entry).map(|ex| hide(&ex)),
        raw_json: if redact {
            redact_json_text(&entry.raw_pretty())
        } else {
            entry.raw_pretty()
        },
        related,
        redacted: redact,
    })
}

pub fn write_event_pdf(path: &Path, report: &EventReport) -> Result<(), String> {
    let pages = draw(report);
    let mut doc = assemble_pdf(&pages.pages, "Serilog Analyzer - Event analysis")?;
    doc.save(path).map_err(|e| format!("Could not save PDF: {e}"))?;
    Ok(())
}

fn draw(report: &EventReport) -> Layout {
    let mut p = Layout::new("Event analysis");
    text(
        &mut p.buf,
        MARGIN,
        p.y,
        "F2",
        18.0,
        "Event analysis",
        (0.08, 0.08, 0.09),
    );
    p.y -= 18.0;
    p.muted_line(&format!("Generated {}", report.generated_at));
    if report.redacted {
        p.muted_line("Secrets and identity values are redacted.");
    }
    p.y -= 4.0;
    p.wrapped_text(
        &format!("{}  {}", report.level, report.message),
        "F2",
        11.0,
        level_rgb(&report.level),
    );
    p.y -= 8.0;

    let status_color = match report.status.parse::<i64>() {
        Ok(c) if c >= 500 => (0.90, 0.12, 0.12),
        Ok(c) if c >= 400 => (0.85, 0.62, 0.05),
        Ok(_) => (0.20, 0.70, 0.40),
        Err(_) => INK,
    };
    let errors_color = if report.error_count > 0 {
        (0.90, 0.12, 0.12)
    } else {
        INK
    };
    p.draw_kpi_row(&[
        ("Elapsed", report.elapsed.clone(), INK),
        ("Status", report.status.clone(), status_color),
        ("Related events", report.related_count.to_string(), INK),
        ("Errors in trace", report.error_count.to_string(), errors_color),
    ]);

    p.heading("Event");
    meta_row(&mut p, "Time", &report.time);
    if !report.method.is_empty() || report.path != "—" {
        meta_row(
            &mut p,
            "Request path",
            &format!("{} {}", report.method, report.path).trim().to_string(),
        );
    }
    if !report.query.is_empty() {
        meta_row(&mut p, "Query", &report.query);
    }
    meta_row(
        &mut p,
        "TraceId",
        if report.trace_id.is_empty() {
            "—"
        } else {
            &report.trace_id
        },
    );
    if !report.request_id.is_empty() && report.request_id != report.trace_id {
        meta_row(&mut p, "RequestId", &report.request_id);
    }
    meta_row(&mut p, "Source", &report.source);

    if let Some(exception) = report.exception.as_deref().filter(|s| !s.trim().is_empty()) {
        p.heading("Exception");
        p.muted_line("Full stack — root cause for this event");
        p.wrapped_text(exception, "F1", 7.5, (0.22, 0.12, 0.12));
    }

    p.ensure(96.0);
    p.heading("Request waterfall");
    p.muted_line("Where the time went in this request");
    draw_waterfall(&mut p, &report.related);

    let timed: Vec<&RelatedEvent> = report
        .related
        .iter()
        .filter(|e| e.elapsed_ms.is_some())
        .collect();
    if timed.len() > 1 {
        p.heading("Execution times");
        p.muted_line("Elapsed ms for timed events in this trace");
        draw_exec_times(&mut p, &timed);
    }

    p.heading("Related calls");
    p.muted_line("All events sharing this TraceId / RequestId");
    draw_related_table(&mut p, &report.related);
    if report.related_count > report.related.len() {
        p.muted_line(&format!(
            "{} more related event(s) omitted.",
            report.related_count - report.related.len()
        ));
    }

    p.heading("Raw JSON");
    p.muted_line("Original NDJSON event");
    p.wrapped_text(&report.raw_json, "F1", 7.0, INK);

    p.finish_page();
    p
}

fn meta_row(p: &mut Layout, key: &str, value: &str) {
    p.ensure(28.0);
    text(&mut p.buf, MARGIN, p.y, "F2", 8.0, key, MUTED);
    p.y -= 12.0;
    p.wrapped_text(value, "F1", 9.0, INK);
    p.y -= 4.0;
}

fn draw_waterfall(p: &mut Layout, related: &[RelatedEvent]) {
    if related.is_empty() {
        p.muted_line("No related events.");
        return;
    }
    let spans: Vec<Option<(f64, f64)>> = related.iter().map(|e| e.span).collect();
    let bars = waterfall_bars(&spans);
    let track_x = MARGIN + 268.0;
    let track_w = 168.0;
    for (pos, event) in related.iter().enumerate() {
        let label_lines = wrap_label(&event.label, 36, 2);
        let row_h = 6.0 + label_lines.len() as f32 * 11.0;
        if p.y - row_h < CONTENT_BOTTOM {
            p.finish_page();
            p.start_page();
        }
        if event.focused {
            fill_rect(
                &mut p.buf,
                MARGIN,
                p.y - row_h + 12.0,
                PAGE_W - MARGIN * 2.0,
                row_h,
                (0.93, 0.96, 0.99),
            );
        } else if event.error {
            fill_rect(
                &mut p.buf,
                MARGIN,
                p.y - row_h + 12.0,
                PAGE_W - MARGIN * 2.0,
                row_h,
                (0.99, 0.95, 0.94),
            );
        }
        text(
            &mut p.buf,
            MARGIN,
            p.y,
            "F1",
            7.5,
            &event.short_time,
            MUTED,
        );
        let gap = if pos == 0 {
            "start".to_string()
        } else {
            match (related[pos - 1].span, event.span) {
                (Some((_, a)), Some((_, b))) => format!("+{:.0} ms", b - a),
                _ => "—".into(),
            }
        };
        text(&mut p.buf, MARGIN + 62.0, p.y, "F1", 7.5, &gap, MUTED);
        fill_rect(&mut p.buf, track_x, p.y - 1.0, track_w, 7.0, (0.90, 0.90, 0.92));
        if let Some((left, width)) = bars[pos] {
            let bar_x = track_x + track_w * (left as f32 / 100.0);
            let bar_w = (track_w * (width as f32 / 100.0)).max(1.2);
            fill_rect(&mut p.buf, bar_x, p.y - 1.0, bar_w, 7.0, level_rgb(&event.level));
        }
        let elapsed_w = text_width(&event.elapsed, 7.5, false);
        text(
            &mut p.buf,
            PAGE_W - MARGIN - elapsed_w,
            p.y,
            "F1",
            7.5,
            &event.elapsed,
            INK,
        );
        for (i, line) in label_lines.iter().enumerate() {
            text(
                &mut p.buf,
                MARGIN + 108.0,
                p.y - i as f32 * 11.0,
                if event.focused { "F2" } else { "F1" },
                8.0,
                line,
                INK,
            );
        }
        p.y -= row_h;
    }
    p.y -= 6.0;
}

fn draw_exec_times(p: &mut Layout, timed: &[&RelatedEvent]) {
    let max = timed
        .iter()
        .filter_map(|e| e.elapsed_ms)
        .fold(1.0_f64, f64::max) as f32;
    let bar_max = 180.0;
    for event in timed {
        p.ensure(16.0);
        text(
            &mut p.buf,
            MARGIN,
            p.y,
            "F1",
            8.0,
            &truncate(&event.label, 42),
            INK,
        );
        let ms = event.elapsed_ms.unwrap_or(0.0) as f32;
        let bar_w = bar_max * (ms / max).clamp(0.02, 1.0);
        fill_rect(
            &mut p.buf,
            PAGE_W - MARGIN - 70.0 - bar_max,
            p.y - 1.0,
            bar_w,
            7.0,
            level_rgb(&event.level),
        );
        let value = format!("{ms:.1} ms");
        let tw = text_width(&value, 8.0, true);
        text(
            &mut p.buf,
            PAGE_W - MARGIN - tw,
            p.y,
            "F2",
            8.0,
            &value,
            INK,
        );
        p.y -= 15.0;
    }
    p.y -= 4.0;
}

fn draw_related_table(p: &mut Layout, related: &[RelatedEvent]) {
    if related.is_empty() {
        p.muted_line("No related calls for this trace.");
        return;
    }
    let columns = [
        ("Time", 108.0),
        ("Level", 62.0),
        ("Call", 175.0),
        ("Elapsed", 62.0),
        ("SourceContext", 108.0),
    ];
    let header = |p: &mut Layout| {
        p.ensure(36.0);
        fill_rect(
            &mut p.buf,
            MARGIN,
            p.y - 5.0,
            PAGE_W - MARGIN * 2.0,
            16.0,
            (0.12, 0.12, 0.13),
        );
        let mut x = MARGIN + 4.0;
        for (name, width) in columns {
            text(&mut p.buf, x, p.y, "F2", 8.0, name, (1.0, 1.0, 1.0));
            x += width;
        }
        p.y -= 17.0;
    };
    header(p);
    for (n, event) in related.iter().enumerate() {
        if p.y - 14.0 < CONTENT_BOTTOM {
            p.finish_page();
            p.start_page();
            header(p);
        }
        if event.focused {
            fill_rect(
                &mut p.buf,
                MARGIN,
                p.y - 4.0,
                PAGE_W - MARGIN * 2.0,
                14.0,
                (0.93, 0.96, 0.99),
            );
        } else if n % 2 == 1 {
            fill_rect(
                &mut p.buf,
                MARGIN,
                p.y - 4.0,
                PAGE_W - MARGIN * 2.0,
                14.0,
                (0.96, 0.96, 0.97),
            );
        }
        let cells = [
            event.time.clone(),
            event.level.clone(),
            event.label.clone(),
            event.elapsed.clone(),
            event.context.clone(),
        ];
        let mut x = MARGIN + 4.0;
        for (cell, (_, width)) in cells.iter().zip(columns) {
            let fits = ((width - 6.0) / text_width("x", 8.0, false)) as usize;
            let color = if cell == &event.level {
                level_rgb(&event.level)
            } else {
                INK
            };
            text(
                &mut p.buf,
                x,
                p.y,
                if event.focused { "F2" } else { "F1" },
                8.0,
                &truncate(cell, fits.max(4)),
                color,
            );
            x += width;
        }
        p.y -= 14.0;
    }
    p.y -= 6.0;
}

fn event_span(entry: &LogEntry) -> Option<(f64, f64)> {
    let end = entry.timestamp?.timestamp_millis() as f64;
    Some((end - entry.elapsed_ms().unwrap_or(0.0).max(0.0), end))
}

fn waterfall_bars(spans: &[Option<(f64, f64)>]) -> Vec<Option<(f64, f64)>> {
    const MIN_WIDTH: f64 = 0.8;
    let start = spans.iter().flatten().map(|s| s.0).fold(f64::INFINITY, f64::min);
    let end = spans.iter().flatten().map(|s| s.1).fold(f64::NEG_INFINITY, f64::max);
    let total = (end - start).max(1.0);
    spans
        .iter()
        .map(|span| {
            span.map(|(from, to)| {
                let width = ((to - from) / total * 100.0).clamp(MIN_WIDTH, 100.0);
                let left = ((from - start) / total * 100.0).min(100.0 - width);
                (left, width)
            })
        })
        .collect()
}

fn first_line(value: &str) -> String {
    value
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(value)
        .to_string()
}

fn short_message(value: &str) -> String {
    let first = first_line(value);
    for marker in [" StackTrace:", " Exception:"] {
        if let Some(idx) = first.find(marker) {
            let head = first[..idx].trim();
            if !head.is_empty() {
                return head.to_string();
            }
        }
    }
    if first.chars().count() > 180 {
        truncate(&first, 180)
    } else {
        first
    }
}

fn stack_text(entry: &LogEntry) -> Option<String> {
    if let Some(ex) = entry.exception.as_ref().filter(|s| !s.trim().is_empty()) {
        return Some(ex.clone());
    }
    entry
        .properties
        .get("StackTrace")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn short_call(entry: &LogEntry) -> String {
    first_line(&entry.http_label())
}

fn wrap_label(value: &str, max_chars: usize, max_lines: usize) -> Vec<String> {
    let max_chars = max_chars.max(8);
    let max_lines = max_lines.max(1);
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in value.split_whitespace() {
        if current.is_empty() {
            if word.chars().count() > max_chars {
                let chars: Vec<char> = word.chars().collect();
                for chunk in chars.chunks(max_chars) {
                    let piece: String = chunk.iter().collect();
                    if chunk.len() == max_chars {
                        lines.push(piece);
                    } else {
                        current = piece;
                    }
                }
            } else {
                current = word.to_string();
            }
            continue;
        }
        if current.chars().count() + 1 + word.chars().count() <= max_chars {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    if lines.len() > max_lines {
        lines.truncate(max_lines);
        if let Some(last) = lines.last_mut() {
            let keep = max_chars.saturating_sub(3).max(1);
            *last = truncate(last, keep);
        }
    }
    lines
}

fn truncate(s: &str, max: usize) -> String {
    let count = s.chars().count();
    if count <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push_str("...");
        t
    }
}

fn level_rgb(level: &str) -> (f32, f32, f32) {
    match level {
        "Error" | "Fatal" => (0.90, 0.12, 0.12),
        "Warning" => (0.85, 0.62, 0.05),
        "Information" => (0.18, 0.42, 0.78),
        _ => INK,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LogLevel;
    use crate::stats::build_corr_index;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn sample_entries() -> Vec<LogEntry> {
        let mut first = LogEntry::test_entry(0, LogLevel::Information, "HTTP GET /Accounts responded 200");
        first.trace_id = Some("abc123trace".into());
        first.properties.insert("Elapsed".into(), serde_json::json!(42.5));
        first.properties.insert("StatusCode".into(), serde_json::json!(200));
        first.properties.insert("RequestPath".into(), serde_json::json!("/Accounts"));
        first.properties.insert("RequestMethod".into(), serde_json::json!("GET"));
        first.properties.insert(
            "SourceContext".into(),
            serde_json::json!("Sasfin.Wealth.Api"),
        );
        first.raw_line = r#"{"Level":"Information","RequestPath":"/Accounts"}"#.into();
        first.source_file = Arc::new(PathBuf::from("wealth-bg-service.json"));
        first.fill_cached_fields();

        let mut second = LogEntry::test_entry(
            1,
            LogLevel::Error,
            "Failed to process the job: an exception occurred",
        );
        second.trace_id = Some("abc123trace".into());
        second.exception = Some(
            "Microsoft.Data.SqlClient.SqlException: Invalid column name 'CaseTagId'.\n   at ExecuteReader".into(),
        );
        second.properties.insert("Elapsed".into(), serde_json::json!(118.0));
        second.properties.insert("StatusCode".into(), serde_json::json!(500));
        second.properties.insert("RequestPath".into(), serde_json::json!("/Jobs/Process"));
        second.properties.insert("RequestMethod".into(), serde_json::json!("POST"));
        second.raw_line = r#"{"Level":"Error","Exception":"Invalid column name"}"#.into();
        second.source_file = Arc::new(PathBuf::from("wealth-bg-service.json"));
        second.fill_cached_fields();
        vec![first, second]
    }

    #[test]
    fn event_pdf_includes_exception_and_related_calls() {
        let entries = sample_entries();
        let index = build_corr_index(&entries);
        let report = build_event_report(&entries, &index, 1, false).expect("report");
        assert_eq!(report.related_count, 2);
        assert_eq!(report.error_count, 1);
        assert!(report.exception.as_deref().unwrap().contains("CaseTagId"));
        assert_eq!(report.message, "Failed to process the job: an exception occurred");
        assert_eq!(
            short_message("An auth error occurred. ErrorCode: User_Locked. StackTrace:    at Login"),
            "An auth error occurred. ErrorCode: User_Locked."
        );
        assert_eq!(report.related[1].label, "POST /Jobs/Process");
        let dir = std::env::temp_dir().join(format!(
            "serilog-event-pdf-{}.pdf",
            std::process::id()
        ));
        write_event_pdf(&dir, &report).expect("write pdf");
        let bytes = std::fs::read(&dir).expect("read pdf");
        let _ = std::fs::remove_file(&dir);
        assert!(bytes.starts_with(b"%PDF"));
        assert!(bytes.len() > 400);
    }

    #[test]
    fn redacted_event_pdf_masks_tokens() {
        let mut entries = sample_entries();
        entries[1].message = "token=super-secret-value".into();
        let index = build_corr_index(&entries);
        let report = build_event_report(&entries, &index, 1, true).expect("report");
        assert!(report.redacted);
        assert!(!report.message.contains("super-secret-value"));
    }

    #[test]
    fn waterfall_labels_wrap_on_words() {
        let lines = wrap_label(
            "Failed to process the job 5418943: an exception occurred. Retry attempt 2 of 10",
            24,
            2,
        );
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|line| line.split_whitespace().all(|word| word != "a" && word != "n")));
        assert!(lines[0].starts_with("Failed to process"));
    }
}
