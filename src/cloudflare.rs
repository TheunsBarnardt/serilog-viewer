//! Optional: reads a Cloudflare request export (`.xlsx` or `.csv`) to put a client address on
//! logged calls that have none. It never adds calls, findings or counts of its own.

use crate::evidence::{Call, IpLink};
use crate::watch::percent_decode;
use calamine::{open_workbook_auto, Data, Reader};
use chrono::{DateTime, NaiveDateTime};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Cloudflare logs the start of a call to the second. The API logs the end of it.
const EARLY_MS: i64 = 2_000;
const LATE_MS: i64 = 1_000;

#[derive(Debug, Clone, PartialEq)]
pub struct EdgeRequest {
    pub time_ms: i64,
    pub ray: String,
    pub ip: String,
    pub country: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: i64,
    pub action: String,
    /// `None` when the export did not hold the full query string.
    pub query: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct EdgeExport {
    pub file_name: String,
    pub rows: Vec<EdgeRequest>,
    /// First time each address appears anywhere in the export.
    pub first_seen: HashMap<String, i64>,
    /// Rows without a usable time, address, method or path.
    pub skipped: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct MatchStats {
    pub exact: usize,
    pub likely: usize,
    pub ambiguous: usize,
    /// Logged calls that never went through Cloudflare, such as calls from your own servers.
    pub unmatched: usize,
    /// Cloudflare calls to the logged APIs, in the same period, with no event in the loaded logs.
    pub not_logged: usize,
}

pub fn load_export(path: &Path) -> Result<EdgeExport, String> {
    let is_csv = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("csv"));
    let tables = if is_csv {
        let bytes = std::fs::read(path).map_err(|e| format!("Could not read the export: {e}"))?;
        vec![parse_csv(&String::from_utf8_lossy(&bytes))]
    } else {
        read_workbook(path)?
    };
    // Analysis workbooks hold many sheets. The one with the most requests is the full list.
    let mut best = tables
        .iter()
        .filter_map(|t| read_table(t))
        .max_by_key(|e| e.rows.len())
        .ok_or("No sheet has time, IP address, method, path and status columns.")?;
    if best.rows.is_empty() {
        return Err("The export has the right columns but no usable rows.".into());
    }
    best.file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("export")
        .to_string();
    best.rows.sort_by_key(|r| r.time_ms);
    for row in &best.rows {
        best.first_seen.entry(row.ip.clone()).or_insert(row.time_ms);
    }
    Ok(best)
}

type Table = Vec<Vec<String>>;

fn read_workbook(path: &Path) -> Result<Vec<Table>, String> {
    let mut book =
        open_workbook_auto(path).map_err(|e| format!("Could not open the workbook: {e}"))?;
    let mut tables = Vec::new();
    for name in book.sheet_names().to_vec() {
        let Ok(range) = book.worksheet_range(&name) else {
            continue;
        };
        // Skip sheets that are not request lists before turning every cell into text.
        let header: Vec<String> = range
            .rows()
            .next()
            .map(|r| r.iter().map(cell_text).collect())
            .unwrap_or_default();
        if Columns::find(&header).is_none() {
            continue;
        }
        tables.push(
            range
                .rows()
                .map(|r| r.iter().map(cell_text).collect())
                .collect(),
        );
    }
    Ok(tables)
}

fn cell_text(cell: &Data) -> String {
    match cell {
        Data::Empty => String::new(),
        // Excel dates count days from 1899-12-30.
        Data::DateTime(dt) => {
            let ms = ((dt.as_f64() - 25_569.0) * 86_400_000.0).round() as i64;
            DateTime::from_timestamp_millis(ms)
                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_default()
        }
        other => other.to_string(),
    }
}

fn parse_csv(text: &str) -> Table {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                cell.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut cell)),
            '\r' if !quoted => {}
            '\n' if !quoted => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            _ => cell.push(ch),
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows
}

struct Columns {
    time: usize,
    /// Offset of the time column when the text itself has none.
    time_offset_ms: i64,
    ip: usize,
    method: usize,
    path: usize,
    status: usize,
    ray: Option<usize>,
    country: Option<usize>,
    host: Option<usize>,
    action: Option<usize>,
    query: Option<usize>,
    coverage: Option<usize>,
}

impl Columns {
    fn find(header: &[String]) -> Option<Self> {
        let names: Vec<String> = header
            .iter()
            .map(|h| {
                h.chars()
                    .filter(|c| c.is_alphanumeric())
                    .collect::<String>()
                    .to_lowercase()
            })
            .collect();
        let pick = |options: &[&str]| {
            options
                .iter()
                .find_map(|o| names.iter().position(|n| n == o))
        };
        let utc = pick(&[
            "timeutc",
            "utc",
            "datetime",
            "edgestarttimestamp",
            "timestamp",
            "time",
        ]);
        let sast = pick(&["timesast", "sast"]);
        let (time, time_offset_ms) = match (utc, sast) {
            (Some(i), _) => (i, 0),
            (None, Some(i)) => (i, 2 * 3_600_000),
            _ => return None,
        };
        Some(Self {
            time,
            time_offset_ms,
            ip: pick(&["ipaddress", "clientip", "sourceip", "ip"])?,
            method: pick(&[
                "method",
                "clientrequestmethod",
                "clientrequesthttpmethodname",
                "httpmethod",
            ])?,
            path: pick(&["path", "clientrequestpath", "clientrequesturi", "uri"])?,
            status: pick(&["status", "edge", "edgeresponsestatus", "statuscode"])?,
            ray: pick(&["rayid", "rayname", "ray"]),
            country: pick(&["country", "clientcountry", "clientcountryname"]),
            host: pick(&["host", "clientrequesthost", "clientrequesthttphost"]),
            action: pick(&["cloudflareaction", "securityaction", "action"]),
            query: pick(&[
                "queryifcollected",
                "querystring",
                "clientrequestquery",
                "query",
            ]),
            coverage: pick(&["querycoverage", "querystatus"]),
        })
    }
}

fn read_table(table: &Table) -> Option<EdgeExport> {
    let (header, body) = table.split_first()?;
    let cols = Columns::find(header)?;
    let mut export = EdgeExport::default();
    for row in body {
        let get = |i: usize| row.get(i).map(|s| s.trim()).unwrap_or("");
        let opt = |i: Option<usize>| i.map(get).unwrap_or("").to_string();
        let time = parse_time(get(cols.time)).map(|(ms, has_zone)| {
            if has_zone {
                ms
            } else {
                ms - cols.time_offset_ms
            }
        });
        let (path, inline_query) = get(cols.path)
            .split_once('?')
            .unwrap_or((get(cols.path), ""));
        let (Some(time_ms), false) = (time, get(cols.ip).is_empty() || path.is_empty()) else {
            export.skipped += 1;
            continue;
        };
        // Some exports mask values in the query. Those cannot be compared or trusted.
        let complete = cols.coverage.is_none_or(|i| {
            matches!(
                get(i).to_ascii_lowercase().as_str(),
                "available" | "no query" | ""
            )
        });
        let query = opt(cols.query);
        let query = if query.is_empty() {
            inline_query.to_string()
        } else {
            query
        };
        export.rows.push(EdgeRequest {
            time_ms,
            ray: opt(cols.ray),
            ip: get(cols.ip).to_string(),
            country: opt(cols.country),
            host: opt(cols.host),
            method: get(cols.method).to_ascii_uppercase(),
            path: path.to_string(),
            status: get(cols.status).parse::<f64>().unwrap_or(0.0) as i64,
            action: opt(cols.action),
            query: (complete && (cols.query.is_some() || !query.is_empty())).then_some(query),
        });
    }
    Some(export)
}

/// Epoch milliseconds, and whether the text carried its own time zone.
fn parse_time(text: &str) -> Option<(i64, bool)> {
    if let Ok(t) = DateTime::parse_from_rfc3339(text) {
        return Some((t.timestamp_millis(), true));
    }
    [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M",
    ]
    .iter()
    .find_map(|f| NaiveDateTime::parse_from_str(text, f).ok())
    .map(|t| (t.and_utc().timestamp_millis(), false))
}

/// Attach client addresses to `calls`. The calls themselves and their order do not change.
pub fn match_calls(calls: &mut [Call], edge: &EdgeExport) -> MatchStats {
    let mut stats = MatchStats::default();
    let Some(span) = calls
        .first()
        .zip(calls.last())
        .map(|(a, b)| (a.time_ms, b.time_ms))
    else {
        return stats;
    };
    let mut index: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (i, row) in edge.rows.iter().enumerate() {
        index
            .entry((row.method.clone(), path_key(&row.path)))
            .or_default()
            .push(i);
    }
    let mut used = vec![false; edge.rows.len()];
    for call in calls.iter_mut() {
        if call.ip != IpLink::Unknown {
            continue;
        }
        let rows = index.get(&(call.method.clone(), path_key(&call.path)));
        let rows = rows.map(Vec::as_slice).unwrap_or(&[]);
        let from = rows.partition_point(|&i| edge.rows[i].time_ms < call.start_ms - EARLY_MS);
        let mut near: Vec<usize> = rows[from..]
            .iter()
            .copied()
            .take_while(|&i| edge.rows[i].time_ms <= call.time_ms + LATE_MS)
            .filter(|&i| !used[i] && edge.rows[i].status == call.status)
            .collect();
        // Nearest first. Cloudflare drops the milliseconds, so compare whole seconds.
        near.sort_by_key(|&i| (edge.rows[i].time_ms - call.start_ms / 1000 * 1000).abs());
        let same_query: Vec<usize> = near
            .iter()
            .copied()
            .filter(|&i| !call.params.is_empty() && same_query(call, &edge.rows[i]))
            .collect();
        let exact = distinct_ips(edge, &same_query).len() == 1;
        // A readable query that differs rules the row out.
        near.retain(|&i| edge.rows[i].query.is_none() || same_query_or_empty(call, &edge.rows[i]));
        let ips = distinct_ips(edge, &near);
        if exact {
            let row = same_query[0];
            used[row] = true;
            call.ip = IpLink::Exact(edge.rows[row].ip.clone());
            stats.exact += 1;
        } else if ips.len() == 1 {
            used[near[0]] = true;
            call.ip = IpLink::Likely(ips[0].clone());
            stats.likely += 1;
        } else if ips.is_empty() {
            stats.unmatched += 1;
        } else {
            // The rows stay unused: each address keeps its own call, and this one stays open.
            call.ip = IpLink::Ambiguous(ips);
            stats.ambiguous += 1;
        }
    }
    let apis: HashSet<String> = calls.iter().map(|c| api_name(&c.path)).collect();
    stats.not_logged = edge
        .rows
        .iter()
        .zip(&used)
        .filter(|(row, used)| !**used && (span.0 - EARLY_MS..=span.1).contains(&row.time_ms))
        .filter(|(row, _)| apis.contains(&api_name(&row.path)))
        .count()
        // Rows of ambiguous calls stay unused, but the logs do hold those calls.
        .saturating_sub(stats.ambiguous);
    stats
}

/// `/WealthApi/Auth/Login` → `wealthapi`.
fn api_name(path: &str) -> String {
    path.split('/')
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn path_key(path: &str) -> String {
    path.trim_end_matches('/').to_ascii_lowercase()
}

fn distinct_ips(edge: &EdgeExport, rows: &[usize]) -> Vec<String> {
    let mut seen = HashSet::new();
    rows.iter()
        .map(|&i| &edge.rows[i].ip)
        .filter(|ip| seen.insert(ip.as_str()))
        .cloned()
        .collect()
}

fn same_query(call: &Call, row: &EdgeRequest) -> bool {
    let Some(query) = row.query.as_deref() else {
        return false;
    };
    let decoded = crate::watch::parse_query_params(query);
    decoded.len() == call.params.len()
        && decoded.iter().zip(&call.params).all(|(a, b)| {
            a.0.eq_ignore_ascii_case(&b.0) && percent_decode(&a.1) == percent_decode(&b.1)
        })
}

/// An empty query in the export can mean it was not collected, so it rules nothing out.
fn same_query_or_empty(call: &Call, row: &EdgeRequest) -> bool {
    row.query
        .as_deref()
        .is_some_and(|q| q.trim_start_matches('?').is_empty())
        || same_query(call, row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::build_call;

    const CSV: &str = "Time (UTC),Ray ID,IP address,Method,Path,Status,Query string,Query status\n\
        2026-01-05 10:00:00,r1,203.0.113.5,GET,/Api/Crm/Client,200,?crmNo=1,Available\n\
        2026-01-05 10:00:00,r2,198.51.100.7,GET,/Api/Crm/Client,200,?crmNo=2,Available\n\
        2026-01-05 10:01:00,r3,203.0.113.5,GET,/api/crm/client,401,,Protected values\n\
        2026-01-05 10:02:00,r4,203.0.113.5,GET,/Api/Crm/Client,200,,Protected values\n\
        2026-01-05 10:02:00,r5,198.51.100.7,GET,/Api/Crm/Client,200,,Protected values\n\
        2026-01-05 10:02:30,r6,203.0.113.5,GET,/Other/Page,200,,No query\n\
        bad,r7,203.0.113.5,GET,/x,200,,\n";

    fn export() -> EdgeExport {
        let mut e = read_table(&parse_csv(CSV)).unwrap();
        e.rows.sort_by_key(|r| r.time_ms);
        e
    }

    fn call(time: &str, query: &str, status: i64) -> Call {
        let ms = DateTime::parse_from_rfc3339(time)
            .unwrap()
            .timestamp_millis();
        build_call(0, ms, "GET", "/Api/Crm/Client", query, status)
    }

    #[test]
    fn reads_rows_and_counts_unusable_ones() {
        let e = export();
        assert_eq!((e.rows.len(), e.skipped), (6, 1));
        assert_eq!(e.rows[0].query.as_deref(), Some("?crmNo=1"));
        assert_eq!(e.rows[2].query, None, "protected values are not usable");
    }

    #[test]
    fn labels_exact_likely_ambiguous_and_unmatched() {
        // Logged in +02:00 a little after Cloudflare saw the call.
        let mut calls = vec![
            call("2026-01-05T12:00:00.400+02:00", "?crmNo=2", 200),
            call("2026-01-05T12:01:00.900+02:00", "?crmNo=9", 401),
            call("2026-01-05T12:02:00.500+02:00", "?crmNo=9", 200),
            call("2026-01-05T12:30:00+02:00", "?crmNo=9", 200),
        ];
        let stats = match_calls(&mut calls, &export());
        assert_eq!(calls.len(), 4, "Cloudflare never adds calls");
        let logged: Vec<_> = calls.iter().map(|c| c.ip.clone()).collect();
        assert_eq!(logged[0], IpLink::Exact("198.51.100.7".into()));
        assert_eq!(logged[1], IpLink::Likely("203.0.113.5".into()));
        assert!(matches!(&logged[2], IpLink::Ambiguous(ips) if ips.len() == 2));
        assert_eq!(logged[3], IpLink::Unknown);
        // r1 and one of r4 and r5 have no log event. r6 went to something these logs do not cover.
        assert_eq!(
            (
                stats.exact,
                stats.likely,
                stats.ambiguous,
                stats.unmatched,
                stats.not_logged
            ),
            (1, 1, 1, 1, 2)
        );
    }

    #[test]
    fn a_different_status_never_matches() {
        let mut calls = vec![call("2026-01-05T12:01:00.900+02:00", "?crmNo=9", 200)];
        match_calls(&mut calls, &export());
        assert_eq!(calls[0].ip, IpLink::Unknown);
    }

    #[test]
    fn sast_only_exports_are_shifted_to_utc() {
        let csv = "Time SAST,IP,Method,Path,Edge\n2026-01-05 12:00:00,203.0.113.5,GET,/a,200\n";
        let e = read_table(&parse_csv(csv)).unwrap();
        let utc = DateTime::parse_from_rfc3339("2026-01-05T10:00:00Z").unwrap();
        assert_eq!(e.rows[0].time_ms, utc.timestamp_millis());
    }

    #[test]
    fn csv_handles_quotes_and_missing_columns() {
        assert_eq!(
            parse_csv("a,\"b,\"\"c\"\"\"\r\n1,2"),
            vec![vec!["a", "b,\"c\""], vec!["1", "2"]]
        );
        assert!(read_table(&parse_csv("Name,Total\nx,1\n")).is_none());
    }
}
