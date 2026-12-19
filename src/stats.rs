use crate::model::LogEntry;
use std::collections::HashMap;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LevelCounts {
    pub total: usize,
    pub information: usize,
    pub warning: usize,
    pub error: usize,
    pub fatal: usize,
    pub debug: usize,
    pub verbose: usize,
    pub other: usize,
}

impl LevelCounts {
    pub fn error_rate_pct(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            ((self.error + self.fatal) as f64 / self.total as f64) * 100.0
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NamedCount {
    pub name: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NamedMs {
    pub name: String,
    pub ms: f64,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SlowCall {
    pub entry_id: usize,
    pub label: String,
    pub ms: f64,
    pub status: Option<i64>,
    pub level: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimelineBucket {
    pub label: String,
    pub information: usize,
    pub warning: usize,
    pub error: usize,
    pub fatal: usize,
    pub other: usize,
}

impl TimelineBucket {
    #[allow(dead_code)]
    pub fn total(&self) -> usize {
        self.information + self.warning + self.error + self.fatal + self.other
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Aggregates {
    pub levels: LevelCounts,
    pub top_templates: Vec<NamedCount>,
    pub top_contexts: Vec<NamedCount>,
    pub timeline: Vec<TimelineBucket>,
    /// Endpoints / paths called the most.
    pub top_paths: Vec<NamedCount>,
    /// Average elapsed ms by path (paths with timing).
    pub slowest_paths: Vec<NamedMs>,
    /// Individual slowest timed events.
    pub slowest_calls: Vec<SlowCall>,
    /// Most common exception types / error templates.
    pub top_errors: Vec<NamedCount>,
    /// Timed HTTP events for the execution-time chart (label, ms), newest-ish sample.
    pub duration_samples: Vec<(String, f64)>,
}

pub fn compute(entries: &[&LogEntry]) -> Aggregates {
    let mut levels = LevelCounts {
        total: entries.len(),
        ..Default::default()
    };
    let mut templates: HashMap<&str, usize> = HashMap::new();
    let mut contexts: HashMap<&str, usize> = HashMap::new();
    let mut paths: HashMap<&str, usize> = HashMap::new();
    let mut path_elapsed: HashMap<&str, (f64, usize)> = HashMap::new();
    let mut error_keys: HashMap<String, usize> = HashMap::new();
    let mut hours: HashMap<String, (usize, usize, usize, usize, usize)> = HashMap::new();
    let mut timed: Vec<SlowCall> = Vec::new();

    for entry in entries {
        match entry.level.as_str() {
            "Information" => levels.information += 1,
            "Warning" => levels.warning += 1,
            "Error" => levels.error += 1,
            "Fatal" => levels.fatal += 1,
            "Debug" => levels.debug += 1,
            "Verbose" => levels.verbose += 1,
            _ => levels.other += 1,
        }

        *templates
            .entry(entry.message_template.as_str())
            .or_default() += 1;

        let ctx = entry.source_context().unwrap_or("(none)");
        *contexts.entry(ctx).or_default() += 1;

        if let Some(path) = entry.request_path_base() {
            *paths.entry(path).or_default() += 1;
            if let Some(ms) = entry.elapsed_ms() {
                let slot = path_elapsed.entry(path).or_insert((0.0, 0));
                slot.0 += ms;
                slot.1 += 1;
            }
        }

        if matches!(entry.level.as_str(), "Error" | "Fatal") {
            *error_keys.entry(entry.error_cause_key()).or_default() += 1;
        }

        if let Some(ms) = entry.elapsed_ms() {
            timed.push(SlowCall {
                entry_id: entry.id,
                label: entry.http_label(),
                ms,
                status: entry.status_code(),
                level: entry.level.as_str().to_string(),
            });
        }

        if let Some(ts) = &entry.timestamp {
            let label = ts.format("%H:00").to_string();
            let slot = hours.entry(label).or_insert((0, 0, 0, 0, 0));
            match entry.level.as_str() {
                "Information" => slot.0 += 1,
                "Warning" => slot.1 += 1,
                "Error" => slot.2 += 1,
                "Fatal" => slot.3 += 1,
                _ => slot.4 += 1,
            }
        }
    }

    timed.sort_by(|a, b| {
        b.ms
            .partial_cmp(&a.ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let slowest_calls: Vec<_> = timed.iter().take(12).cloned().collect();

    // Sample for overview execution chart: top 20 by duration (readable bars).
    let duration_samples: Vec<(String, f64)> = timed
        .iter()
        .take(20)
        .map(|c| (truncate(&c.label, 42), c.ms))
        .collect();

    let mut slowest_paths: Vec<NamedMs> = path_elapsed
        .into_iter()
        .map(|(name, (sum, count))| NamedMs {
            name: name.to_string(),
            ms: if count > 0 { sum / count as f64 } else { 0.0 },
            count,
        })
        .collect();
    slowest_paths.sort_by(|a, b| {
        b.ms
            .partial_cmp(&a.ms)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.name.cmp(&b.name))
    });
    slowest_paths.truncate(10);

    Aggregates {
        levels,
        top_templates: top_n(templates, 8),
        top_contexts: top_n(contexts, 8),
        timeline: {
            let mut keys: Vec<_> = hours.keys().cloned().collect();
            keys.sort();
            keys.into_iter()
                .map(|label| {
                    let (information, warning, error, fatal, other) = hours[&label];
                    TimelineBucket {
                        label,
                        information,
                        warning,
                        error,
                        fatal,
                        other,
                    }
                })
                .collect()
        },
        top_paths: top_n(paths, 12),
        slowest_paths,
        slowest_calls,
        top_errors: top_n_owned(error_keys, 10),
        duration_samples,
    }
}

/// Events sharing the same TraceId / RequestId (no RequestPath filter).
pub fn related_indices(entries: &[LogEntry], focus: &LogEntry) -> Vec<usize> {
    let focus_idx = focus.id.min(entries.len().saturating_sub(1));
    let mut idxs: Vec<usize> = if let Some(corr) = focus.correlation_id() {
        entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.correlation_id() == Some(corr))
            .map(|(i, _)| i)
            .collect()
    } else {
        vec![focus_idx]
    };
    idxs.sort_by(|&a, &b| {
        entries[a]
            .timestamp
            .cmp(&entries[b].timestamp)
            .then_with(|| entries[a].id.cmp(&entries[b].id))
    });
    if idxs.is_empty() {
        idxs.push(focus_idx);
    }
    idxs
}

fn top_n(map: HashMap<&str, usize>, n: usize) -> Vec<NamedCount> {
    let mut items: Vec<_> = map
        .into_iter()
        .map(|(name, count)| NamedCount {
            name: name.to_string(),
            count,
        })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    items.truncate(n);
    items
}

fn top_n_owned(map: HashMap<String, usize>, n: usize) -> Vec<NamedCount> {
    let mut items: Vec<_> = map
        .into_iter()
        .map(|(name, count)| NamedCount { name, count })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    items.truncate(n);
    items
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

pub const ANALYTICS_PERIOD_MINUTES: i64 = 15;
const PERIOD_MS: i64 = ANALYTICS_PERIOD_MINUTES * 60_000;

fn period_start_ms(timestamp_ms: i64) -> i64 {
    timestamp_ms.div_euclid(PERIOD_MS) * PERIOD_MS
}

/// Time window for the Analytics chart, including the latest observed period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AnalyticsRange {
    #[default]
    OneHour,
    SixHours,
    OneDay,
    OneWeek,
    OneMonth,
    All,
}

impl AnalyticsRange {
    pub fn label(self) -> &'static str {
        match self {
            Self::OneHour => "1H",
            Self::SixHours => "6H",
            Self::OneDay => "1D",
            Self::OneWeek => "1W",
            Self::OneMonth => "1M",
            Self::All => "All",
        }
    }

    pub fn all() -> [Self; 6] {
        [
            Self::OneHour,
            Self::SixHours,
            Self::OneDay,
            Self::OneWeek,
            Self::OneMonth,
            Self::All,
        ]
    }

    fn cutoff_ms(self, latest_start_ms: i64) -> i64 {
        let hours = match self {
            Self::OneHour => 1,
            Self::SixHours => 6,
            Self::OneDay => 24,
            Self::OneWeek => 24 * 7,
            Self::OneMonth => 24 * 30,
            Self::All => return i64::MIN,
        };
        latest_start_ms + PERIOD_MS - hours * 3_600_000
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApiEndpointSummary {
    pub key: String,
    pub call_count: usize,
    pub avg_ms: f64,
    /// Recent period averages for the sidenav sparkline (oldest → newest).
    pub sparkline: Vec<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct LatencyCandle {
    /// Start of the quarter hour in Unix epoch milliseconds.
    pub start_ms: i64,
    /// Previous average for trend comparison; it can fall outside this period's range.
    pub open: f64,
    pub high: f64,
    pub low: f64,
    pub close: f64,
    pub volume: usize,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApiEndpointRangeStats {
    pub call_count: usize,
    pub avg_ms: f64,
    pub p95_ms: f64,
    pub error_rate_pct: f64,
    pub min_ms: f64,
    pub max_ms: f64,
}

#[derive(Default)]
pub struct ApiAnalytics {
    pub endpoints: Vec<ApiEndpoint>,
}

pub struct ApiEndpoint {
    pub summary: ApiEndpointSummary,
    periods: Vec<PeriodAgg>,
    // One duration per timed call, in period order, for exact range percentiles.
    samples: Vec<f64>,
}

struct PeriodAgg {
    start_ms: i64,
    sum: f64,
    count: usize,
    min: f64,
    max: f64,
    errors: usize,
}

impl PeriodAgg {
    fn new(start_ms: i64, ms: f64, is_error: bool) -> Self {
        Self {
            start_ms,
            sum: ms,
            count: 1,
            min: ms,
            max: ms,
            errors: usize::from(is_error),
        }
    }

    fn push(&mut self, ms: f64, is_error: bool) {
        self.sum += ms;
        self.count += 1;
        self.min = self.min.min(ms);
        self.max = self.max.max(ms);
        if is_error {
            self.errors += 1;
        }
    }

    fn avg(&self) -> f64 {
        self.sum / self.count as f64
    }
}

/// `load_paths` sorts by timestamp and `filter_indices` preserves that order.
/// Append to each endpoint's last period instead of hashing and sorting every bucket.
pub fn compute_api_analytics<'a>(entries: impl IntoIterator<Item = &'a LogEntry>) -> ApiAnalytics {
    #[derive(Default)]
    struct Series {
        periods: Vec<PeriodAgg>,
        samples: Vec<f64>,
    }
    let mut by_endpoint: HashMap<_, Series> = HashMap::new();

    for entry in entries {
        let Some(ms) = entry.elapsed_ms() else {
            continue;
        };
        let (Some(path), Some(ts)) = (entry.request_path_base(), entry.timestamp) else {
            continue;
        };
        // Borrow method/path during indexing; format the label once per endpoint.
        let series = by_endpoint.entry((entry.request_method(), path)).or_default();
        let start_ms = period_start_ms(ts.timestamp_millis());
        let is_error = matches!(entry.level.as_str(), "Error" | "Fatal")
            || entry.status_code().is_some_and(|c| c >= 400);
        match series.periods.last_mut() {
            Some(p) if p.start_ms == start_ms => p.push(ms, is_error),
            _ => series.periods.push(PeriodAgg::new(start_ms, ms, is_error)),
        }
        series.samples.push(ms);
    }

    let mut endpoints: Vec<_> = by_endpoint
        .into_iter()
        .map(|((method, path), Series { periods, samples })| {
            let key = match method {
                Some(method) => format!("{method} {path}"),
                None => path.to_string(),
            };
            let call_count = samples.len();
            let avg_ms = periods.iter().map(|p| p.sum).sum::<f64>() / call_count as f64;
            let sparkline: Vec<_> = periods[periods.len().saturating_sub(40)..]
                .iter()
                .map(PeriodAgg::avg)
                .collect();
            let summary = ApiEndpointSummary {
                key,
                call_count,
                avg_ms,
                sparkline,
            };
            ApiEndpoint {
                summary,
                periods,
                samples,
            }
        })
        .collect();

    endpoints.sort_by(|a, b| {
        b.summary
            .call_count
            .cmp(&a.summary.call_count)
            .then_with(|| a.summary.key.cmp(&b.summary.key))
    });

    ApiAnalytics { endpoints }
}

/// Quarter-hour candles and per-call range stats for one endpoint.
pub fn compute_endpoint_candles(
    endpoint: &ApiEndpoint,
    range: AnalyticsRange,
) -> (Vec<LatencyCandle>, ApiEndpointRangeStats) {
    let periods = &endpoint.periods;
    let Some(latest) = periods.last() else {
        return (Vec::new(), ApiEndpointRangeStats::default());
    };
    let cutoff_ms = range.cutoff_ms(latest.start_ms);
    let periods = &periods[periods.partition_point(|p| p.start_ms < cutoff_ms)..];

    let mut candles = Vec::with_capacity(periods.len());
    let mut prev_avg: Option<f64> = None;
    let mut range_sum = 0.0;
    let mut range_count = 0usize;
    let mut range_errors = 0usize;
    let mut range_min = f64::INFINITY;
    let mut range_max = f64::NEG_INFINITY;

    for a in periods {
        let close = a.avg();
        let open = prev_avg.unwrap_or(close);
        candles.push(LatencyCandle {
            start_ms: a.start_ms,
            open,
            high: a.max,
            low: a.min,
            close,
            volume: a.count,
        });
        prev_avg = Some(close);
        range_sum += a.sum;
        range_count += a.count;
        range_errors += a.errors;
        range_min = range_min.min(a.min);
        range_max = range_max.max(a.max);
    }

    // Every range ends at the latest period, so its calls are a contiguous suffix.
    let mut samples = endpoint.samples[endpoint.samples.len() - range_count..].to_vec();
    let idx = ((range_count - 1) as f64 * 0.95).round() as usize;
    let (_, p95, _) = samples.select_nth_unstable_by(idx, f64::total_cmp);
    let stats = ApiEndpointRangeStats {
        call_count: range_count,
        avg_ms: range_sum / range_count as f64,
        p95_ms: *p95,
        error_rate_pct: (range_errors as f64 / range_count as f64) * 100.0,
        min_ms: range_min,
        max_ms: range_max,
    };

    (candles, stats)
}

#[cfg(test)]
mod analytics_tests {
    use super::*;
    use crate::parse::parse_ndjson;
    use std::path::Path;

    #[test]
    fn switching_ranges_keeps_endpoint_samples_and_errors_separate() {
        let logs = parse_ndjson(
            r#"{"Timestamp":"2026-12-15T10:00:00Z","Properties":{"Method":"GET","Path":"/a","Elapsed":900}}
{"Timestamp":"2026-12-15T12:00:00Z","Properties":{"Method":"GET","Path":"/a?x=1","Elapsed":30,"StatusCode":500}}
{"Timestamp":"2026-12-15T12:01:00Z","Properties":{"Method":"POST","Path":"/a","Elapsed":700}}
{"Timestamp":"2026-12-15T12:02:00Z","Properties":{"Method":"GET","Path":"/a","Elapsed":10}}"#,
            Path::new("test.json"),
            0,
        );
        let index = compute_api_analytics(&logs.entries);
        assert_eq!(index.endpoints.len(), 2);
        let get = &index.endpoints[0];
        assert_eq!(get.summary.key, "GET /a");
        let recent = compute_endpoint_candles(get, AnalyticsRange::OneHour);
        assert_eq!(recent.1.p95_ms, 30.0);
        assert_eq!(recent.1.error_rate_pct, 50.0);
        let (_, post) = compute_endpoint_candles(&index.endpoints[1], AnalyticsRange::All);
        assert_eq!(post.avg_ms, 700.0);
        let (_, all) = compute_endpoint_candles(get, AnalyticsRange::All);
        assert_eq!(all.p95_ms, 900.0);
        assert_eq!(recent, compute_endpoint_candles(get, AnalyticsRange::OneHour));
    }

    #[test]
    fn quarter_hours_use_individual_calls_and_skip_empty_periods() {
        let logs = parse_ndjson(
            r#"{"Timestamp":"2026-12-15T12:00:00Z","Properties":{"Path":"/test","Elapsed":10}}
{"Timestamp":"2026-12-15T12:00:10Z","Properties":{"Path":"/test","Elapsed":20}}
{"Timestamp":"2026-12-15T12:14:59.999Z","Properties":{"Path":"/test","Elapsed":60}}
{"Timestamp":"2026-12-15T12:15:00Z","Properties":{"Path":"/test","Elapsed":70}}
{"Timestamp":"2026-12-15T12:45:00Z","Properties":{"Path":"/test","Elapsed":35}}"#,
            Path::new("test.json"),
            0,
        );
        let index = compute_api_analytics(&logs.entries);
        let endpoint = &index.endpoints[0];
        let (candles, stats) = compute_endpoint_candles(endpoint, AnalyticsRange::All);
        assert_eq!(candles.len(), 3);
        let first = &candles[0];
        assert_eq!(first.volume, 3);
        assert_eq!((first.low, first.close, first.high), (10.0, 30.0, 60.0));
        assert_eq!(candles[1].start_ms - first.start_ms, 900_000);
        assert_eq!(candles[2].start_ms - first.start_ms, 2_700_000);
        assert_eq!(stats.call_count, 5);
        assert_eq!(stats.avg_ms, 39.0);
        assert_eq!(endpoint.summary.sparkline, [30.0, 70.0, 35.0]);
    }

    #[test]
    fn hour_includes_exactly_four_quarters_even_at_a_boundary() {
        let logs = parse_ndjson(
            r#"{"Timestamp":"2026-12-15T23:00:00Z","Properties":{"Path":"/test","Elapsed":900}}
{"Timestamp":"2026-12-15T23:15:00Z","Properties":{"Path":"/test","Elapsed":10}}
{"Timestamp":"2026-12-16T00:00:00Z","Properties":{"Path":"/test","Elapsed":20}}"#,
            Path::new("test.json"),
            0,
        );
        let index = compute_api_analytics(&logs.entries);
        let (candles, stats) = compute_endpoint_candles(&index.endpoints[0], AnalyticsRange::OneHour);
        assert_eq!(candles.len(), 2);
        assert_eq!(stats.call_count, 2);
        assert_eq!(stats.avg_ms, 15.0);
        assert_eq!(stats.p95_ms, 20.0);
    }
}
