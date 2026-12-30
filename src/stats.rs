use crate::model::{path_template, LogEntry};
use chrono::{FixedOffset, TimeZone, Timelike};
use std::collections::{BTreeMap, HashMap};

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
    /// Slowest individual event in this averaged call group.
    pub entry_id: usize,
    pub label: String,
    /// Average elapsed ms for this call.
    pub ms: f64,
    pub status: Option<i64>,
    pub level: String,
    pub count: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct StatusCounts {
    pub s2xx: usize,
    pub s4xx: usize,
    pub s5xx: usize,
    pub other: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DayCompare {
    pub today_label: String,
    pub yesterday_label: String,
    pub today_events: usize,
    pub yesterday_events: usize,
    pub today_errors: usize,
    pub yesterday_errors: usize,
    pub today_error_rate: f64,
    pub yesterday_error_rate: f64,
    pub today_p95_ms: f64,
    pub yesterday_p95_ms: f64,
    pub today_top_failing: String,
    pub yesterday_top_failing: String,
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
    /// Slowest calls averaged by method + path.
    pub slowest_calls: Vec<SlowCall>,
    /// Most common exception types / error templates.
    pub top_errors: Vec<NamedCount>,
    /// Average elapsed ms by call for the execution-time list.
    pub duration_samples: Vec<NamedMs>,
    /// All HTTP calls bucketed into quarter hours for the Summary heatmap.
    pub call_candles: Vec<LatencyCandle>,
    pub status: StatusCounts,
    pub day_compare: DayCompare,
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
    let mut call_elapsed: HashMap<String, CallElapsed> = HashMap::new();
    let mut call_periods: BTreeMap<i64, (usize, usize)> = BTreeMap::new();
    let mut status = StatusCounts::default();
    let mut dates = std::collections::BTreeSet::new();
    for entry in entries {
        if let Some(ts) = entry.timestamp {
            dates.insert(ts.date_naive());
        }
    }
    let multi_day = dates.len() > 1;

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
            if let Some(ts) = &entry.timestamp {
                let start_ms = period_start_ms(ts.timestamp_millis());
                let slot = call_periods.entry(start_ms).or_default();
                slot.0 += 1;
                if entry.is_http_failure() {
                    slot.1 += 1;
                }
            }
        }

        if let Some(code) = entry.effective_status() {
            match code {
                200..=299 => status.s2xx += 1,
                400..=499 => status.s4xx += 1,
                500..=599 => status.s5xx += 1,
                _ => status.other += 1,
            }
        }
        if entry.is_http_failure() {
            status.failed += 1;
        }

        if matches!(entry.level.as_str(), "Error" | "Fatal") {
            *error_keys.entry(entry.error_cause_key()).or_default() += 1;
        }

        if let Some(ms) = entry.elapsed_ms() {
            let slot = call_elapsed.entry(entry.http_label()).or_default();
            slot.sum += ms;
            slot.count += 1;
            slot.samples.push(ms);
            if ms >= slot.slowest_ms {
                slot.slowest_ms = ms;
                slot.slowest_id = entry.id;
                slot.level = entry.level.as_str().to_string();
            }
        }

        if let Some(ts) = &entry.timestamp {
            let label = if multi_day {
                ts.format("%m-%d %H:00").to_string()
            } else {
                ts.format("%H:00").to_string()
            };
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

    let mut averaged_calls: Vec<SlowCall> = call_elapsed
        .into_iter()
        .map(|(label, mut slot)| {
            let p50 = percentile_of(&mut slot.samples, 0.50);
            let p95 = percentile_of(&mut slot.samples, 0.95);
            let p99 = percentile_of(&mut slot.samples, 0.99);
            SlowCall {
                entry_id: slot.slowest_id,
                label,
                ms: if slot.count > 0 {
                    slot.sum / slot.count as f64
                } else {
                    0.0
                },
                status: None,
                level: slot.level,
                count: slot.count,
                p50_ms: p50,
                p95_ms: p95,
                p99_ms: p99,
            }
        })
        .collect();
    averaged_calls.sort_by(|a, b| {
        b.ms.partial_cmp(&a.ms)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.label.cmp(&b.label))
    });
    let slowest_calls: Vec<_> = averaged_calls.iter().take(12).cloned().collect();

    // Overview execution times: top 20 calls by average duration.
    let duration_samples: Vec<NamedMs> = averaged_calls
        .iter()
        .take(20)
        .map(|c| NamedMs {
            name: c.label.clone(),
            ms: c.ms,
            count: c.count,
        })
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
        b.ms.partial_cmp(&a.ms)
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
        status,
        day_compare: compare_days(entries),
        call_candles: call_periods
            .into_iter()
            .map(|(start_ms, (volume, errors))| LatencyCandle {
                start_ms,
                open: 0.0,
                high: 0.0,
                low: 0.0,
                close: 0.0,
                volume,
                errors,
            })
            .collect(),
    }
}

pub fn build_corr_index(entries: &[LogEntry]) -> HashMap<String, Vec<usize>> {
    let mut index: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, entry) in entries.iter().enumerate() {
        if let Some(corr) = entry.correlation_id() {
            index.entry(corr.to_string()).or_default().push(i);
        }
    }
    index
}

/// Events sharing the same TraceId / RequestId (no RequestPath filter).
#[cfg_attr(not(test), allow(dead_code))]
pub fn related_indices(entries: &[LogEntry], focus: &LogEntry) -> Vec<usize> {
    related_indices_with_index(entries, focus, None)
}

pub fn related_indices_with_index(
    entries: &[LogEntry],
    focus: &LogEntry,
    index: Option<&HashMap<String, Vec<usize>>>,
) -> Vec<usize> {
    let focus_idx = focus.id.min(entries.len().saturating_sub(1));
    let mut idxs: Vec<usize> = if let Some(corr) = focus.correlation_id() {
        if let Some(index) = index {
            index.get(corr).cloned().unwrap_or_default()
        } else {
            entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.correlation_id() == Some(corr))
                .map(|(i, _)| i)
                .collect()
        }
    } else {
        vec![focus_idx]
    };
    idxs.sort_by(|&a, &b| {
        crate::blackbox_log::blackbox_stage(&entries[a])
            .cmp(&crate::blackbox_log::blackbox_stage(&entries[b]))
            .then_with(|| entries[a].timestamp.cmp(&entries[b].timestamp))
            .then_with(|| entries[a].id.cmp(&entries[b].id))
    });
    if idxs.is_empty() {
        idxs.push(focus_idx);
    }
    idxs
}

/// Related events in the order they were logged, so a trace can be read as a flow.
pub fn related_indices_in_time_order(
    entries: &[LogEntry],
    focus: &LogEntry,
    index: Option<&HashMap<String, Vec<usize>>>,
) -> Vec<usize> {
    let mut idxs = related_indices_with_index(entries, focus, index);
    idxs.sort_by(|&a, &b| {
        entries[a]
            .timestamp
            .cmp(&entries[b].timestamp)
            .then_with(|| entries[a].id.cmp(&entries[b].id))
    });
    idxs
}

#[derive(Default)]
struct CallElapsed {
    sum: f64,
    count: usize,
    slowest_ms: f64,
    slowest_id: usize,
    level: String,
    samples: Vec<f64>,
}

fn percentile_of(samples: &mut [f64], q: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let idx = ((samples.len() - 1) as f64 * q).round() as usize;
    let (_, value, _) = samples.select_nth_unstable_by(idx, f64::total_cmp);
    *value
}

fn compare_days(entries: &[&LogEntry]) -> DayCompare {
    let today = chrono::Local::now().date_naive();
    let yesterday = today.pred_opt().unwrap_or(today);
    let mut today_events = 0usize;
    let mut yesterday_events = 0usize;
    let mut today_errors = 0usize;
    let mut yesterday_errors = 0usize;
    let mut today_samples = Vec::new();
    let mut yesterday_samples = Vec::new();
    let mut today_fail: HashMap<String, usize> = HashMap::new();
    let mut yesterday_fail: HashMap<String, usize> = HashMap::new();

    for entry in entries {
        let Some(ts) = entry.timestamp else { continue };
        let day = ts.date_naive();
        let failed = entry.is_http_failure();
        if day == today {
            today_events += 1;
            if matches!(entry.level.as_str(), "Error" | "Fatal") {
                today_errors += 1;
            }
            if let Some(ms) = entry.elapsed_ms() {
                today_samples.push(ms);
            }
            if failed {
                *today_fail.entry(entry.http_label()).or_default() += 1;
            }
        } else if day == yesterday {
            yesterday_events += 1;
            if matches!(entry.level.as_str(), "Error" | "Fatal") {
                yesterday_errors += 1;
            }
            if let Some(ms) = entry.elapsed_ms() {
                yesterday_samples.push(ms);
            }
            if failed {
                *yesterday_fail.entry(entry.http_label()).or_default() += 1;
            }
        }
    }

    DayCompare {
        today_label: today.format("%Y-%m-%d").to_string(),
        yesterday_label: yesterday.format("%Y-%m-%d").to_string(),
        today_events,
        yesterday_events,
        today_errors,
        yesterday_errors,
        today_error_rate: rate(today_errors, today_events),
        yesterday_error_rate: rate(yesterday_errors, yesterday_events),
        today_p95_ms: percentile_of(&mut today_samples, 0.95),
        yesterday_p95_ms: percentile_of(&mut yesterday_samples, 0.95),
        today_top_failing: top_fail(&today_fail),
        yesterday_top_failing: top_fail(&yesterday_fail),
    }
}

fn rate(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 / total as f64) * 100.0
    }
}

fn top_fail(map: &HashMap<String, usize>) -> String {
    map.iter()
        .max_by_key(|(_, c)| *c)
        .map(|(k, _)| k.clone())
        .unwrap_or_else(|| "—".into())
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

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LatencyCandle {
    /// Start of the quarter hour in Unix epoch milliseconds.
    pub start_ms: i64,
    /// Previous average for trend comparison; it can fall outside this period's range.
    pub open: f64,
    pub high: f64,
    pub low: f64,
    pub close: f64,
    pub volume: usize,
    #[serde(default)]
    pub errors: usize,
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

#[derive(Clone)]
pub struct ApiEndpoint {
    pub summary: ApiEndpointSummary,
    periods: Vec<PeriodAgg>,
    // One duration per timed call, in period order, for exact range percentiles.
    samples: Vec<f64>,
}

#[derive(Clone)]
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
        let templated = path_template(path);
        // Borrow method/path during indexing; format the label once per endpoint.
        let series = by_endpoint
            .entry((entry.request_method(), templated))
            .or_default();
        let start_ms = period_start_ms(ts.timestamp_millis());
        let is_error = entry.is_http_failure();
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
                None => path.clone(),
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
            errors: a.errors,
        });
        prev_avg = Some(close);
        range_sum += a.sum;
        range_count += a.count;
        range_errors += a.errors;
        range_min = range_min.min(a.min);
        range_max = range_max.max(a.max);
    }

    if range_count == 0 {
        return (candles, ApiEndpointRangeStats::default());
    }
    // Every range ends at the latest period, so its calls are a contiguous suffix.
    // Reuse a thread-local buffer so select_nth does not reorder stored samples.
    let p95_ms = percentile_p95(&endpoint.samples[endpoint.samples.len() - range_count..]);
    let stats = ApiEndpointRangeStats {
        call_count: range_count,
        avg_ms: range_sum / range_count as f64,
        p95_ms,
        error_rate_pct: (range_errors as f64 / range_count as f64) * 100.0,
        min_ms: range_min,
        max_ms: range_max,
    };

    (candles, stats)
}

fn percentile_p95(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    thread_local! {
        static SCRATCH: std::cell::RefCell<Vec<f64>> = std::cell::RefCell::new(Vec::new());
    }
    SCRATCH.with(|scratch| {
        let mut buf = scratch.borrow_mut();
        buf.clear();
        buf.extend_from_slice(samples);
        let idx = ((buf.len() - 1) as f64 * 0.95).round() as usize;
        let (_, p95, _) = buf.select_nth_unstable_by(idx, f64::total_cmp);
        *p95
    })
}

/// One 15-minute call-volume cell in the analytics heatmap.
#[derive(Debug, Clone, PartialEq)]
pub struct HeatmapCell {
    pub start_ms: i64,
    pub volume: usize,
    pub errors: usize,
    /// 0 = no calls, 1–4 = increasing volume.
    pub level: u8,
    pub label: String,
}

/// GitHub-style grid of calls per 15 minutes.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CallHeatmap {
    pub y_labels: Vec<String>,
    pub x_labels: Vec<String>,
    pub rows: usize,
    pub cols: usize,
    /// Row-major cells. `None` is outside the observed span (GitHub ghost cell).
    pub cells: Vec<Option<HeatmapCell>>,
}

impl CallHeatmap {
    pub fn cell(&self, row: usize, col: usize) -> Option<&HeatmapCell> {
        self.cells
            .get(row * self.cols + col)
            .and_then(Option::as_ref)
    }
}

/// Build a call-volume heatmap from quarter-hour candles.
///
/// Every column is one 15-minute slot. A single local day is one row.
/// Longer spans add one row per date.
pub fn build_call_heatmap(candles: &[LatencyCandle], offset: FixedOffset) -> CallHeatmap {
    let Some(first) = candles.first() else {
        return CallHeatmap::default();
    };
    let last = candles.last().unwrap();
    let first_dt = local_dt(first.start_ms, offset);
    let last_dt = local_dt(last.start_ms, offset);
    let volumes: HashMap<i64, usize> = candles.iter().map(|c| (c.start_ms, c.volume)).collect();
    let errors: HashMap<i64, usize> = candles.iter().map(|c| (c.start_ms, c.errors)).collect();
    let peak = candles.iter().map(|c| c.volume).max().unwrap_or(0);

    day_slot_heatmap(
        first.start_ms,
        last.start_ms,
        first_dt,
        last_dt,
        &volumes,
        &errors,
        peak,
        offset,
    )
}

fn local_dt(start_ms: i64, offset: FixedOffset) -> chrono::DateTime<FixedOffset> {
    offset
        .timestamp_millis_opt(start_ms)
        .single()
        .unwrap_or_else(|| offset.timestamp_millis_opt(0).unwrap())
}

fn volume_level(volume: usize, peak: usize) -> u8 {
    if volume == 0 || peak == 0 {
        0
    } else if peak == 1 {
        4
    } else {
        let share = volume as f64 / peak as f64;
        if share <= 0.25 {
            1
        } else if share <= 0.50 {
            2
        } else if share <= 0.75 {
            3
        } else {
            4
        }
    }
}

fn cell_label(dt: chrono::DateTime<FixedOffset>, volume: usize, errors: usize) -> String {
    let calls = if volume == 1 {
        "1 call".to_string()
    } else {
        format!("{volume} calls")
    };
    if errors == 0 {
        format!("{} · {calls}", dt.format("%b %-d, %H:%M"))
    } else if errors == 1 {
        format!("{} · {calls} · 1 failed", dt.format("%b %-d, %H:%M"))
    } else {
        format!("{} · {calls} · {errors} failed", dt.format("%b %-d, %H:%M"))
    }
}

fn cell_level(volume: usize, peak: usize) -> u8 {
    volume_level(volume, peak)
}

impl HeatmapCell {
    /// Share of calls in this cell that failed, 0–100.
    pub fn fail_pct(&self) -> u8 {
        if self.volume == 0 || self.errors == 0 {
            0
        } else {
            ((self.errors.saturating_mul(100)) / self.volume).clamp(1, 100) as u8
        }
    }
}

fn day_slot_heatmap(
    first_ms: i64,
    last_ms: i64,
    first_dt: chrono::DateTime<FixedOffset>,
    last_dt: chrono::DateTime<FixedOffset>,
    volumes: &HashMap<i64, usize>,
    errors: &HashMap<i64, usize>,
    peak: usize,
    offset: FixedOffset,
) -> CallHeatmap {
    let slot_of =
        |dt: chrono::DateTime<FixedOffset>| (dt.hour() as usize) * 4 + (dt.minute() as usize) / 15;
    let mut min_slot = slot_of(first_dt);
    let mut max_slot = slot_of(last_dt);
    for start_ms in volumes.keys() {
        let slot = slot_of(local_dt(*start_ms, offset));
        min_slot = min_slot.min(slot);
        max_slot = max_slot.max(slot);
    }
    let cols = max_slot.saturating_sub(min_slot) + 1;
    let first_date = first_dt.date_naive();
    let last_date = last_dt.date_naive();
    let rows = (last_date - first_date).num_days().max(0) as usize + 1;
    let show_weekday = rows <= 7;
    let y_labels = (0..rows)
        .map(|i| {
            let date = first_date + chrono::Duration::days(i as i64);
            if show_weekday {
                date.format("%a %-d").to_string()
            } else {
                date.format("%b %-d").to_string()
            }
        })
        .collect();
    let hour_step = if rows == 1 || cols <= 24 {
        1
    } else if cols > 48 {
        3
    } else {
        2
    };
    let x_labels = (min_slot..=max_slot)
        .map(|slot| {
            if slot % 4 == 0 && ((slot / 4) % hour_step == 0) {
                format!("{:02}:00", slot / 4)
            } else {
                String::new()
            }
        })
        .collect();
    let mut cells = Vec::with_capacity(rows * cols);
    for row in 0..rows {
        let date = first_date + chrono::Duration::days(row as i64);
        for col in 0..cols {
            let slot = min_slot + col;
            let naive = date
                .and_hms_opt((slot / 4) as u32, ((slot % 4) * 15) as u32, 0)
                .unwrap();
            let dt = offset
                .from_local_datetime(&naive)
                .single()
                .unwrap_or(first_dt);
            let start_ms = dt.timestamp_millis();
            if start_ms < first_ms || start_ms > last_ms {
                cells.push(None);
                continue;
            }
            let volume = volumes.get(&start_ms).copied().unwrap_or(0);
            let failed = errors.get(&start_ms).copied().unwrap_or(0);
            cells.push(Some(HeatmapCell {
                start_ms,
                volume,
                errors: failed,
                level: cell_level(volume, peak),
                label: cell_label(dt, volume, failed),
            }));
        }
    }
    CallHeatmap {
        y_labels,
        x_labels,
        rows,
        cols,
        cells,
    }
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
        assert_eq!(
            recent,
            compute_endpoint_candles(get, AnalyticsRange::OneHour)
        );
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
        let (candles, stats) =
            compute_endpoint_candles(&index.endpoints[0], AnalyticsRange::OneHour);
        assert_eq!(candles.len(), 2);
        assert_eq!(stats.call_count, 2);
        assert_eq!(stats.avg_ms, 15.0);
        assert_eq!(stats.p95_ms, 20.0);
    }

    fn sast() -> chrono::FixedOffset {
        chrono::FixedOffset::east_opt(2 * 3600).unwrap()
    }

    #[test]
    fn single_day_heatmap_is_one_row_of_quarter_hours() {
        let logs = parse_ndjson(
            r#"{"Timestamp":"2026-12-15T12:00:00+02:00","Properties":{"Path":"/test","Elapsed":10}}
{"Timestamp":"2026-12-15T12:00:10+02:00","Properties":{"Path":"/test","Elapsed":20}}
{"Timestamp":"2026-12-15T12:00:20+02:00","Properties":{"Path":"/test","Elapsed":30}}
{"Timestamp":"2026-12-15T12:45:00+02:00","Properties":{"Path":"/test","Elapsed":35}}"#,
            Path::new("test.json"),
            0,
        );
        let index = compute_api_analytics(&logs.entries);
        let (candles, _) = compute_endpoint_candles(&index.endpoints[0], AnalyticsRange::All);
        let heatmap = build_call_heatmap(&candles, sast());
        assert_eq!(heatmap.rows, 1);
        assert_eq!(heatmap.cols, 4);
        assert_eq!(heatmap.x_labels, ["12:00", "", "", ""]);
        assert_eq!(heatmap.y_labels, ["Tue 15"]);
        let noon = heatmap.cell(0, 0).unwrap();
        assert_eq!(noon.volume, 3);
        assert_eq!(heatmap.cell(0, 1).unwrap().volume, 0);
        assert_eq!(heatmap.cell(0, 2).unwrap().volume, 0);
        assert_eq!(heatmap.cell(0, 3).unwrap().volume, 1);
        assert_eq!(noon.level, 4);
        assert_eq!(noon.errors, 0);
    }

    #[test]
    fn heatmap_marks_failed_periods() {
        let logs = parse_ndjson(
            r#"{"Timestamp":"2026-12-15T12:00:00+02:00","Properties":{"Path":"/test","Elapsed":10}}
{"Timestamp":"2026-12-15T12:00:10+02:00","Properties":{"Path":"/test","Elapsed":20,"StatusCode":500}}
{"Timestamp":"2026-12-15T12:45:00+02:00","Properties":{"Path":"/test","Elapsed":35}}"#,
            Path::new("test.json"),
            0,
        );
        let index = compute_api_analytics(&logs.entries);
        let (candles, _) = compute_endpoint_candles(&index.endpoints[0], AnalyticsRange::All);
        let heatmap = build_call_heatmap(&candles, sast());
        let noon = heatmap.cell(0, 0).unwrap();
        assert_eq!(noon.volume, 2);
        assert_eq!(noon.errors, 1);
        assert_eq!(noon.fail_pct(), 50);
        assert_eq!(noon.level, 4);
        assert!(noon.label.contains("1 failed"));
        assert_eq!(heatmap.cell(0, 3).unwrap().errors, 0);
        assert_eq!(heatmap.cell(0, 3).unwrap().fail_pct(), 0);
    }

    #[test]
    fn mixed_period_level_follows_call_volume() {
        let logs = parse_ndjson(
            r#"{"Timestamp":"2026-12-15T12:00:00+02:00","Properties":{"Path":"/test","Elapsed":10,"StatusCode":500}}
{"Timestamp":"2026-12-15T12:00:10+02:00","Properties":{"Path":"/test","Elapsed":11}}
{"Timestamp":"2026-12-15T12:00:20+02:00","Properties":{"Path":"/test","Elapsed":12}}
{"Timestamp":"2026-12-15T12:00:30+02:00","Properties":{"Path":"/test","Elapsed":13}}
{"Timestamp":"2026-12-15T12:15:00+02:00","Properties":{"Path":"/test","Elapsed":14}}
{"Timestamp":"2026-12-15T12:15:10+02:00","Properties":{"Path":"/test","Elapsed":15}}
{"Timestamp":"2026-12-15T12:15:20+02:00","Properties":{"Path":"/test","Elapsed":16}}
{"Timestamp":"2026-12-15T12:15:30+02:00","Properties":{"Path":"/test","Elapsed":17}}
{"Timestamp":"2026-12-15T12:15:40+02:00","Properties":{"Path":"/test","Elapsed":18}}
{"Timestamp":"2026-12-15T12:15:50+02:00","Properties":{"Path":"/test","Elapsed":19}}
{"Timestamp":"2026-12-15T12:16:00+02:00","Properties":{"Path":"/test","Elapsed":20}}
{"Timestamp":"2026-12-15T12:16:10+02:00","Properties":{"Path":"/test","Elapsed":21}}
{"Timestamp":"2026-12-15T12:16:20+02:00","Properties":{"Path":"/test","Elapsed":22}}
{"Timestamp":"2026-12-15T12:16:30+02:00","Properties":{"Path":"/test","Elapsed":23}}"#,
            Path::new("test.json"),
            0,
        );
        let index = compute_api_analytics(&logs.entries);
        let (candles, _) = compute_endpoint_candles(&index.endpoints[0], AnalyticsRange::All);
        let heatmap = build_call_heatmap(&candles, sast());
        let mixed = heatmap.cell(0, 0).unwrap();
        let busy = heatmap.cell(0, 1).unwrap();
        assert_eq!(mixed.volume, 4);
        assert_eq!(mixed.errors, 1);
        assert_eq!(mixed.fail_pct(), 25);
        assert_eq!(mixed.level, 2);
        assert_eq!(busy.volume, 10);
        assert_eq!(busy.errors, 0);
        assert_eq!(busy.level, 4);
    }

    #[test]
    fn multi_day_heatmap_uses_one_row_per_date() {
        let logs = parse_ndjson(
            r#"{"Timestamp":"2026-12-15T12:00:00+02:00","Properties":{"Path":"/test","Elapsed":10}}
{"Timestamp":"2026-12-16T12:00:00+02:00","Properties":{"Path":"/test","Elapsed":20}}
{"Timestamp":"2026-12-16T12:15:00+02:00","Properties":{"Path":"/test","Elapsed":30}}"#,
            Path::new("test.json"),
            0,
        );
        let index = compute_api_analytics(&logs.entries);
        let (candles, _) = compute_endpoint_candles(&index.endpoints[0], AnalyticsRange::All);
        let heatmap = build_call_heatmap(&candles, sast());
        assert_eq!(heatmap.rows, 2);
        assert_eq!(heatmap.cols, 2);
        assert_eq!(heatmap.y_labels, ["Tue 15", "Wed 16"]);
        assert_eq!(heatmap.x_labels, ["12:00", ""]);
        assert_eq!(heatmap.cell(0, 0).unwrap().volume, 1);
        assert_eq!(heatmap.cell(0, 1).unwrap().volume, 0);
        assert_eq!(heatmap.cell(1, 0).unwrap().volume, 1);
        assert_eq!(heatmap.cell(1, 1).unwrap().volume, 1);
    }

    #[test]
    fn slowest_calls_average_repeated_endpoints() {
        let logs = parse_ndjson(
            r#"{"Timestamp":"2026-12-15T12:00:00+02:00","Properties":{"Method":"GET","Path":"/WealthApi/Portfolio/Dashboard","Elapsed":10000,"StatusCode":200}}
{"Timestamp":"2026-12-15T12:01:00+02:00","Properties":{"Method":"GET","Path":"/WealthApi/Portfolio/Dashboard","Elapsed":20000,"StatusCode":200}}
{"Timestamp":"2026-12-15T12:02:00+02:00","Properties":{"Method":"GET","Path":"/WealthApi/Portfolio/GetSasfinLinkedAccounts","Elapsed":24000,"StatusCode":200}}
{"Timestamp":"2026-12-15T12:03:00+02:00","Properties":{"Method":"GET","Path":"/fast","Elapsed":10,"StatusCode":200}}"#,
            Path::new("test.json"),
            0,
        );
        let refs: Vec<_> = logs.entries.iter().collect();
        let agg = compute(&refs);
        assert_eq!(agg.slowest_calls.len(), 3);
        assert_eq!(
            agg.slowest_calls[0].label,
            "GET /WealthApi/Portfolio/GetSasfinLinkedAccounts"
        );
        assert_eq!(agg.slowest_calls[0].count, 1);
        assert_eq!(
            agg.slowest_calls[1].label,
            "GET /WealthApi/Portfolio/Dashboard"
        );
        assert_eq!(agg.slowest_calls[1].count, 2);
        assert!((agg.slowest_calls[1].ms - 15000.0).abs() < 0.01);
        assert_eq!(agg.slowest_calls[1].entry_id, logs.entries[1].id);
        assert_eq!(agg.duration_samples.len(), 3);
        assert_eq!(
            agg.duration_samples[1].name,
            "GET /WealthApi/Portfolio/Dashboard"
        );
    }

    #[test]
    fn summary_heatmap_counts_all_http_calls() {
        let logs = parse_ndjson(
            r#"{"Timestamp":"2026-12-15T12:00:00+02:00","Properties":{"Path":"/a","Elapsed":10}}
{"Timestamp":"2026-12-15T12:05:00+02:00","Level":"Error","Properties":{"Path":"/b","StatusCode":500}}
{"Timestamp":"2026-12-15T12:20:00+02:00","Properties":{"Path":"/a"}}
{"Timestamp":"2026-12-15T12:21:00+02:00","Level":"Information","Message":"no path"}"#,
            Path::new("test.json"),
            0,
        );
        let refs: Vec<_> = logs.entries.iter().collect();
        let agg = compute(&refs);
        assert_eq!(agg.call_candles.len(), 2);
        assert_eq!(agg.call_candles[0].volume, 2);
        assert_eq!(agg.call_candles[0].errors, 1);
        assert_eq!(agg.call_candles[1].volume, 1);
        assert_eq!(agg.call_candles[1].errors, 0);
    }

    #[test]
    fn related_events_in_time_order_follow_timestamps() {
        let logs = parse_ndjson(
            r#"{"Timestamp":"2026-12-28T04:12:49.937Z","TraceId":"t1","Message":"start","Properties":{"Collection":"api_requests","RequestPath":"/login"}}
{"Timestamp":"2026-12-28T04:12:46.009Z","TraceId":"t1","Message":"db","Properties":{"Collection":"database_operations","RequestPath":"/login"}}
{"Timestamp":"2026-12-28T04:12:49.946Z","TraceId":"t1","Message":"done","Properties":{"Collection":"api_requests","RequestPath":"/login","StatusCode":401}}"#,
            Path::new("test.json"),
            0,
        );
        let index = build_corr_index(&logs.entries);
        let focus = &logs.entries[2];
        let staged = related_indices_with_index(&logs.entries, focus, Some(&index));
        let timed = related_indices_in_time_order(&logs.entries, focus, Some(&index));
        assert_eq!(staged, vec![0, 1, 2]);
        assert_eq!(timed, vec![1, 0, 2]);
        assert_eq!(logs.entries[timed[0]].message, "db");
        assert_eq!(logs.entries[timed[2]].message, "done");
    }
}
