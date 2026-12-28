//! Persist Events grid UI preferences across launches.

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

/// Configurable Watch rule: match HTTP calls by method / path glob / status.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WatchRule {
    pub id: String,
    pub name: String,
    /// Empty = any method.
    #[serde(default)]
    pub method: String,
    /// Glob against request path base (e.g. `*Login*`, `*/Auth/Account/Login`).
    #[serde(default)]
    pub path: String,
    /// Empty = any status. Example: `[400]`.
    #[serde(default)]
    pub statuses: Vec<i64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Alert only at this many calls within `within_minutes`. 0 = alert on every new match.
    #[serde(default)]
    pub at_least: usize,
    #[serde(default)]
    pub within_minutes: u32,
}

impl WatchRule {
    /// Calls and minutes, when the rule has a limit.
    pub fn limit(&self) -> Option<(usize, u32)> {
        (self.at_least > 1 && self.within_minutes > 0)
            .then_some((self.at_least, self.within_minutes))
    }
}

fn default_true() -> bool {
    true
}

/// Editable starter rules written into prefs on first launch (not matching logic).
pub fn default_watch_rules() -> Vec<WatchRule> {
    vec![
        WatchRule {
            id: "default-failed-login".into(),
            name: "Failed logins".into(),
            method: "POST".into(),
            path: "*/Auth/Account/Login".into(),
            statuses: vec![400],
            enabled: true,
            at_least: 0,
            within_minutes: 0,
        },
        WatchRule {
            id: "default-resend-otp".into(),
            name: "Resend OTP SMS".into(),
            method: String::new(),
            path: "*ResendOtpSms*".into(),
            statuses: Vec::new(),
            enabled: true,
            at_least: 0,
            within_minutes: 0,
        },
        WatchRule {
            id: "default-reset-password".into(),
            name: "Reset password".into(),
            method: String::new(),
            path: "*ResetPassword*".into(),
            statuses: Vec::new(),
            enabled: true,
            at_least: 0,
            within_minutes: 0,
        },
        WatchRule {
            id: "default-token-auth".into(),
            name: "Token authenticate".into(),
            method: String::new(),
            path: "*TokenAuthenticate*".into(),
            statuses: Vec::new(),
            enabled: true,
            at_least: 0,
            within_minutes: 0,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiPrefs {
    /// Column ids in display order (Timestamp, Level, prop:SourceContext, …).
    #[serde(default)]
    pub visible_columns: Option<Vec<String>>,
    /// `None` means All; otherwise 50 / 100 / 200.
    #[serde(default = "default_page_size")]
    pub page_size: Option<usize>,
    #[serde(default)]
    pub column_widths: HashMap<String, i32>,
    /// Analytics endpoint list width in px (`None` = default 280).
    #[serde(default)]
    pub analytics_list_width: Option<i32>,
    /// Pinned Analytics endpoint keys (`METHOD path`), most-recent pin first.
    #[serde(default)]
    pub pinned_analytics_endpoints: Vec<String>,
    /// Watch rules for flagged API calls (`None` / missing → seed defaults once).
    #[serde(default)]
    pub watch_rules: Option<Vec<WatchRule>>,
    /// Preset log folders and the day/period used for automatic loads.
    #[serde(default)]
    pub log_setup: Option<LogSetup>,
    #[serde(default)]
    pub saved_views: Vec<SavedView>,
    #[serde(default)]
    pub bookmarks: Vec<String>,
    #[serde(default)]
    pub redact_secrets: bool,
    #[serde(default = "default_tz_offset")]
    pub tz_offset_minutes: i32,
    #[serde(default = "default_true")]
    pub tail_enabled: bool,
    /// Alerts for new findings, error groups and Watch rules.
    #[serde(default = "default_true")]
    pub alerts_enabled: bool,
}

fn default_tz_offset() -> i32 {
    120
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SavedView {
    pub name: String,
    pub filters: SavedFilters,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SavedFilters {
    pub search: String,
    pub source_context: String,
    pub date_from: String,
    pub date_to: String,
    pub property_key: String,
    pub property_value: String,
    pub query: String,
    pub status_family: String,
    #[serde(default)]
    pub tod_from: String,
    #[serde(default)]
    pub tod_to: String,
    pub levels: Vec<String>,
}

/// One saved log folder. The viewer picks the latest day/period from this path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogSource {
    pub id: String,
    pub name: String,
    pub path: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

pub const BLACKBOX_COLLECTIONS: &[&str] = &[
    "api_requests",
    "api_exceptions",
    "database_operations",
    "security_events",
    "performance_metrics",
];

/// Read-only MongoDB source for BlackboxLogs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MongoSource {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_mongo_uri")]
    pub connection_string: String,
    #[serde(default = "default_mongo_database")]
    pub database: String,
    #[serde(default = "default_mongo_collections")]
    pub collections: Vec<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default = "default_mongo_cap")]
    pub max_docs_per_collection: usize,
    /// Optional server-side TenantId filter.
    #[serde(default)]
    pub tenant_id: String,
    /// Optional server-side UserId filter.
    #[serde(default)]
    pub user_id: String,
    /// Optional server-side Severity / Level filter.
    #[serde(default)]
    pub severity: String,
    /// Base64 AES-256-GCM key matching Blackbox__Encryption__Key.
    #[serde(default = "default_decrypt_key")]
    pub decrypt_key: String,
}

fn default_mongo_uri() -> String {
    "mongodb://localhost:27017".into()
}

fn default_mongo_database() -> String {
    "BlackboxLogs".into()
}

fn default_mongo_collections() -> Vec<String> {
    BLACKBOX_COLLECTIONS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn default_mongo_cap() -> usize {
    50_000
}

fn default_decrypt_key() -> String {
    "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=".into()
}

impl Default for MongoSource {
    fn default() -> Self {
        Self {
            enabled: false,
            connection_string: default_mongo_uri(),
            database: default_mongo_database(),
            collections: default_mongo_collections(),
            tls: false,
            max_docs_per_collection: default_mongo_cap(),
            tenant_id: String::new(),
            user_id: String::new(),
            severity: String::new(),
            decrypt_key: default_decrypt_key(),
        }
    }
}

impl MongoSource {
    pub fn enabled_collections(&self) -> Vec<&str> {
        let names: Vec<&str> = if self.collections.is_empty() {
            BLACKBOX_COLLECTIONS.to_vec()
        } else {
            self.collections.iter().map(String::as_str).collect()
        };
        names
            .into_iter()
            .filter(|name| BLACKBOX_COLLECTIONS.contains(name) || !name.is_empty())
            .collect()
    }
}

/// Which files to pick from each preset folder.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadPeriod {
    /// Newest date found in filenames (includes rolled `_001` files).
    #[default]
    LatestDay,
    Today,
    Yesterday,
    /// Specific calendar day (`load_date`).
    Date,
    /// Last N calendar days ending today (`last_n_days`).
    LastDays,
    /// Every JSON log file in the folder, regardless of date.
    All,
}

impl LoadPeriod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LatestDay => "latest_day",
            Self::Today => "today",
            Self::Yesterday => "yesterday",
            Self::Date => "date",
            Self::LastDays => "last_days",
            Self::All => "all",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "today" => Self::Today,
            "yesterday" => Self::Yesterday,
            "date" => Self::Date,
            "last_days" => Self::LastDays,
            "all" => Self::All,
            _ => Self::LatestDay,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogSetup {
    #[serde(default)]
    pub sources: Vec<LogSource>,
    /// Load enabled presets when the app starts.
    #[serde(default = "default_true")]
    pub auto_load: bool,
    #[serde(default)]
    pub period: LoadPeriod,
    /// `YYYY-MM-DD` used when `period` is `Date`.
    #[serde(default)]
    pub load_date: Option<String>,
    #[serde(default = "default_last_n_days")]
    pub last_n_days: u32,
    /// Optional Blackbox MongoDB source. Disabled until the user enables it in Setup.
    #[serde(default)]
    pub mongo: MongoSource,
}

fn default_last_n_days() -> u32 {
    3
}

impl Default for LogSetup {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            auto_load: true,
            period: LoadPeriod::LatestDay,
            load_date: None,
            last_n_days: 3,
            mongo: MongoSource::default(),
        }
    }
}

impl LogSetup {
    pub fn enabled_sources(&self) -> impl Iterator<Item = &LogSource> {
        self.sources.iter().filter(|s| s.enabled)
    }

    pub fn has_enabled_sources(&self) -> bool {
        self.sources.iter().any(|s| s.enabled) || self.mongo.enabled
    }

    pub fn last_n_days_clamped(&self) -> u32 {
        self.last_n_days.clamp(1, 31)
    }

    /// Calendar day shown by the preset date control.
    pub fn selected_day(&self, today: NaiveDate) -> NaiveDate {
        match self.period {
            LoadPeriod::Yesterday => today.pred_opt().unwrap_or(today),
            LoadPeriod::Date => self
                .load_date
                .as_deref()
                .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
                .unwrap_or(today),
            LoadPeriod::Today | LoadPeriod::LatestDay | LoadPeriod::LastDays | LoadPeriod::All => {
                today
            }
        }
    }

    /// Load one calendar day from the preset folders and MongoDB.
    pub fn set_selected_day(&mut self, day: NaiveDate, today: NaiveDate) {
        self.load_date = Some(day.format("%Y-%m-%d").to_string());
        self.period = if day == today {
            LoadPeriod::Today
        } else {
            LoadPeriod::Date
        };
    }

    /// True when the current period already loads this single calendar day.
    pub fn is_selected_day(&self, day: NaiveDate, today: NaiveDate) -> bool {
        match self.period {
            LoadPeriod::Today => day == today,
            LoadPeriod::Yesterday => day == today.pred_opt().unwrap_or(today),
            LoadPeriod::Date => self.selected_day(today) == day,
            _ => false,
        }
    }
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            visible_columns: None,
            page_size: Some(50),
            column_widths: HashMap::new(),
            analytics_list_width: None,
            pinned_analytics_endpoints: Vec::new(),
            watch_rules: Some(default_watch_rules()),
            log_setup: Some(LogSetup::default()),
            saved_views: Vec::new(),
            bookmarks: Vec::new(),
            redact_secrets: false,
            tz_offset_minutes: 120,
            tail_enabled: true,
            alerts_enabled: true,
        }
    }
}

fn default_page_size() -> Option<usize> {
    Some(50)
}

/// Folder for everything the viewer saves on this PC.
pub fn data_dir() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
        })?;
    Some(base.join("serilog-viewer"))
}

fn prefs_path() -> Option<PathBuf> {
    Some(data_dir()?.join("ui-prefs.json"))
}

pub fn load_ui_prefs() -> UiPrefs {
    let Some(path) = prefs_path() else {
        return UiPrefs::default();
    };
    match fs::read_to_string(&path) {
        Ok(text) => {
            let mut prefs: UiPrefs = serde_json::from_str(&text).unwrap_or_default();
            // Seed editable defaults once when the field was absent (older prefs files).
            if prefs.watch_rules.is_none() {
                prefs.watch_rules = Some(default_watch_rules());
                save_ui_prefs(&prefs);
            }
            prefs
        }
        Err(_) => UiPrefs::default(),
    }
}

/// Watch rules from prefs (always a concrete list; never panics).
pub fn load_watch_rules() -> Vec<WatchRule> {
    load_ui_prefs()
        .watch_rules
        .unwrap_or_else(default_watch_rules)
}

pub fn save_watch_rules(rules: &[WatchRule]) {
    let mut prefs = load_ui_prefs();
    prefs.watch_rules = Some(rules.to_vec());
    save_ui_prefs(&prefs);
}

/// Stable-enough id for new rules without an extra crate.
pub fn new_watch_rule_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("rule-{ms}")
}

pub fn save_ui_prefs(prefs: &UiPrefs) {
    let Some(path) = prefs_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(text) = serde_json::to_string_pretty(prefs) {
        let _ = fs::write(path, text);
    }
}

pub fn save_grid_prefs(
    column_order: &[String],
    page_size: Option<usize>,
    column_widths: &HashMap<String, i32>,
) {
    let mut prefs = load_ui_prefs();
    prefs.visible_columns = Some(column_order.to_vec());
    prefs.page_size = page_size;
    prefs.column_widths = column_widths.clone();
    save_ui_prefs(&prefs);
}

pub fn save_analytics_list_width(width: i32) {
    let mut prefs = load_ui_prefs();
    prefs.analytics_list_width = Some(width);
    save_ui_prefs(&prefs);
}

pub fn save_pinned_analytics_endpoints(keys: &[String]) {
    let mut prefs = load_ui_prefs();
    prefs.pinned_analytics_endpoints = keys.to_vec();
    save_ui_prefs(&prefs);
}

pub fn load_log_setup() -> LogSetup {
    load_ui_prefs().log_setup.unwrap_or_default()
}

pub fn save_log_setup(setup: &LogSetup) {
    let mut prefs = load_ui_prefs();
    prefs.log_setup = Some(setup.clone());
    save_ui_prefs(&prefs);
}

/// Stable-enough id for new log sources without an extra crate.
pub fn new_log_source_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("source-{ms}")
}

/// Apply saved column order to the current column set.
/// Unknown/stale ids are dropped; available ids missing from saved are appended
/// in `fallback` order. If nothing matches, return `fallback`.
pub fn resolve_column_order(
    available: &HashSet<String>,
    saved: Option<&[String]>,
    fallback: Vec<String>,
) -> Vec<String> {
    let Some(saved) = saved else {
        return fallback;
    };

    let mut seen = HashSet::new();
    let mut ordered: Vec<String> = Vec::new();
    for id in saved {
        if available.contains(id) && seen.insert(id.clone()) {
            ordered.push(id.clone());
        }
    }

    if ordered.is_empty() {
        return fallback;
    }

    for id in &fallback {
        if available.contains(id) && seen.insert(id.clone()) {
            ordered.push(id.clone());
        }
    }
    ordered
}

/// Move `from_id` so it is inserted immediately before `to_id`.
///
/// Target index is resolved *after* removal so moving right does not overshoot
/// (the classic `remove` + `insert(old_to)` bug).
pub fn reorder_columns(order: &mut Vec<String>, from_id: &str, to_id: &str) {
    if from_id == to_id {
        return;
    }
    let Some(from) = order.iter().position(|id| id == from_id) else {
        return;
    };
    if !order.iter().any(|id| id == to_id) {
        return;
    }
    let item = order.remove(from);
    let Some(to) = order.iter().position(|id| id == to_id) else {
        order.insert(from.min(order.len()), item);
        return;
    };
    order.insert(to, item);
}

/// Swap two column ids if both are present (used by ← → controls).
pub fn swap_columns(order: &mut Vec<String>, a: &str, b: &str) {
    if a == b {
        return;
    }
    let Some(i) = order.iter().position(|id| id == a) else {
        return;
    };
    let Some(j) = order.iter().position(|id| id == b) else {
        return;
    };
    order.swap(i, j);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_preserves_saved_order() {
        let available: HashSet<_> = ["a", "b", "c", "d"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let saved = vec!["c".into(), "a".into()];
        let fallback = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        assert_eq!(
            resolve_column_order(&available, Some(&saved), fallback),
            vec!["c", "a", "b", "d"]
        );
    }

    #[test]
    fn reorder_moves_column_left() {
        let mut order = vec!["a".into(), "b".into(), "c".into()];
        reorder_columns(&mut order, "c", "a");
        assert_eq!(order, vec!["c", "a", "b"]);
    }

    #[test]
    fn reorder_moves_column_right_without_overshoot() {
        let mut order = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        reorder_columns(&mut order, "a", "c");
        assert_eq!(order, vec!["b", "a", "c", "d"]);
    }

    #[test]
    fn swap_adjacent_columns() {
        let mut order = vec!["a".into(), "b".into(), "c".into()];
        swap_columns(&mut order, "b", "c");
        assert_eq!(order, vec!["a", "c", "b"]);
    }

    #[test]
    fn older_prefs_files_still_load() {
        let prefs: UiPrefs = serde_json::from_str(
            r#"{"watch_rules":[{"id":"a","name":"Failed logins","path":"*Login*","statuses":[400]}],"tail_enabled":false}"#,
        )
        .unwrap();
        assert!(prefs.alerts_enabled && !prefs.tail_enabled);
        let rule = &prefs.watch_rules.unwrap()[0];
        assert!(rule.enabled);
        assert_eq!(rule.limit(), None);
    }

    #[test]
    fn load_period_parses_all() {
        assert_eq!(LoadPeriod::parse("all"), LoadPeriod::All);
        assert_eq!(LoadPeriod::All.as_str(), "all");
        assert_eq!(
            serde_json::from_str::<LoadPeriod>("\"all\"").unwrap(),
            LoadPeriod::All
        );
    }

    #[test]
    fn selected_day_follows_period_and_load_date() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 27).unwrap();
        let yesterday = NaiveDate::from_ymd_opt(2026, 12, 26).unwrap();
        let mut setup = LogSetup {
            period: LoadPeriod::Today,
            ..LogSetup::default()
        };
        assert_eq!(setup.selected_day(today), today);
        setup.period = LoadPeriod::Yesterday;
        assert_eq!(setup.selected_day(today), yesterday);
        setup.set_selected_day(yesterday, today);
        assert_eq!(setup.period, LoadPeriod::Date);
        assert_eq!(setup.load_date.as_deref(), Some("2026-12-26"));
        assert!(setup.is_selected_day(yesterday, today));
        setup.set_selected_day(today, today);
        assert_eq!(setup.period, LoadPeriod::Today);
        assert!(setup.is_selected_day(today, today));
    }
}
