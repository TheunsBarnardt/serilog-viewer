//! Known security problems (CVEs) in the packages and .NET versions of the user's own apps.
//!
//! Sources: the NuGet list (compared on this PC), npm audit, OSV for the details, the CISA list
//! of problems that are used in attacks, and Microsoft's list of supported .NET versions.

use crate::packages::{self, AppPackages, Ecosystem, Package, Runtime, Usage};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

const NUGET: &str = "https://api.nuget.org/v3/vulnerabilities/index.json";
const NPM: &str = "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk";
const OSV: &str = "https://api.osv.dev/v1/vulns/";
const CISA: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const DOTNET: &str =
    "https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/releases-index.json";
const NPM_BATCH: usize = 400;
const DETAIL_THREADS: usize = 8;

// ---- What is saved ----

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    pub apps: Vec<App>,
    pub report: Option<Report>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct App {
    pub folder: PathBuf,
    /// Git or Azure DevOps repository address. Empty when the app is read from `folder`.
    pub remote: String,
    /// `None` means the files as they are in the folder now, or the default branch on the repository.
    pub branch: Option<String>,
}

impl App {
    pub fn name(&self) -> String {
        if let Some(name) = self.folder.file_name().filter(|n| !n.is_empty()) {
            return name.to_string_lossy().into_owned();
        }
        if !self.remote.is_empty() {
            return self
                .remote
                .rsplit(['/', ':'])
                .find(|part| !part.is_empty())
                .unwrap_or(self.remote.as_str())
                .trim_end_matches(".git")
                .to_string();
        }
        self.folder.to_string_lossy().into_owned()
    }

    /// Stable key for the list: the folder when there is one, otherwise the repository path.
    pub fn id(&self) -> String {
        if !self.folder.as_os_str().is_empty() {
            self.folder.to_string_lossy().into_owned()
        } else {
            self.remote.clone()
        }
    }

    pub fn source_label(&self) -> String {
        if !self.remote.is_empty() && self.folder.as_os_str().is_empty() {
            self.remote.clone()
        } else if !self.remote.is_empty() {
            format!("{} · {}", self.folder.display(), self.remote)
        } else {
            self.folder.display().to_string()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub checked_ms: i64,
    pub risks: Vec<Risk>,
    pub apps: Vec<CheckedApp>,
    /// Sources that did not answer, so parts of the check are missing.
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CheckedApp {
    pub app: App,
    pub commit_date: Option<String>,
    pub packages: usize,
    /// The .NET patch the server needs, for versions that still get updates.
    pub server: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Package(Ecosystem),
    /// A .NET version without security updates.
    DotNet,
    /// A website on the .NET Framework, which is updated with Windows.
    FrameworkSite,
}

/// One thing to update, with everything that is wrong with it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Risk {
    pub kind: Kind,
    pub name: String,
    pub version: String,
    pub uses: Vec<Use>,
    /// The lowest version that solves all problems. For .NET, the version to move to.
    pub fix: Option<String>,
    /// For .NET: the day the security updates stopped.
    #[serde(default)]
    pub ended: Option<String>,
    pub problems: Vec<Problem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Use {
    pub app: String,
    pub parts: Vec<String>,
    pub direct: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Problem {
    pub id: String,
    pub cve: Option<String>,
    pub title: String,
    pub severity: Severity,
    pub effect: String,
    pub exploited: Option<Exploited>,
}

impl Problem {
    pub fn label(&self) -> &str {
        self.cve.as_deref().unwrap_or(&self.id)
    }

    pub fn url(&self) -> String {
        match &self.cve {
            Some(cve) => format!("https://radar.cloudflare.com/zero-wire/cves/{cve}"),
            None => self.advisory_url(),
        }
    }

    /// The public CVE page, when this problem has a CVE number.
    pub fn cve_url(&self) -> Option<String> {
        self.cve
            .as_ref()
            .map(|cve| format!("https://nvd.nist.gov/vuln/detail/{cve}"))
    }

    pub fn advisory_url(&self) -> String {
        format!("https://github.com/advisories/{}", self.id)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Exploited {
    pub since: String,
    pub ransomware: bool,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum Severity {
    Low,
    #[default]
    Moderate,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Moderate => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text.to_ascii_lowercase().as_str() {
            "low" | "info" => Self::Low,
            "moderate" | "medium" => Self::Moderate,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Urgency {
    First,
    Next,
    Later,
}

impl Risk {
    pub fn exploited(&self) -> bool {
        self.problems.iter().any(|p| p.exploited.is_some())
    }

    pub fn severity(&self) -> Severity {
        let worst = self.problems.iter().map(|p| p.severity).max();
        worst.unwrap_or(Severity::High)
    }

    pub fn urgency(&self) -> Urgency {
        match self.severity() {
            _ if self.exploited() || !matches!(self.kind, Kind::Package(_)) => Urgency::First,
            Severity::Critical => Urgency::First,
            Severity::High => Urgency::Next,
            _ => Urgency::Later,
        }
    }

    /// What to do, in one or two sentences.
    pub fn action(&self) -> String {
        let name = &self.name;
        match (self.kind, &self.fix) {
            (Kind::DotNet, Some(fix)) => format!(
                "Move these projects to .NET {fix}. Until then, new problems in {name} stay open."
            ),
            (Kind::DotNet, None) => "Move these projects to a supported .NET version.".into(),
            (Kind::FrameworkSite, _) => "Check if this website still runs on a server. If it does, install the latest Windows and .NET Framework updates there and restart. The viewer cannot see which updates a server has.".into(),
            (Kind::Package(_), None) => "No version without these problems is listed. Read the problems below to see if your app uses the part that is affected, or replace the package.".into(),
            (Kind::Package(ecosystem), Some(fix)) => {
                if self.uses.iter().any(|u| u.direct) {
                    format!("Update {name} to {fix} or newer, then build and release the app again.")
                } else {
                    let own = match ecosystem {
                        Ecosystem::NuGet => "add it to the project yourself with that version",
                        Ecosystem::Npm => "set that version under overrides in package.json",
                    };
                    format!("Another package brings this in. Update that package so {name} becomes {fix} or newer, or {own}.")
                }
            }
        }
    }
}

fn saved_path() -> Option<PathBuf> {
    Some(crate::prefs::data_dir()?.join("known-risks.json"))
}

pub fn load_saved() -> Saved {
    saved_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

pub fn save(saved: &Saved) -> Result<(), String> {
    let path = saved_path().ok_or("No folder to save the apps in.")?;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let text = serde_json::to_string_pretty(saved).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("Could not save the apps: {e}"))
}

// ---- Versions ----

/// A NuGet or npm version. Compares numbers first, and a preview comes before the release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    numbers: [u64; 4],
    preview: Vec<String>,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().trim_start_matches(['v', '=']);
        let text = text.split('+').next()?;
        let (main, preview) = text.split_once('-').unwrap_or((text, ""));
        let mut numbers = [0; 4];
        for (n, part) in main.split('.').enumerate() {
            *numbers.get_mut(n)? = part.parse().ok()?;
        }
        let preview = preview.split('.').filter(|p| !p.is_empty());
        Some(Self {
            numbers,
            preview: preview.map(str::to_ascii_lowercase).collect(),
        })
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.numbers.cmp(&other.numbers).then_with(|| {
            match (self.preview.is_empty(), other.preview.is_empty()) {
                (true, true) => return Ordering::Equal,
                (true, false) => return Ordering::Greater,
                (false, true) => return Ordering::Less,
                _ => {}
            }
            for (a, b) in self.preview.iter().zip(&other.preview) {
                let order = match (a.parse::<u64>(), b.parse::<u64>()) {
                    (Ok(a), Ok(b)) => a.cmp(&b),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    _ => a.cmp(b),
                };
                if order != Ordering::Equal {
                    return order;
                }
            }
            self.preview.len().cmp(&other.preview.len())
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// `None` when the version is outside the range. Otherwise the first version after the range,
/// when the range tells. A range that cannot be read counts as a match, so nothing is hidden.
type InRange = Option<Option<String>>;

/// NuGet: `[16.0.0, 16.3.0)`, `(, 5.8.4)` or `[1.0.0]`.
fn in_nuget_range(version: &str, range: &str) -> InRange {
    let Some(version) = Version::parse(version) else {
        return Some(None);
    };
    let range = range.trim();
    let inner = range.trim_matches(['[', ']', '(', ')']);
    let Some((low, high)) = inner.split_once(',') else {
        let same = Version::parse(inner).is_none_or(|v| v == version);
        return same.then_some(None);
    };
    let (low, high) = (low.trim(), high.trim());
    if let Some(low) = Version::parse(low) {
        if version < low || (version == low && range.starts_with('(')) {
            return None;
        }
    }
    let Some(end) = Version::parse(high) else {
        return Some(None);
    };
    match version.cmp(&end) {
        Ordering::Greater => None,
        Ordering::Equal if range.ends_with(')') => None,
        _ => Some(range.ends_with(')').then(|| high.to_string())),
    }
}

/// npm: `>=7.0.0 <7.29.1 || <6.1.0`.
fn in_npm_range(version: &str, range: &str) -> InRange {
    let Some(version) = Version::parse(version) else {
        return Some(None);
    };
    range.split("||").find_map(|part| {
        // `>= 1.0.0` can have a space after the sign.
        let part = part
            .replace("= ", "=")
            .replace("< ", "<")
            .replace("> ", ">");
        let mut end = None;
        for rule in part.split([' ', ',']).filter(|r| !r.is_empty()) {
            let at = rule
                .find(|c| !matches!(c, '<' | '>' | '='))
                .unwrap_or(rule.len());
            let (sign, text) = rule.split_at(at);
            let Some(limit) = Version::parse(text) else {
                continue;
            };
            let order = version.cmp(&limit);
            let fits = match sign {
                "<" => order.is_lt(),
                "<=" => order.is_le(),
                ">" => order.is_gt(),
                ">=" => order.is_ge(),
                _ => order.is_eq(),
            };
            if !fits {
                return None;
            }
            if sign == "<" {
                end = Some(text.to_string());
            }
        }
        Some(end)
    })
}

// ---- Checking ----

/// A problem as named by NuGet or npm, before the details are read.
#[derive(Debug, Clone, PartialEq)]
struct Hit {
    id: String,
    title: String,
    severity: Severity,
    fix: Option<String>,
}

type Hits = BTreeMap<Package, Vec<Hit>>;

fn advisory_id(url: &str) -> String {
    url.rsplit('/').next().unwrap_or(url).to_string()
}

fn add_hit(hits: &mut Hits, package: &Package, hit: Hit) {
    let list = hits.entry(package.clone()).or_default();
    if !list.iter().any(|h| h.id == hit.id) {
        list.push(hit);
    }
}

fn nuget_hits(hits: &mut Hits, list: &Value, packages: &BTreeSet<Package>) {
    for package in packages.iter().filter(|p| p.ecosystem == Ecosystem::NuGet) {
        let entries = list[package.name.to_ascii_lowercase()].as_array();
        for entry in entries.into_iter().flatten() {
            let range = entry["versions"].as_str().unwrap_or("");
            if let Some(fix) = in_nuget_range(&package.version, range) {
                let severity = match entry["severity"].as_u64() {
                    Some(0) => Severity::Low,
                    Some(2) => Severity::High,
                    Some(3) => Severity::Critical,
                    _ => Severity::Moderate,
                };
                let hit = Hit {
                    id: advisory_id(entry["url"].as_str().unwrap_or("")),
                    title: String::new(),
                    severity,
                    fix,
                };
                add_hit(hits, package, hit);
            }
        }
    }
}

fn npm_hits(hits: &mut Hits, answer: &Value, packages: &BTreeSet<Package>) {
    for package in packages.iter().filter(|p| p.ecosystem == Ecosystem::Npm) {
        for entry in answer[&package.name].as_array().into_iter().flatten() {
            let range = entry["vulnerable_versions"].as_str().unwrap_or("");
            if let Some(fix) = in_npm_range(&package.version, range) {
                let severity = entry["severity"].as_str().and_then(Severity::parse);
                let hit = Hit {
                    id: advisory_id(entry["url"].as_str().unwrap_or("")),
                    title: entry["title"].as_str().unwrap_or("").to_string(),
                    severity: severity.unwrap_or_default(),
                    fix,
                };
                add_hit(hits, package, hit);
            }
        }
    }
}

/// The first fixed version after this one, from the details of a problem.
fn fix_from_details(details: &Value, package: &Package) -> Option<String> {
    let now = Version::parse(&package.version)?;
    let affected = details["affected"].as_array()?.iter();
    affected
        .filter(|a| {
            let name = a["package"]["name"].as_str().unwrap_or("");
            name.eq_ignore_ascii_case(&package.name)
        })
        .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
        .flat_map(|r| r["events"].as_array().into_iter().flatten())
        .filter_map(|e| e["fixed"].as_str())
        .filter_map(|f| Some((Version::parse(f)?, f)))
        .filter(|(v, _)| *v > now)
        .min()
        .map(|(_, f)| f.to_string())
}

/// What an attacker needs and what can go wrong, from the CVSS code of a problem.
fn effect(vector: &str) -> String {
    let codes: HashMap<&str, &str> = vector
        .split('/')
        .filter_map(|c| c.split_once(':'))
        .collect();
    let code = |names: [&str; 2]| names.iter().find_map(|n| codes.get(n)).copied();
    let (Some(from), Some(login)) = (codes.get("AV"), codes.get("PR")) else {
        return String::new();
    };
    let mut text = match (*from, *login) {
        ("N", "N") => "Can be used over the network without logging in.",
        ("N", _) => "Can be used over the network by someone who is logged in.",
        _ => "Needs access to the computer or its local network.",
    }
    .to_string();
    if codes.get("UI").is_some_and(|ui| *ui != "N") {
        text += " Someone has to open a page or link first.";
    }
    let parts: Vec<&str> = [
        (code(["C", "VC"]), "read data it should not see"),
        (code(["I", "VI"]), "change data or run its own code"),
        (code(["A", "VA"]), "make the app slow or stop it"),
    ]
    .into_iter()
    .filter(|(level, _)| *level == Some("H"))
    .map(|(_, text)| text)
    .collect();
    match parts.split_last() {
        None => text += " The damage is limited.",
        Some((last, [])) => text += &format!(" An attacker can {last}."),
        Some((last, rest)) => {
            text += &format!(" An attacker can {} and {last}.", rest.join(", "));
        }
    }
    text
}

/// Microsoft puts the number in front of every title.
fn clean_title(title: &str) -> String {
    title
        .strip_prefix("Microsoft Security Advisory ")
        .and_then(|t| t.split_once([' ', ':']))
        .map(|(_number, text)| text.trim_start_matches([' ', '-', '–', '|', ':']))
        .filter(|text| !text.is_empty())
        .unwrap_or(title)
        .trim()
        .to_string()
}

struct Known {
    /// Problems that are used in attacks, by CVE number.
    exploited: HashMap<String, Exploited>,
    /// The ones in the .NET Framework, newest first.
    framework: Vec<Problem>,
}

fn read_cisa(list: &Value) -> Known {
    let mut known = Known {
        exploited: HashMap::new(),
        framework: Vec::new(),
    };
    for v in list["vulnerabilities"].as_array().into_iter().flatten() {
        let text = |key: &str| v[key].as_str().unwrap_or("").to_string();
        let exploited = Exploited {
            since: text("dateAdded"),
            ransomware: v["knownRansomwareCampaignUse"] == "Known",
        };
        let cve = text("cveID");
        if text("vendorProject") == "Microsoft" && text("product").contains(".NET Framework") {
            known.framework.push(Problem {
                id: cve.clone(),
                cve: Some(cve.clone()),
                title: text("vulnerabilityName"),
                severity: Severity::Critical,
                effect: text("shortDescription"),
                exploited: Some(exploited.clone()),
            });
        }
        known.exploited.insert(cve, exploited);
    }
    let since = |p: &Problem| p.exploited.as_ref().map(|e| e.since.clone());
    known.framework.sort_by_key(|p| std::cmp::Reverse(since(p)));
    known
}

struct DotNetSupport {
    /// Version → the day its updates stopped, only when they have stopped.
    ended: HashMap<String, String>,
    /// The newest version with long support.
    move_to: Option<String>,
    /// Version → its newest patch and the day that came out.
    patches: HashMap<String, (String, String)>,
}

impl DotNetSupport {
    /// Parts of .NET itself are not in the package list. The server decides their version.
    fn server_needs(&self, app: &AppPackages) -> Vec<String> {
        let versions = app.runtimes.keys().filter_map(|r| match r {
            Runtime::DotNet(version) => self.patches.get(version),
            Runtime::FrameworkSite => None,
        });
        versions
            .map(|(patch, day)| {
                format!(
                    "The server needs .NET {patch} or newer, from {}. The viewer cannot see what is installed there.",
                    long_day(day)
                )
            })
            .collect()
    }
}

fn read_support(list: &Value) -> DotNetSupport {
    let mut support = DotNetSupport {
        ended: HashMap::new(),
        move_to: None,
        patches: HashMap::new(),
    };
    let mut best = None;
    for r in list["releases-index"].as_array().into_iter().flatten() {
        let version = r["channel-version"].as_str().unwrap_or("").to_string();
        if r["support-phase"] == "eol" {
            let day = r["eol-date"].as_str().unwrap_or("").to_string();
            support.ended.insert(version, day);
            continue;
        }
        let text = |key: &str| r[key].as_str().unwrap_or("").to_string();
        let patch = (text("latest-runtime"), text("latest-release-date"));
        support.patches.insert(version.clone(), patch);
        if r["release-type"] == "lts" && r["support-phase"] == "active" {
            best = best.max(Version::parse(&version).map(|v| (v, version)));
        }
    }
    support.move_to = best.map(|(_, name)| name);
    support
}

struct Web(ureq::Agent);

impl Web {
    fn new() -> Self {
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
        // The certificates of Windows, because a company network can have its own.
        let tls = TlsConfig::builder()
            .provider(TlsProvider::NativeTls)
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(60)))
            .user_agent("serilog-viewer")
            .build();
        Self(config.into())
    }

    fn read(
        answer: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Value, String> {
        let mut answer = answer.map_err(|e| e.to_string())?;
        let body = answer.body_mut().with_config().limit(100 * 1024 * 1024);
        body.read_json().map_err(|e| e.to_string())
    }

    fn get(&self, url: &str) -> Result<Value, String> {
        Self::read(self.0.get(url).call())
    }

    fn post(&self, url: &str, body: &Value) -> Result<Value, String> {
        Self::read(self.0.post(url).send_json(body))
    }

    /// The full list and the changes since then.
    fn nuget(&self, hits: &mut Hits, packages: &BTreeSet<Package>) -> Result<(), String> {
        let index = self.get(NUGET)?;
        let pages: Vec<&str> = index
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["@id"].as_str())
            .collect();
        if pages.is_empty() {
            return Err("the list is empty".into());
        }
        for page in pages {
            nuget_hits(hits, &self.get(page)?, packages);
        }
        Ok(())
    }

    fn npm(&self, hits: &mut Hits, packages: &BTreeSet<Package>) -> Result<(), String> {
        let mut versions: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for p in packages.iter().filter(|p| p.ecosystem == Ecosystem::Npm) {
            versions.entry(&p.name).or_default().push(&p.version);
        }
        let all: Vec<_> = versions.into_iter().collect();
        for batch in all.chunks(NPM_BATCH) {
            let body: serde_json::Map<String, Value> = batch
                .iter()
                .map(|(name, versions)| (name.to_string(), Value::from(versions.clone())))
                .collect();
            npm_hits(hits, &self.post(NPM, &Value::Object(body))?, packages);
        }
        Ok(())
    }

    fn details(&self, ids: &[String]) -> HashMap<String, Value> {
        let size = ids.len().div_ceil(DETAIL_THREADS).max(1);
        std::thread::scope(|scope| {
            let threads: Vec<_> = ids
                .chunks(size)
                .map(|chunk| {
                    scope.spawn(move || {
                        let read = |id: &String| {
                            let url = format!("{OSV}{id}");
                            let answer = self.get(&url).or_else(|_| self.get(&url));
                            answer.ok().map(|v| (id.clone(), v))
                        };
                        chunk.iter().filter_map(read).collect::<Vec<_>>()
                    })
                })
                .collect();
            threads
                .into_iter()
                .flat_map(|t| t.join().unwrap_or_default())
                .collect()
        })
    }
}

/// Reads the packages of one app. Slow: it can run `dotnet restore`.
pub fn read_app(app: &App) -> (CheckedApp, AppPackages) {
    let read = if app.remote.trim().is_empty() {
        packages::read_app(&app.folder, app.branch.as_deref())
    } else {
        packages::read_remote(&app.remote, app.branch.as_deref())
    };
    let mut found = read.unwrap_or_else(|e| AppPackages {
        notes: vec![format!("This app was not checked. {e}")],
        ..AppPackages::default()
    });
    if app.remote.trim().is_empty()
        && found.packages.is_empty()
        && found.runtimes.is_empty()
        && found.notes.iter().any(|n| n.contains("No .NET projects"))
    {
        found.notes.push(
            "This folder has no source to check. Fill in the Git or Azure DevOps path and the branch to check before you deploy."
                .into(),
        );
    }
    let checked = CheckedApp {
        app: app.clone(),
        commit_date: found.commit_date.clone(),
        packages: found.packages.len(),
        server: Vec::new(),
        notes: found.notes.clone(),
    };
    (checked, found)
}

/// Compares the packages of all apps with the known problems.
pub fn look_up(apps: Vec<(CheckedApp, AppPackages)>) -> Report {
    let web = Web::new();
    let mut missing = Vec::new();
    let packages: BTreeSet<Package> = apps
        .iter()
        .flat_map(|(_, found)| found.packages.keys().cloned())
        .collect();
    let uses = |ecosystem| packages.iter().any(|p| p.ecosystem == ecosystem);
    let mut hits = Hits::new();
    if uses(Ecosystem::NuGet) {
        if let Err(e) = web.nuget(&mut hits, &packages) {
            missing.push(format!(
                "The NuGet list could not be read, so .NET packages were not checked: {e}"
            ));
        }
    }
    if uses(Ecosystem::Npm) {
        if let Err(e) = web.npm(&mut hits, &packages) {
            missing.push(format!(
                "npm could not be read, so not all JavaScript packages were checked: {e}"
            ));
        }
    }
    let known = web.get(CISA).map(|list| read_cisa(&list));
    let known = known.unwrap_or_else(|e| {
        missing.push(format!(
            "The CISA list could not be read, so problems that are used in attacks are not marked and .NET Framework websites were not checked: {e}"
        ));
        read_cisa(&Value::Null)
    });
    let support = web.get(DOTNET).map(|list| read_support(&list));
    let support = support.unwrap_or_else(|e| {
        missing.push(format!(
            "Microsoft's list of supported .NET versions could not be read: {e}"
        ));
        read_support(&Value::Null)
    });
    let ids: BTreeSet<String> = hits.values().flatten().map(|h| h.id.clone()).collect();
    let ids: Vec<String> = ids.into_iter().collect();
    let details = web.details(&ids);
    if details.len() < ids.len() {
        missing.push(format!(
            "The details of {} problems could not be read, so they have no CVE number and it is not known if they are used in attacks.",
            ids.len() - details.len()
        ));
    }
    let mut risks = package_risks(&hits, &details, &known, &apps);
    risks.extend(runtime_risks(&apps, &support, &known));
    sort(&mut risks);
    Report {
        checked_ms: chrono::Utc::now().timestamp_millis(),
        risks,
        apps: apps
            .into_iter()
            .map(|(checked, found)| CheckedApp {
                server: support.server_needs(&found),
                ..checked
            })
            .collect(),
        missing,
    }
}

fn package_risks(
    hits: &Hits,
    details: &HashMap<String, Value>,
    known: &Known,
    apps: &[(CheckedApp, AppPackages)],
) -> Vec<Risk> {
    let mut risks = Vec::new();
    for (package, hits) in hits {
        let mut problems = Vec::new();
        // One problem without a fix means that no version solves them all.
        let mut fix = Some((Version::parse("0"), String::new()));
        for hit in hits {
            let detail = details.get(&hit.id).unwrap_or(&Value::Null);
            let next = hit
                .fix
                .clone()
                .or_else(|| fix_from_details(detail, package));
            fix = match (fix, next) {
                (Some(old), Some(new)) => Some(old.max((Version::parse(&new), new))),
                _ => None,
            };
            let cve = detail["aliases"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .find(|a| a.starts_with("CVE-"))
                .map(str::to_string);
            let title = detail["summary"].as_str().unwrap_or(&hit.title);
            let severity = detail["database_specific"]["severity"].as_str();
            let vectors = detail["severity"].as_array().into_iter().flatten();
            let vector = vectors.filter_map(|s| s["score"].as_str()).next();
            problems.push(Problem {
                exploited: cve.as_ref().and_then(|c| known.exploited.get(c)).cloned(),
                cve,
                title: match clean_title(title) {
                    t if t.is_empty() => "No description".into(),
                    t => t,
                },
                severity: severity.and_then(Severity::parse).unwrap_or(hit.severity),
                effect: vector.map(effect).unwrap_or_default(),
                id: hit.id.clone(),
            });
        }
        problems.sort_by(|a, b| {
            let key = |p: &Problem| (p.exploited.is_some(), p.severity, p.cve.clone());
            key(b).cmp(&key(a))
        });
        risks.push(Risk {
            kind: Kind::Package(package.ecosystem),
            name: package.name.clone(),
            version: package.version.clone(),
            uses: apps
                .iter()
                .filter_map(|(checked, found)| {
                    let Usage { parts, direct } = found.packages.get(package)?;
                    Some(Use {
                        app: checked.app.name(),
                        parts: parts.iter().cloned().collect(),
                        direct: *direct,
                    })
                })
                .collect(),
            fix: fix.map(|(_, text)| text),
            ended: None,
            problems,
        });
    }
    risks
}

fn runtime_risks(
    apps: &[(CheckedApp, AppPackages)],
    support: &DotNetSupport,
    known: &Known,
) -> Vec<Risk> {
    let mut found: BTreeMap<&Runtime, Vec<Use>> = BTreeMap::new();
    for (checked, app) in apps {
        for (runtime, projects) in &app.runtimes {
            found.entry(runtime).or_default().push(Use {
                app: checked.app.name(),
                parts: projects.iter().cloned().collect(),
                direct: true,
            });
        }
    }
    found
        .into_iter()
        .filter_map(|(runtime, uses)| match runtime {
            Runtime::DotNet(version) => Some(Risk {
                kind: Kind::DotNet,
                name: format!(".NET {version}"),
                version: version.clone(),
                uses,
                fix: support.move_to.clone(),
                ended: Some(support.ended.get(version)?.clone()),
                problems: Vec::new(),
            }),
            Runtime::FrameworkSite => (!known.framework.is_empty()).then(|| Risk {
                kind: Kind::FrameworkSite,
                name: "Website on .NET Framework".into(),
                version: String::new(),
                uses,
                fix: None,
                ended: None,
                problems: known.framework.clone(),
            }),
        })
        .collect()
}

/// What is used in attacks comes first, then the worst, then what solves most.
fn sort(risks: &mut [Risk]) {
    risks.sort_by(|a, b| {
        let key = |r: &Risk| {
            let runtime = !matches!(r.kind, Kind::Package(_));
            (r.exploited(), runtime, r.severity(), r.problems.len())
        };
        key(b).cmp(&key(a)).then_with(|| a.name.cmp(&b.name))
    });
}

/// `2026-11-10` → `10 November 2026`.
pub fn long_day(day: &str) -> String {
    chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d")
        .map(|d| d.format("%-d %B %Y").to_string())
        .unwrap_or_else(|_| day.to_string())
}

/// Adds folders that are not in the list yet, with their production branch.
pub fn add_folders(apps: &mut Vec<App>, folders: &[PathBuf]) {
    for folder in folders {
        if !apps.iter().any(|a| same_folder(&a.folder, folder)) {
            apps.push(App {
                branch: packages::production_branch(&packages::branches(folder)),
                folder: folder.clone(),
                remote: String::new(),
            });
        }
    }
    apps.sort_by_key(|a| a.name().to_lowercase());
}

/// Adds a Git or Azure DevOps repository, after the branches can be read.
/// `source` is `git` or `devops`.
pub fn add_remote_from(apps: &mut Vec<App>, source: &str, input: &str) -> Result<(), String> {
    let (url, named) = packages::parse_remote_from(source, input)?;
    if apps
        .iter()
        .any(|a| a.remote.eq_ignore_ascii_case(&url) && a.folder.as_os_str().is_empty())
    {
        return Ok(());
    }
    let branches = packages::remote_branches(&url)?;
    if branches.is_empty() {
        return Err("The repository listed no branches.".into());
    }
    let branch = named
        .filter(|name| branches.iter().any(|b| b.name == *name))
        .or_else(|| packages::deploy_branch(&branches));
    apps.push(App {
        folder: PathBuf::new(),
        remote: url,
        branch,
    });
    apps.sort_by_key(|a| a.name().to_lowercase());
    Ok(())
}

fn same_folder(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn package(ecosystem: Ecosystem, name: &str, version: &str) -> Package {
        Package {
            ecosystem,
            name: name.into(),
            version: version.into(),
        }
    }

    #[test]
    fn versions_compare_like_nuget_and_npm() {
        let v = |t: &str| Version::parse(t).unwrap();
        assert!(v("10.0.9") < v("10.0.16"));
        assert!(v("1.8.6.1") > v("1.8.6"));
        assert!(v("5.0.0-rc.2") < v("5.0.0-rc.10"));
        assert!(v("5.0.0-rc.1") < v("5.0.0"));
        assert_eq!(v("1.0"), v("1.0.0+build"));
        assert_eq!(Version::parse("$(Version)"), None);
        assert_eq!(Version::parse("8.*"), None);
    }

    #[test]
    fn nuget_ranges() {
        let fix = |f: &str| Some(Some(f.to_string()));
        assert_eq!(in_nuget_range("16.2.0", "[16.0.0, 16.3.0)"), fix("16.3.0"));
        assert_eq!(in_nuget_range("16.3.0", "[16.0.0, 16.3.0)"), None);
        assert_eq!(in_nuget_range("5.0.0", "(, 5.8.4)"), fix("5.8.4"));
        assert_eq!(in_nuget_range("5.8.4", "(, 5.8.4]"), Some(None));
        assert_eq!(in_nuget_range("1.0.0", "(1.0.0, 2.0.0)"), None);
        assert_eq!(in_nuget_range("1.0.0", "[1.0.0]"), Some(None));
        assert_eq!(in_nuget_range("1.0.1", "[1.0.0]"), None);
    }

    #[test]
    fn npm_ranges() {
        let fix = |f: &str| Some(Some(f.to_string()));
        assert_eq!(in_npm_range("7.29.0", ">=7.0.0 <7.29.1"), fix("7.29.1"));
        assert_eq!(in_npm_range("7.29.1", ">=7.0.0 <7.29.1"), None);
        assert_eq!(
            in_npm_range("1.5.0", "<1.0.0 || >= 1.2.0 < 1.6.0"),
            fix("1.6.0")
        );
        assert_eq!(in_npm_range("19.2.25", "<=19.2.25"), Some(None));
        assert_eq!(in_npm_range("3.0.0", "*"), Some(None));
        assert_eq!(in_npm_range("3.0.0", "2.0.0"), None);
    }

    fn apps() -> Vec<(CheckedApp, AppPackages)> {
        let mut found = AppPackages::default();
        for (p, direct) in [
            (package(Ecosystem::NuGet, "AutoMapper", "16.2.0"), true),
            (package(Ecosystem::Npm, "undici", "7.29.0"), false),
        ] {
            let parts = BTreeSet::from(["Web".to_string()]);
            found.packages.insert(p, Usage { parts, direct });
        }
        let web = BTreeSet::from(["Web".to_string()]);
        for runtime in [
            Runtime::DotNet("8.0".into()),
            Runtime::DotNet("10.0".into()),
            Runtime::FrameworkSite,
        ] {
            found.runtimes.insert(runtime, web.clone());
        }
        let app = App {
            folder: PathBuf::from("Shop"),
            branch: None,
            ..App::default()
        };
        let checked = CheckedApp {
            app,
            ..CheckedApp::default()
        };
        vec![(checked, found)]
    }

    fn known() -> Known {
        read_cisa(&json!({"vulnerabilities": [
            {"cveID": "CVE-1", "vendorProject": "Other", "product": "Thing",
             "dateAdded": "2026-01-02", "knownRansomwareCampaignUse": "Unknown"},
            {"cveID": "CVE-2", "vendorProject": "Microsoft", "product": ".NET Framework",
             "dateAdded": "2026-12-09", "knownRansomwareCampaignUse": "Known"},
        ]}))
    }

    #[test]
    fn problems_of_one_package_become_one_risk() {
        let apps = apps();
        let packages: BTreeSet<Package> = apps[0].1.packages.keys().cloned().collect();
        let mut hits = Hits::new();
        let url = |id: &str| format!("https://github.com/advisories/{id}");
        let nuget = json!({"automapper": [
            {"url": url("GHSA-a"), "severity": 2, "versions": "[16.0.0, 16.3.0)"},
            {"url": url("GHSA-a"), "severity": 2, "versions": "(, 17.0.0)"},
            {"url": url("GHSA-b"), "severity": 1, "versions": "(, 15.1.4)"},
        ]});
        nuget_hits(&mut hits, &nuget, &packages);
        let npm = json!({"undici": [
            {"url": url("GHSA-c"), "severity": "moderate", "title": "First",
             "vulnerable_versions": "<7.29.1"},
            {"url": url("GHSA-d"), "severity": "low", "title": "Second",
             "vulnerable_versions": "<=7.30.0"},
        ]});
        npm_hits(&mut hits, &npm, &packages);
        let details = HashMap::from([(
            "GHSA-d".to_string(),
            json!({"aliases": ["CVE-1"], "summary": "Second", "affected": [
            {"package": {"name": "undici"}, "ranges": [{"events": [
                {"introduced": "0"}, {"fixed": "6.0.0"}, {"fixed": "7.30.1"}, {"fixed": "8.0.0"}
            ]}]}]}),
        )]);
        let mut risks = package_risks(&hits, &details, &known(), &apps);
        sort(&mut risks);
        assert_eq!(risks.len(), 2);
        let undici = &risks[0];
        assert_eq!((undici.name.as_str(), undici.problems.len()), ("undici", 2));
        assert_eq!(undici.fix.as_deref(), Some("7.30.1"), "solves both");
        assert_eq!(undici.urgency(), Urgency::First, "one is used in attacks");
        assert_eq!(undici.problems[0].label(), "CVE-1");
        assert!(undici.action().starts_with("Another package"));
        let mapper = &risks[1];
        assert_eq!(mapper.problems.len(), 1);
        assert_eq!(mapper.fix.as_deref(), Some("16.3.0"));
        assert_eq!(mapper.urgency(), Urgency::Next);
        assert_eq!(mapper.uses[0].app, "Shop");
    }

    #[test]
    fn only_dotnet_versions_without_updates_are_a_risk() {
        let support = read_support(&json!({"releases-index": [
            {"channel-version": "11.0", "support-phase": "active", "release-type": "sts"},
            {"channel-version": "10.0", "support-phase": "active", "release-type": "lts",
             "latest-runtime": "10.0.16", "latest-release-date": "2026-12-08"},
            {"channel-version": "8.0", "support-phase": "eol", "release-type": "lts",
             "eol-date": "2026-11-10"},
        ]}));
        let risks = runtime_risks(&apps(), &support, &known());
        let names: Vec<&str> = risks.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, [".NET 8.0", "Website on .NET Framework"]);
        assert_eq!(risks[0].fix.as_deref(), Some("10.0"));
        assert_eq!(risks[0].ended.as_deref(), Some("2026-11-10"));
        assert_eq!(risks[1].problems.len(), 1);
        assert!(risks.iter().all(|r| r.urgency() == Urgency::First));
        let needs = support.server_needs(&apps()[0].1);
        assert_eq!(needs.len(), 1, "8.0 has no patches any more");
        assert!(needs[0].starts_with("The server needs .NET 10.0.16 or newer, from 8 December"));
    }

    #[test]
    fn effects_and_titles_are_readable() {
        assert_eq!(
            effect("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
            "Can be used over the network without logging in. An attacker can make the app slow or stop it."
        );
        assert_eq!(effect(""), "");
        let title = "Microsoft Security Advisory CVE-2026-133289 - ASP.NET Core Denial of Service Vulnerability";
        assert_eq!(
            clean_title(title),
            "ASP.NET Core Denial of Service Vulnerability"
        );
        assert_eq!(clean_title("undici: a - b"), "undici: a - b");
        assert_eq!(long_day("2026-11-10"), "10 November 2026");
    }

    /// Reads the apps already saved for Known risks, together.
    #[test]
    #[ignore]
    fn real_saved_remotes() {
        let saved = load_saved();
        let started = std::time::Instant::now();
        let mut read = Vec::new();
        std::thread::scope(|scope| {
            let handles: Vec<_> = saved
                .apps
                .iter()
                .map(|app| scope.spawn(|| read_app(app)))
                .collect();
            for handle in handles {
                let pair = handle.join().expect("read");
                println!(
                    "{}: {} packages, {:?}, {:?}",
                    pair.0.app.name(),
                    pair.1.packages.len(),
                    pair.1.commit_date,
                    pair.1.notes
                );
                read.push(pair);
            }
        });
        println!("read {} apps in {:?}", saved.apps.len(), started.elapsed());
        let lookup = std::time::Instant::now();
        let report = look_up(read);
        println!(
            "compared in {:?}, {} risks, missing {:?}",
            lookup.elapsed(),
            report.risks.len(),
            report.missing
        );
    }

    /// Checks real folders: `SV_APPS=C:\Work\One;C:\Work\Two`.
    #[test]
    #[ignore]
    fn real_apps() {
        let folders: Vec<PathBuf> = std::env::var("SV_APPS")
            .expect("SV_APPS")
            .split(';')
            .map(PathBuf::from)
            .collect();
        let mut apps = Vec::new();
        add_folders(&mut apps, &folders);
        let read = apps.iter().map(read_app).collect();
        let report = look_up(read);
        for a in &report.apps {
            println!(
                "{} {:?} {:?}: {} packages {:?}",
                a.app.name(),
                a.app.branch,
                a.commit_date,
                a.packages,
                a.notes
            );
        }
        println!("missing {:?}", report.missing);
        for r in &report.risks {
            let uses: Vec<String> = r
                .uses
                .iter()
                .map(|u| format!("{} [{}] {}", u.app, u.parts.join(", "), u.direct))
                .collect();
            println!(
                "{:?} {:?} {} {} -> {:?} ended {:?}, {} problems, exploited {}: {}",
                r.urgency(),
                r.severity(),
                r.name,
                r.version,
                r.fix,
                r.ended,
                r.problems.len(),
                r.exploited(),
                uses.join("; ")
            );
        }
        let text = serde_json::to_string(&Saved {
            apps,
            report: Some(report),
        })
        .unwrap();
        if let Ok(path) = std::env::var("SV_OUT") {
            std::fs::write(path, text).unwrap();
        }
    }
}
