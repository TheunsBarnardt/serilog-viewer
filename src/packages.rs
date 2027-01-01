//! Finds out which packages and .NET versions an app uses, from its source folder, from one
//! of its git branches, or from a Git or Azure DevOps repository and branch. Nothing in a source
//! folder is changed: the project files are copied to a temporary folder, and `dotnet restore`
//! runs there to get the full package list.

use crate::cve::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const RESTORE_LIMIT: Duration = Duration::from_secs(240);
const FETCH_LIMIT: Duration = Duration::from_secs(180);
const SKIP_DIRS: [&str; 6] = ["node_modules", "bin", "obj", ".git", ".next", "dist"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Ecosystem {
    NuGet,
    Npm,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Package {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
}

/// Where in the app a package is used.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Usage {
    /// Project names or lock files.
    pub parts: BTreeSet<String>,
    /// Named by the app itself, and not only brought in by another package.
    pub direct: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Runtime {
    /// .NET 5 and later, and .NET Core, such as `8.0`.
    DotNet(String),
    /// A website on the .NET Framework that is part of Windows.
    FrameworkSite,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AppPackages {
    /// Date of the last commit on the branch.
    pub commit_date: Option<String>,
    pub packages: BTreeMap<Package, Usage>,
    pub runtimes: BTreeMap<Runtime, BTreeSet<String>>,
    /// What could not be checked, and why.
    pub notes: Vec<String>,
}

impl AppPackages {
    fn add(&mut self, ecosystem: Ecosystem, name: &str, version: &str, part: &str, direct: bool) {
        let usage = self
            .packages
            .entry(Package {
                ecosystem,
                name: name.to_string(),
                version: version.to_string(),
            })
            .or_default();
        usage.parts.insert(part.to_string());
        usage.direct |= direct;
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Branch {
    pub name: String,
    pub date: String,
}

/// All branches, newest commit first. Empty when the folder is not a git repository.
pub fn branches(folder: &Path) -> Vec<Branch> {
    let format = "--format=%(refname:short)|%(committerdate:short)|%(symref)";
    let args = [
        "for-each-ref",
        "--sort=-committerdate",
        format,
        "refs/remotes",
        "refs/heads",
    ];
    let Ok(out) = git(folder, &args) else {
        return Vec::new();
    };
    out.lines()
        .filter_map(|line| {
            let mut parts = line.split('|');
            let (name, date) = (parts.next()?, parts.next()?);
            // `origin/HEAD` only points to another branch.
            parts.next().unwrap_or("").is_empty().then(|| Branch {
                name: name.into(),
                date: date.into(),
            })
        })
        .collect()
}

fn named_branch(branches: &[Branch], names: &[&str]) -> Option<String> {
    branches.iter().find_map(|b| {
        let last = b.name.rsplit('/').next().unwrap_or("");
        names
            .iter()
            .any(|n| last.eq_ignore_ascii_case(n))
            .then(|| b.name.clone())
    })
}

/// The branch that most likely is in production: the newest one with a name that says so.
pub fn production_branch(branches: &[Branch]) -> Option<String> {
    named_branch(branches, &["prod", "production", "live"])
        .or_else(|| named_branch(branches, &["main", "master"]))
}

/// Branch to check before a release: production first, then UAT, then main.
pub fn deploy_branch(branches: &[Branch]) -> Option<String> {
    named_branch(branches, &["prod", "production", "live"])
        .or_else(|| named_branch(branches, &["uat"]))
        .or_else(|| named_branch(branches, &["main", "master"]))
}

/// Git or Azure DevOps clone address, and the branch named in a browser address.
pub fn parse_remote(input: &str) -> Result<(String, Option<String>), String> {
    parse_remote_from("", input)
}

/// Same as `parse_remote`, but the path must match the chosen source.
/// `source` is `git`, `devops`, or empty to accept either.
pub fn parse_remote_from(source: &str, input: &str) -> Result<(String, Option<String>), String> {
    let input = input.trim();
    if input.is_empty() {
        return Err(match source {
            "git" => "Fill in the Git path.".into(),
            "devops" => "Fill in the Azure DevOps path.".into(),
            _ => "Fill in the Git or Azure DevOps path.".into(),
        });
    }
    let (base, query) = input.split_once('?').unwrap_or((input, ""));
    let from_query = branch_from_query(query);
    match source {
        "devops" => Ok((clone_url(base)?, from_query)),
        "git" if is_azure(base) => {
            Err("This is an Azure DevOps path. Choose Azure DevOps as the source.".into())
        }
        "git" => {
            let (url, from_path) = git_clone_url(base)?;
            Ok((url, from_query.or(from_path)))
        }
        _ if is_azure(base) => Ok((clone_url(base)?, from_query)),
        _ => {
            let (url, from_path) = git_clone_url(base)?;
            Ok((url, from_query.or(from_path)))
        }
    }
}

/// True when the saved remote is an Azure DevOps repository.
pub fn remote_is_azure(url: &str) -> bool {
    is_azure(url)
}

fn branch_from_query(query: &str) -> Option<String> {
    query.split('&').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        match key {
            "version" => percent_decode(value)
                .and_then(|value| value.strip_prefix("GB").map(str::to_string))
                .filter(|name| !name.is_empty()),
            "ref" | "branch" => percent_decode(value).filter(|name| !name.is_empty()),
            _ => None,
        }
    })
}

fn is_azure(base: &str) -> bool {
    let lower = base.to_ascii_lowercase();
    lower.contains("dev.azure.com/")
        || lower.contains(".visualstudio.com/")
        || lower.contains("ssh.dev.azure.com:")
        || lower.contains("vs-ssh.visualstudio.com:")
}

fn clone_url(base: &str) -> Result<String, String> {
    let mut url = base.trim().trim_end_matches('/').replace(' ', "%20");
    if let Some(rest) = url.strip_prefix("git@ssh.dev.azure.com:") {
        if rest.starts_with("v3/") && rest.matches('/').count() >= 3 {
            return Ok(format!("git@ssh.dev.azure.com:{rest}"));
        }
    }
    if !is_azure(&url) {
        return Err(
            "Use the Azure DevOps repository address, such as https://…/_git/RepoName.".into(),
        );
    }
    if let Some((head, tail)) = url.split_once("/_git/") {
        let repo = tail
            .split('/')
            .next()
            .unwrap_or("")
            .trim_end_matches(".git");
        if repo.is_empty() {
            return Err("The Azure DevOps path needs a repository name after /_git/.".into());
        }
        url = format!("{head}/_git/{repo}");
    } else if url.to_ascii_lowercase().contains("/_git/") {
        return Err("The Azure DevOps path needs a repository name after /_git/.".into());
    }
    Ok(url)
}

fn git_clone_url(base: &str) -> Result<(String, Option<String>), String> {
    let mut url = base.trim().trim_end_matches('/').replace(' ', "%20");
    let lower = url.to_ascii_lowercase();
    let remote = lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("ssh://")
        || lower.starts_with("git://")
        || lower.starts_with("git@");
    if !remote {
        return Err(
            "Use a Git or Azure DevOps repository address, such as https://github.com/org/repo.git or https://…/_git/RepoName."
                .into(),
        );
    }
    if !has_repo_path(&url) {
        return Err("The Git path needs a repository name.".into());
    }
    let branch = strip_browser_path(&mut url);
    if !has_repo_path(&url) {
        return Err("The Git path needs a repository name.".into());
    }
    Ok((url, branch))
}

fn has_repo_path(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("git@") {
        return rest
            .split_once(':')
            .is_some_and(|(_, path)| !path.trim_matches('/').is_empty());
    }
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    rest.split_once('/')
        .is_some_and(|(_, path)| !path.trim_matches('/').is_empty())
}

/// Drops the page after the repository, such as `/tree/main` or GitLab `/-/tree/main`.
fn strip_browser_path(url: &mut String) -> Option<String> {
    let lower = url.to_ascii_lowercase();
    if let Some(at) = lower.find("/-/") {
        let rest = url[at + 3..].to_string();
        url.truncate(at);
        let trimmed = url.trim_end_matches('/').to_string();
        *url = trimmed;
        return branch_after_view(&rest);
    }
    for marker in ["/tree/", "/blob/", "/src/"] {
        if let Some(at) = lower.find(marker) {
            if has_repo_path(&url[..at]) {
                let rest = url[at + marker.len()..].to_string();
                url.truncate(at);
                return branch_from_path(&rest);
            }
        }
    }
    for marker in [
        "/commit/",
        "/commits/",
        "/pull/",
        "/pulls/",
        "/compare/",
        "/releases/",
        "/actions/",
        "/issues/",
    ] {
        if let Some(at) = lower.find(marker) {
            if has_repo_path(&url[..at]) {
                url.truncate(at);
                return None;
            }
        }
    }
    None
}

fn branch_after_view(rest: &str) -> Option<String> {
    let rest = rest.trim_start_matches('/');
    for prefix in ["tree/", "blob/", "src/"] {
        if let Some(name) = rest.strip_prefix(prefix) {
            return branch_from_path(name);
        }
    }
    None
}

fn branch_from_path(rest: &str) -> Option<String> {
    let rest = rest.trim_end_matches('/');
    let decoded = percent_decode(rest).unwrap_or_else(|| rest.to_string());
    (!decoded.is_empty()).then_some(decoded)
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

const BRANCH_CACHE: Duration = Duration::from_secs(120);

fn branch_cache() -> &'static Mutex<HashMap<String, (Instant, Vec<Branch>)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (Instant, Vec<Branch>)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Branches on the Git or Azure DevOps repository, newest first when the date is known.
pub fn remote_branches(url: &str) -> Result<Vec<Branch>, String> {
    remote_branches_with(url, false)
}

/// Same as `remote_branches`, but reuse a list read in the last two minutes.
pub fn remote_branches_cached(url: &str) -> Result<Vec<Branch>, String> {
    remote_branches_with(url, true)
}

fn remote_branches_with(url: &str, cached: bool) -> Result<Vec<Branch>, String> {
    let (url, _) = parse_remote(url)?;
    if cached {
        if let Ok(guard) = branch_cache().lock() {
            if let Some((at, branches)) = guard.get(&url) {
                if at.elapsed() < BRANCH_CACHE {
                    return Ok(branches.clone());
                }
            }
        }
    }
    let branches = list_remote_branches(&url)?;
    if let Ok(mut guard) = branch_cache().lock() {
        guard.insert(url, (Instant::now(), branches.clone()));
    }
    Ok(branches)
}

fn list_remote_branches(url: &str) -> Result<Vec<Branch>, String> {
    let listed = git_net(None, &["ls-remote", "--heads", url])?;
    let mut branches: Vec<Branch> = listed
        .lines()
        .filter_map(|line| {
            let name = line.split('\t').nth(1)?.strip_prefix("refs/heads/")?;
            Some(Branch {
                name: name.to_string(),
                date: String::new(),
            })
        })
        .collect();
    if let Ok(dir) = cache_dir(&url) {
        if dir.exists() {
            for known in self::branches(&dir) {
                if let Some(branch) = branches.iter_mut().find(|b| b.name == known.name) {
                    branch.date = known.date;
                }
            }
        }
    }
    branches.sort_by(|a, b| b.date.cmp(&a.date).then_with(|| a.name.cmp(&b.name)));
    Ok(branches)
}

/// Fetches the branch from Git or Azure DevOps, then reads the packages on that branch.
pub fn read_remote(url: &str, branch: Option<&str>) -> Result<AppPackages, String> {
    let (url, from_url) = parse_remote(url)?;
    let wanted = branch.filter(|b| !b.is_empty()).or(from_url.as_deref());
    let (folder, branch) = fetch_branch(&url, wanted)?;
    // After a fetch the newest commit is on origin/<branch>. A checkout of every
    // file is not needed: the package files are read from git.
    let spec = format!("origin/{branch}");
    let spec = if git(&folder, &["rev-parse", "--verify", &spec]).is_ok() {
        spec
    } else {
        branch
    };
    let mut app = read_app(&folder, Some(&spec))?;
    if app.commit_date.is_none() {
        app.commit_date = git(&folder, &["log", "-1", "--format=%cs", &spec, "--"])
            .ok()
            .map(|d| d.trim().to_string());
    }
    Ok(app)
}

fn fetch_branch(url: &str, branch: Option<&str>) -> Result<(PathBuf, String), String> {
    let dir = cache_dir(url)?;
    let branch = match branch.filter(|b| !b.is_empty()) {
        Some(name) => name.to_string(),
        None => default_remote_branch(url)?,
    };
    if dir.exists() {
        let origin = git(&dir, &["remote", "get-url", "origin"]).unwrap_or_default();
        if !same_remote(&origin, url) || !clone_is_limited(&dir) {
            std::fs::remove_dir_all(&dir)
                .map_err(|e| format!("Could not refresh the repository copy: {e}"))?;
        }
    }
    if !dir.exists() {
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Could not make a folder for the repository copy: {e}"))?;
        }
        let dest = dir.to_string_lossy();
        if let Err(e) = clone_repo(url, &branch, dest.as_ref()) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    } else {
        git_net(
            Some(&dir),
            &[
                "fetch",
                "--depth",
                "1",
                "--filter=blob:none",
                "origin",
                &format!("+{branch}:refs/remotes/origin/{branch}"),
            ],
        )?;
    }
    keep_only_needed_files(&dir)?;
    // Point the local branch at the fetched commit. Checking out every file is slow
    // and is not needed: the package files are read from git.
    git(
        &dir,
        &[
            "update-ref",
            &format!("refs/heads/{branch}"),
            &format!("refs/remotes/origin/{branch}"),
        ],
    )?;
    Ok((dir, branch))
}

/// Downloads only the newest commit, and only the package files the check reads.
fn clone_repo(url: &str, branch: &str, dest: &str) -> Result<(), String> {
    let url = git_url(url);
    git_net(
        None,
        &[
            "clone",
            "--depth",
            "1",
            "--filter=blob:none",
            "--sparse",
            "--no-checkout",
            "--branch",
            branch,
            "--",
            &url,
            dest,
        ],
    )?;
    Ok(())
}

/// Files the check reads. Everything else stays off this PC.
const NEEDED_FILES: [&str; 12] = [
    "*.csproj",
    "*.vbproj",
    "*.fsproj",
    "*.props",
    "*.targets",
    "nuget.config",
    "packages.config",
    "package-lock.json",
    "pnpm-lock.yaml",
    "libman.json",
    "web.config",
    "yarn.lock",
];

fn keep_only_needed_files(dir: &Path) -> Result<(), String> {
    let mut args = vec!["sparse-checkout", "set", "--no-cone"];
    args.extend(NEEDED_FILES);
    git(dir, &args)?;
    Ok(())
}

fn clone_is_limited(dir: &Path) -> bool {
    git(
        dir,
        &["config", "--get", "remote.origin.partialclonefilter"],
    )
    .map(|filter| filter.trim() == "blob:none")
    .unwrap_or(false)
}

fn same_remote(saved: &str, wanted: &str) -> bool {
    if saved.trim() == wanted.trim() {
        return true;
    }
    local_remote(saved) == local_remote(wanted)
}

fn local_remote(url: &str) -> String {
    url.trim()
        .trim_start_matches("file:///")
        .trim_start_matches("file://")
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

/// Local folders need a `file://` address, otherwise git ignores `--filter`.
fn git_url(url: &str) -> String {
    if url.starts_with("http://")
        || url.starts_with("https://")
        || url.starts_with("file:")
        || url.starts_with("git@")
    {
        return url.to_string();
    }
    let path = url.replace('\\', "/");
    if path.starts_with('/') {
        format!("file://{path}")
    } else {
        format!("file:///{path}")
    }
}

fn default_remote_branch(url: &str) -> Result<String, String> {
    let listed = git_net(None, &["ls-remote", "--symref", url, "HEAD"])?;
    listed
        .lines()
        .find_map(|line| {
            line.strip_prefix("ref: refs/heads/")
                .and_then(|rest| rest.split('\t').next())
                .map(str::to_string)
        })
        .ok_or_else(|| "The repository did not name a default branch. Choose a branch.".into())
}

fn cache_dir(url: &str) -> Result<PathBuf, String> {
    let root = crate::prefs::data_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("devops-cache");
    let repo = url
        .rsplit(['/', ':'])
        .find(|part| !part.is_empty())
        .unwrap_or("repo");
    let safe: String = repo
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for b in url.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    Ok(root.join(format!("{safe}-{hash:016x}")))
}

pub fn read_app(folder: &Path, branch: Option<&str>) -> Result<AppPackages, String> {
    let mut app = AppPackages::default();
    let files = match branch {
        Some(b) => {
            app.commit_date = git(folder, &["log", "-1", "--format=%cs", b, "--"])
                .ok()
                .map(|d| d.trim().to_string());
            branch_files(folder, b)?
        }
        None => folder_files(folder)?,
    };
    read_files(&mut app, &files)?;
    if app.packages.is_empty() && app.runtimes.is_empty() && app.notes.is_empty() {
        app.notes.push(
            "No .NET projects, package-lock.json, pnpm-lock.yaml or libman.json were found here."
                .into(),
        );
    }
    Ok(app)
}

/// Path with `/` → content. Content is empty for files of which only the name matters.
type Files = BTreeMap<String, String>;

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn is_project(path: &str) -> bool {
    let name = path.to_ascii_lowercase();
    [".csproj", ".vbproj", ".fsproj"]
        .iter()
        .any(|e| name.ends_with(e))
}

/// `Some(true)` when the content is needed, `Some(false)` when the name is enough.
fn wanted(path: &str) -> Option<bool> {
    if path.split('/').any(|dir| SKIP_DIRS.contains(&dir)) {
        return None;
    }
    let name = file_name(path).to_ascii_lowercase();
    if matches!(name.as_str(), "web.config" | "yarn.lock") {
        return Some(false);
    }
    let full = is_project(path)
        || name.ends_with(".props")
        || name.ends_with(".targets")
        || matches!(
            name.as_str(),
            "nuget.config"
                | "packages.config"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "libman.json"
        );
    full.then_some(true)
}

fn branch_files(folder: &Path, branch: &str) -> Result<Files, String> {
    let list = git(
        folder,
        &[
            "-c",
            "core.quotepath=off",
            "ls-tree",
            "-r",
            "--full-tree",
            "--name-only",
            branch,
        ],
    )?;
    let mut files = Files::new();
    let mut need = Vec::new();
    for path in list.lines() {
        match wanted(path) {
            Some(true) => need.push(path.to_string()),
            Some(false) => {
                files.insert(path.to_string(), String::new());
            }
            None => {}
        }
    }
    if need.is_empty() {
        return Ok(files);
    }
    let contents = show_files(folder, branch, &need)?;
    for (path, content) in need.into_iter().zip(contents) {
        files.insert(path, content);
    }
    Ok(files)
}

/// Reads many files from one git process, instead of starting git for every file.
fn show_files(folder: &Path, branch: &str, paths: &[String]) -> Result<Vec<String>, String> {
    let batch = show_files_batch(folder, branch, paths);
    if batch.is_ok() {
        return batch;
    }
    paths
        .iter()
        .map(|path| git(folder, &["show", &format!("{branch}:{path}")]))
        .collect()
}

fn show_files_batch(folder: &Path, branch: &str, paths: &[String]) -> Result<Vec<String>, String> {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(folder)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("Could not start git: {e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Could not start git.".to_string())?;
    let names: Vec<String> = paths
        .iter()
        .map(|path| format!("{branch}:{path}"))
        .collect();
    let writer = std::thread::spawn(move || {
        for name in names {
            let _ = writeln!(stdin, "{name}");
        }
    });
    let out = child
        .wait_with_output()
        .map_err(|e| format!("Could not start git: {e}"))?;
    let _ = writer.join();
    if !out.status.success() {
        let error = String::from_utf8_lossy(&out.stderr);
        let error = error.lines().next().unwrap_or("unknown error");
        return Err(format!("git: {error}"));
    }
    parse_cat_file_batch(&out.stdout, paths.len())
}

fn parse_cat_file_batch(bytes: &[u8], expect: usize) -> Result<Vec<String>, String> {
    let mut at = 0;
    let mut files = Vec::with_capacity(expect);
    for _ in 0..expect {
        let rest = bytes.get(at..).ok_or("git cat-file stopped early.")?;
        let line_end = rest
            .iter()
            .position(|&b| b == b'\n')
            .ok_or("git cat-file stopped early.")?;
        let line = std::str::from_utf8(&rest[..line_end]).unwrap_or("");
        at += line_end + 1;
        if line.ends_with(" missing") {
            return Err(format!("git: {line}"));
        }
        let size: usize = line
            .rsplit(' ')
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("git: {line}"))?;
        let content = bytes
            .get(at..at + size)
            .ok_or("git cat-file stopped early.")?;
        files.push(String::from_utf8_lossy(content).into_owned());
        at += size;
        if bytes.get(at) == Some(&b'\n') {
            at += 1;
        }
    }
    Ok(files)
}

fn folder_files(folder: &Path) -> Result<Files, String> {
    let mut files = Files::new();
    let mut dirs = vec![folder.to_path_buf()];
    let mut first = true;
    while let Some(dir) = dirs.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if first => return Err(format!("Could not open the folder: {e}")),
            Err(_) => continue,
        };
        first = false;
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            match entry.file_type() {
                Ok(t) if t.is_dir() => {
                    if !SKIP_DIRS.contains(&name.as_str()) {
                        dirs.push(path);
                    }
                }
                Ok(t) if t.is_file() => {
                    let Ok(relative) = path.strip_prefix(folder) else {
                        continue;
                    };
                    let relative = relative.to_string_lossy().replace('\\', "/");
                    let content = match wanted(&relative) {
                        Some(true) => std::fs::read(&path)
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .map_err(|e| format!("Could not read {relative}: {e}"))?,
                        Some(false) => String::new(),
                        None => continue,
                    };
                    files.insert(relative, content);
                }
                _ => {}
            }
        }
    }
    Ok(files)
}

fn read_files(app: &mut AppPackages, files: &Files) -> Result<(), String> {
    for (path, text) in files {
        let text = text.trim_start_matches('\u{feff}');
        let read = match file_name(path).to_ascii_lowercase().as_str() {
            "package-lock.json" => read_package_lock(app, path, text),
            "pnpm-lock.yaml" => read_pnpm_lock(app, path, text),
            "libman.json" => read_libman(app, path, text),
            "yarn.lock" => Err("this kind of file is not supported yet".into()),
            _ => Ok(()),
        };
        if let Err(e) = read {
            app.notes.push(format!("{path} was not checked: {e}."));
        }
    }
    read_dotnet(app, files)
}

// ---- JavaScript ----

fn read_package_lock(app: &mut AppPackages, part: &str, text: &str) -> Result<(), String> {
    let lock: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let packages = lock["packages"]
        .as_object()
        .ok_or("it was made by an npm version older than 7")?;
    let named: HashSet<&str> = packages
        .iter()
        .filter(|(path, _)| !path.contains("node_modules/"))
        .flat_map(|(_, p)| [&p["dependencies"], &p["optionalDependencies"]])
        .filter_map(Value::as_object)
        .flat_map(|deps| deps.keys().map(String::as_str))
        .collect();
    for (path, info) in packages {
        let Some((_, folder)) = path.rsplit_once("node_modules/") else {
            continue;
        };
        // Tools for developers are not part of the released app.
        if info["dev"] == true || info["link"] == true {
            continue;
        }
        // Names of private packages must not be sent to the public npm site.
        let public = info["resolved"]
            .as_str()
            .is_none_or(|url| url.starts_with("https://registry.npmjs.org/"));
        if let (Some(version), true) = (info["version"].as_str(), public) {
            let name = info["name"].as_str().unwrap_or(folder);
            app.add(Ecosystem::Npm, name, version, part, named.contains(folder));
        }
    }
    Ok(())
}

fn read_pnpm_lock(app: &mut AppPackages, part: &str, text: &str) -> Result<(), String> {
    let lock: Value = serde_norway::from_str(text).map_err(|e| e.to_string())?;
    let snapshots = lock["snapshots"]
        .as_object()
        .ok_or("it was made by a pnpm version older than 9")?;
    let find = |name: &str, version: &str| {
        let key = format!("{name}@{version}");
        // A package under another name has its real name in the version.
        [key, version.to_string()]
            .into_iter()
            .find(|k| snapshots.contains_key(k))
    };
    let mut todo: Vec<(String, bool)> = Vec::new();
    for importer in lock["importers"].as_object().into_iter().flatten() {
        for kind in ["dependencies", "optionalDependencies"] {
            for (name, dep) in importer.1[kind].as_object().into_iter().flatten() {
                let key = dep["version"].as_str().and_then(|v| find(name, v));
                todo.extend(key.map(|k| (k, true)));
            }
        }
    }
    let direct: HashSet<String> = todo.iter().map(|(k, _)| k.clone()).collect();
    let mut seen = HashSet::new();
    while let Some((key, _)) = todo.pop() {
        if !seen.insert(key.clone()) {
            continue;
        }
        for kind in ["dependencies", "optionalDependencies"] {
            for (name, version) in snapshots[&key][kind].as_object().into_iter().flatten() {
                let next = version.as_str().and_then(|v| find(name, v));
                todo.extend(next.map(|k| (k, false)));
            }
        }
        let plain = key.split('(').next().unwrap_or(&key);
        if let Some((name, version)) = plain.rsplit_once('@') {
            // Packages from a file or a web address have no plain version.
            if !name.is_empty() && Version::parse(version).is_some() {
                app.add(Ecosystem::Npm, name, version, part, direct.contains(&key));
            }
        }
    }
    Ok(())
}

/// Script libraries of a .NET website. cdnjs has other names for some of them.
fn read_libman(app: &mut AppPackages, part: &str, text: &str) -> Result<(), String> {
    let file: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    for item in file["libraries"].as_array().into_iter().flatten() {
        let Some((name, version)) = item["library"].as_str().and_then(|l| l.rsplit_once('@'))
        else {
            continue;
        };
        let name = match name {
            "twitter-bootstrap" => "bootstrap",
            "jqueryui" => "jquery-ui",
            "moment.js" => "moment",
            "lodash.js" => "lodash",
            other => other,
        };
        app.add(Ecosystem::Npm, name, version, part, true);
    }
    Ok(())
}

// ---- .NET ----

#[derive(Debug, PartialEq)]
struct Project {
    path: String,
    name: String,
    frameworks: Vec<String>,
    /// Starts on its own, so it decides the .NET version.
    starts: bool,
    /// Uses the project file format from before .NET Core.
    old_style: bool,
    site: bool,
}

fn read_dotnet(app: &mut AppPackages, files: &Files) -> Result<(), String> {
    let all: Vec<Project> = files
        .iter()
        .filter(|(path, _)| is_project(path))
        .filter_map(|(path, text)| read_project(path, text, files))
        .collect();
    if all.is_empty() {
        return Ok(());
    }
    // Class libraries are checked as part of the projects that use them.
    let any_starts = all.iter().any(|p| p.starts || p.site);
    let projects: Vec<&Project> = all
        .iter()
        .filter(|p| !any_starts || p.starts || p.site)
        .collect();
    let central: HashMap<String, String> = files
        .iter()
        .filter(|(path, _)| path.to_ascii_lowercase().ends_with(".props"))
        .flat_map(|(_, text)| references(text, "PackageVersion"))
        .filter_map(|(name, version)| Some((name.to_ascii_lowercase(), version?)))
        .collect();
    let named: HashSet<String> = files
        .iter()
        .filter(|(path, _)| is_project(path) || path.to_ascii_lowercase().ends_with(".props"))
        .flat_map(|(_, text)| references(text, "PackageReference"))
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();

    let work = TempFolder::new()?;
    if projects.iter().any(|p| !p.old_style) {
        for (path, text) in files {
            let target = work.0.join(path);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(target, text).map_err(|e| e.to_string())?;
        }
    }
    let restored = restore_projects(&work.0, &projects);
    for (project, full) in projects.into_iter().zip(restored) {
        for framework in &project.frameworks {
            if let Some(version) = dotnet_version(framework) {
                app.runtimes
                    .entry(Runtime::DotNet(version))
                    .or_default()
                    .insert(project.name.clone());
            }
        }
        if project.site {
            app.runtimes
                .entry(Runtime::FrameworkSite)
                .or_default()
                .insert(project.name.clone());
        }
        match full {
            Ok(list) => {
                for (name, version) in list {
                    let direct = named.contains(&name.to_ascii_lowercase());
                    app.add(Ecosystem::NuGet, &name, &version, &project.name, direct);
                }
            }
            Err(reason) => {
                let config = files.iter().find(|(path, _)| {
                    dir_of(path) == dir_of(&project.path)
                        && file_name(path).eq_ignore_ascii_case("packages.config")
                });
                // This file holds the full list, also of packages brought in by others.
                for (id, version) in config.iter().flat_map(|(_, t)| packages_config(t)) {
                    app.add(Ecosystem::NuGet, &id, &version, &project.name, true);
                }
                let mut unclear = 0;
                for (name, version) in references(&files[&project.path], "PackageReference") {
                    let version = version
                        .or_else(|| central.get(&name.to_ascii_lowercase()).cloned())
                        .map(|v| v.trim_matches(['[', ']', '(', ')']).to_string());
                    match version.filter(|v| Version::parse(v).is_some()) {
                        Some(v) => app.add(Ecosystem::NuGet, &name, &v, &project.name, true),
                        None => unclear += 1,
                    }
                }
                if !project.old_style {
                    app.notes.push(format!(
                        "{}: only the packages named in the project file were checked, not the ones they bring in. {reason}",
                        project.name
                    ));
                }
                if unclear > 0 {
                    app.notes.push(format!(
                        "{}: {unclear} packages were not checked, because the project file does not give their exact version.",
                        project.name
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Restores a few projects at a time. Each restore is slow on its own.
fn restore_projects(
    work: &Path,
    projects: &[&Project],
) -> Vec<Result<Vec<(String, String)>, String>> {
    let mut restored = Vec::with_capacity(projects.len());
    for chunk in projects.chunks(4) {
        let part: Vec<Result<Vec<(String, String)>, String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|project| {
                    scope.spawn(move || {
                        if project.old_style {
                            Err(String::new())
                        } else {
                            restore(work, &project.path)
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .unwrap_or_else(|_| Err("dotnet restore stopped.".into()))
                })
                .collect()
        });
        restored.extend(part);
    }
    restored
}

fn read_project(path: &str, text: &str, files: &Files) -> Option<Project> {
    let name = file_name(path)
        .rsplit_once('.')
        .map_or(path, |(n, _)| n)
        .to_string();
    let uses = |package: &str| {
        references(text, "PackageReference")
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case(package))
    };
    // Test projects are not released.
    if name.contains("Test") || uses("Microsoft.NET.Test.Sdk") {
        return None;
    }
    let old_style = !elements(text, "TargetFrameworkVersion").is_empty();
    let mut frameworks = Vec::new();
    for tag in ["TargetFramework", "TargetFrameworks"] {
        let own = elements(text, tag);
        let shared = files
            .iter()
            .filter(|(p, _)| file_name(p).eq_ignore_ascii_case("Directory.Build.props"))
            .flat_map(|(_, t)| elements(t, tag));
        let found = if own.is_empty() && !old_style {
            shared.collect()
        } else {
            own
        };
        for (_, value) in found {
            frameworks.extend(value.split(';').map(|f| f.trim().to_string()));
        }
    }
    frameworks.retain(|f| !f.is_empty());
    let sdk = elements(text, "Project")
        .first()
        .and_then(|(a, _)| a.get("sdk").cloned())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let output = elements(text, "OutputType")
        .first()
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let on_framework = old_style || frameworks.iter().any(|f| is_net_framework(f));
    let has_web_config = files
        .keys()
        .any(|p| dir_of(p) == dir_of(path) && file_name(p).eq_ignore_ascii_case("web.config"));
    Some(Project {
        path: path.to_string(),
        name,
        frameworks,
        starts: sdk.ends_with(".web")
            || sdk.ends_with(".worker")
            || matches!(output.as_str(), "exe" | "winexe"),
        old_style,
        site: on_framework && has_web_config,
    })
}

/// `net8.0-windows10.0.22621.0` → `8.0`, `netcoreapp3.1` → `3.1`.
fn dotnet_version(framework: &str) -> Option<String> {
    let name = framework.split('-').next()?.to_ascii_lowercase();
    let version = name
        .strip_prefix("netcoreapp")
        .or_else(|| name.strip_prefix("net"))?;
    let (major, minor) = version.split_once('.')?;
    (major.parse::<u32>().is_ok() && minor.parse::<u32>().is_ok()).then(|| version.to_string())
}

/// `net48` and `net472`, which have no dot.
fn is_net_framework(framework: &str) -> bool {
    framework
        .strip_prefix("net")
        .is_some_and(|v| v.starts_with('4') && v.chars().all(|c| c.is_ascii_digit()))
}

/// The full list of packages, without those that .NET itself replaces with its own version.
fn restore(work: &Path, project: &str) -> Result<Vec<(String, String)>, String> {
    let path = work.join(project);
    let mut command = Command::new("dotnet");
    command
        .arg("restore")
        .arg(&path)
        .args([
            "--ignore-failed-sources",
            "-p:NuGetAudit=false",
            "-p:RestoreEnablePackagePruning=true",
            "-p:TreatWarningsAsErrors=false",
            "-p:WarningsAsErrors=",
            "-v:q",
            "-nologo",
        ])
        .env("DOTNET_CLI_UI_LANGUAGE", "en")
        .env("MSBUILDDISABLENODEREUSE", "1")
        .env("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1")
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .current_dir(work);
    let (ok, output) = run(command, RESTORE_LIMIT)?;
    let assets = path
        .parent()
        .unwrap_or(work)
        .join("obj")
        .join("project.assets.json");
    if !ok {
        let error = output
            .lines()
            .find_map(|l| l.split_once("error ").map(|(_, e)| e))
            .unwrap_or("dotnet restore did not work.");
        // The project path at the end is that of the temporary copy.
        let error = error.split(" [").next().unwrap_or(error).trim();
        return Err(format!("dotnet restore: {error}"));
    }
    let text = std::fs::read_to_string(assets)
        .map_err(|_| "dotnet restore did not give a package list.".to_string())?;
    let list: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    Ok(list["libraries"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, info)| info["type"] == "package")
        .filter_map(|(key, _)| key.split_once('/'))
        .map(|(name, version)| (name.to_string(), version.to_string()))
        .collect())
}

/// Names and versions of `<PackageReference>` or `<PackageVersion>` items.
fn references(xml: &str, tag: &str) -> Vec<(String, Option<String>)> {
    elements(xml, tag)
        .into_iter()
        .filter_map(|(attributes, inner)| {
            let name = attributes
                .get("include")
                .or_else(|| attributes.get("update"))?;
            let version = attributes
                .get("version")
                .or_else(|| attributes.get("versionoverride"))
                .cloned()
                .or_else(|| {
                    let inner = elements(inner, "Version");
                    inner.first().map(|(_, v)| v.trim().to_string())
                });
            Some((name.clone(), version))
        })
        .collect()
}

fn packages_config(xml: &str) -> Vec<(String, String)> {
    elements(xml, "package")
        .into_iter()
        .filter_map(|(a, _)| Some((a.get("id")?.clone(), a.get("version")?.clone())))
        .collect()
}

/// Attributes with lower-case names, and the text inside, of every element with this name.
/// Enough for project files, which have no nested elements of the same name.
fn elements<'a>(xml: &'a str, name: &str) -> Vec<(HashMap<String, String>, &'a str)> {
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find('<') {
        rest = &rest[start..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            rest = comment.split_once("-->").map_or("", |(_, r)| r);
            continue;
        }
        let mut quote = None;
        let end = rest.char_indices().find(|&(_, c)| {
            match (quote, c) {
                (None, '"' | '\'') => quote = Some(c),
                (Some(q), _) if q == c => quote = None,
                (None, '>') => return true,
                _ => {}
            }
            false
        });
        let Some((end, _)) = end else { break };
        let tag = &rest[1..end];
        rest = &rest[end + 1..];
        let closed = tag.ends_with('/');
        let tag = tag.trim_end_matches('/');
        let (tag_name, attributes) = tag.split_once(char::is_whitespace).unwrap_or((tag, ""));
        if tag_name != name {
            continue;
        }
        let inner = if closed {
            ""
        } else {
            rest.split_once(&format!("</{name}>"))
                .map_or("", |(i, _)| i)
        };
        found.push((parse_attributes(attributes), inner));
    }
    found
}

fn parse_attributes(text: &str) -> HashMap<String, String> {
    let mut attributes = HashMap::new();
    let mut rest = text;
    while let Some((name, after)) = rest.split_once('=') {
        let after = after.trim_start();
        let Some(quote) = after.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
            break;
        };
        let Some((value, next)) = after[1..].split_once(quote) else {
            break;
        };
        attributes.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        rest = next;
    }
    attributes
}

// ---- Running git and dotnet ----

struct TempFolder(PathBuf);

impl TempFolder {
    fn new() -> Result<Self, String> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("sv-packages-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path)
            .map_err(|e| format!("Could not make a temporary folder: {e}"))?;
        Ok(Self(path))
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hidden(command: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.stdin(Stdio::null())
}

fn git(folder: &Path, args: &[&str]) -> Result<String, String> {
    git_out(Some(folder), args, None)
}

fn git_net(folder: Option<&Path>, args: &[&str]) -> Result<String, String> {
    git_out(folder, args, Some(FETCH_LIMIT)).map_err(|e| {
        if e.contains("Authentication")
            || e.contains("could not read Username")
            || e.contains("terminal prompts disabled")
            || e.contains("403")
            || e.contains("401")
        {
            format!("{e} Sign in to the repository with git on this PC, then try again.")
        } else {
            e
        }
    })
}

fn git_out(
    folder: Option<&Path>,
    args: &[&str],
    limit: Option<Duration>,
) -> Result<String, String> {
    let mut command = Command::new("git");
    if let Some(folder) = folder {
        command.arg("-C").arg(folder);
    }
    command.args(args);
    command.env("GIT_TERMINAL_PROMPT", "0");
    let mut child = hidden(&mut command)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not start git: {e}"))?;
    let started = Instant::now();
    if let Some(limit) = limit {
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if started.elapsed() < limit => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Ok(None) => {
                    let _ = child.kill();
                    return Err("The repository took too long to answer.".into());
                }
                Err(e) => return Err(format!("git: {e}")),
            }
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("Could not start git: {e}"))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let error = String::from_utf8_lossy(&out.stderr);
    let error = error.lines().next().unwrap_or("unknown error");
    Err(format!("git: {error}"))
}

fn run(mut command: Command, limit: Duration) -> Result<(bool, String), String> {
    let mut child = hidden(&mut command)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Could not start dotnet: {e}."))?;
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(out) = stdout.as_mut() {
            let _ = out.read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    });
    let started = Instant::now();
    loop {
        match child.try_wait() {
            // Build servers that stay open can keep the output open too, so do not wait for it
            // when all went well.
            Ok(Some(status)) if status.success() => return Ok((true, String::new())),
            Ok(Some(_)) => return Ok((false, reader.join().unwrap_or_default())),
            Ok(None) if started.elapsed() < limit => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(None) => {
                let _ = child.kill();
                return Err("dotnet restore took too long.".into());
            }
            Err(e) => return Err(format!("dotnet restore: {e}.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(app: &AppPackages) -> Vec<String> {
        app.packages
            .iter()
            .map(|(p, u)| {
                format!(
                    "{}@{}{}",
                    p.name,
                    p.version,
                    if u.direct { "" } else { " via" }
                )
            })
            .collect()
    }

    #[test]
    fn npm_lock_skips_developer_tools_and_private_packages() {
        let mut app = AppPackages::default();
        let text = r#"{"packages":{
            "":{"dependencies":{"a":"1","@own/b":"1"},"devDependencies":{"d":"1"}},
            "node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a.tgz"},
            "node_modules/a/node_modules/@x/c":{"version":"2.0.0"},
            "node_modules/@own/b":{"version":"1.0.0","resolved":"https://feed.example.com/b.tgz"},
            "node_modules/linked":{"link":true},
            "node_modules/d":{"version":"3.0.0","dev":true}}}"#;
        read_package_lock(&mut app, "package-lock.json", text).unwrap();
        assert_eq!(names(&app), ["@x/c@2.0.0 via", "a@1.0.0"]);
        assert!(read_package_lock(&mut app, "x", r#"{"dependencies":{}}"#).is_err());
    }

    #[test]
    fn pnpm_lock_follows_only_what_the_app_uses() {
        let mut app = AppPackages::default();
        let text = "lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a:
        specifier: ^1
        version: 1.0.0(react@19.2.1)
      own:
        specifier: workspace:*
        version: link:packages/own
    devDependencies:
      tool:
        specifier: ^1
        version: 5.0.0
snapshots:
  a@1.0.0(react@19.2.1):
    dependencies:
      '@x/b': 2.0.0
      alias: real@3.0.0
      react: 19.2.1
  '@x/b@2.0.0': {}
  real@3.0.0: {}
  react@19.2.1: {}
  tool@5.0.0: {}
";
        read_pnpm_lock(&mut app, "pnpm-lock.yaml", text).unwrap();
        assert_eq!(
            names(&app),
            [
                "@x/b@2.0.0 via",
                "a@1.0.0",
                "react@19.2.1 via",
                "real@3.0.0 via"
            ]
        );
    }

    #[test]
    fn project_files_are_read_without_comments() {
        let xml = r#"<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup>
            <!-- <TargetFramework>net5.0</TargetFramework> -->
            <TargetFramework>net8.0-windows10.0.22621.0</TargetFramework></PropertyGroup>
            <PackageReference Include="A" Version="1.0.0" />
            <PackageReference Include='B'><Version>2.0.0</Version></PackageReference>
            <PackageReference Include="C" /></Project>"#;
        let version = |v: &str| Some(v.to_string());
        assert_eq!(
            references(xml, "PackageReference"),
            [
                ("A".to_string(), version("1.0.0")),
                ("B".to_string(), version("2.0.0")),
                ("C".to_string(), None)
            ]
        );
        let p = read_project("src/Web.csproj", xml, &Files::new()).unwrap();
        assert_eq!(p.frameworks, ["net8.0-windows10.0.22621.0"]);
        assert!(p.starts && !p.site && !p.old_style);
        assert_eq!(read_project("My.Tests.csproj", xml, &Files::new()), None);
    }

    #[test]
    fn a_site_on_the_net_framework_is_recognised() {
        let xml = "<Project><TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion></Project>";
        let files = Files::from([
            ("Old/Old.csproj".to_string(), xml.to_string()),
            ("Old/Web.config".to_string(), String::new()),
            (
                "Old/packages.config".to_string(),
                r#"<packages><package id="N" version="1.2.3" /></packages>"#.to_string(),
            ),
        ]);
        let mut app = AppPackages::default();
        read_files(&mut app, &files).unwrap();
        assert!(app.runtimes[&Runtime::FrameworkSite].contains("Old"));
        assert_eq!(names(&app), ["N@1.2.3"]);
        assert!(app.notes.is_empty());
    }

    #[test]
    fn git_batch_output_gives_each_file() {
        let raw = b"aaa blob 5\nhello\nbbb blob 5\nworld\n";
        assert_eq!(
            parse_cat_file_batch(raw, 2).unwrap(),
            ["hello".to_string(), "world".to_string()]
        );
        assert!(parse_cat_file_batch(b"ccc missing\n", 1).is_err());
    }

    #[test]
    fn framework_names() {
        assert_eq!(dotnet_version("net10.0").as_deref(), Some("10.0"));
        assert_eq!(dotnet_version("netcoreapp3.1").as_deref(), Some("3.1"));
        assert_eq!(dotnet_version("netstandard2.0"), None);
        assert_eq!(dotnet_version("net472"), None);
        assert!(is_net_framework("net472") && !is_net_framework("net8.0"));
    }

    #[test]
    fn the_newest_production_branch_comes_before_main() {
        let list: Vec<Branch> = ["origin/main", "origin/New/PROD", "origin/Old/Prod"]
            .map(|n| Branch {
                name: n.into(),
                date: String::new(),
            })
            .into();
        assert_eq!(production_branch(&list).as_deref(), Some("origin/New/PROD"));
        assert_eq!(
            production_branch(&list[..1]).as_deref(),
            Some("origin/main")
        );
        assert_eq!(production_branch(&[]), None);
        let uat: Vec<Branch> = ["main", "Otto1890/UAT"]
            .map(|n| Branch {
                name: n.into(),
                date: String::new(),
            })
            .into();
        assert_eq!(deploy_branch(&uat).as_deref(), Some("Otto1890/UAT"));
    }

    #[test]
    fn azure_devops_addresses_keep_the_repository_and_branch() {
        let (url, branch) = parse_remote(
            "https://sasfin-tfs.visualstudio.com/Wealth%20Digital/_git/Sasfin.Wealth.Api?version=GBOtto1890%2FUAT",
        )
        .unwrap();
        assert_eq!(
            url,
            "https://sasfin-tfs.visualstudio.com/Wealth%20Digital/_git/Sasfin.Wealth.Api"
        );
        assert_eq!(branch.as_deref(), Some("Otto1890/UAT"));
        let (url, branch) = parse_remote(
            "https://dev.azure.com/sasfin-tfs/Wealth Digital/_git/Wealth.BackgroundService/commit/abc",
        )
        .unwrap();
        assert_eq!(
            url,
            "https://dev.azure.com/sasfin-tfs/Wealth%20Digital/_git/Wealth.BackgroundService"
        );
        assert_eq!(branch, None);
        assert!(parse_remote("C:\\Work\\Sasfin.Wealth.Api").is_err());
    }

    #[test]
    fn git_addresses_keep_the_repository_and_branch() {
        let (url, branch) = parse_remote("https://github.com/org/repo.git").unwrap();
        assert_eq!(url, "https://github.com/org/repo.git");
        assert_eq!(branch, None);
        let (url, branch) = parse_remote("https://github.com/org/repo/tree/Otto1890/UAT").unwrap();
        assert_eq!(url, "https://github.com/org/repo");
        assert_eq!(branch.as_deref(), Some("Otto1890/UAT"));
        let (url, branch) = parse_remote("git@github.com:org/repo.git").unwrap();
        assert_eq!(url, "git@github.com:org/repo.git");
        assert_eq!(branch, None);
        let (url, branch) =
            parse_remote("https://gitlab.com/group/sub/project/-/tree/main").unwrap();
        assert_eq!(url, "https://gitlab.com/group/sub/project");
        assert_eq!(branch.as_deref(), Some("main"));
        let (url, branch) = parse_remote("https://github.com/org/repo?branch=release").unwrap();
        assert_eq!(url, "https://github.com/org/repo");
        assert_eq!(branch.as_deref(), Some("release"));
        assert!(parse_remote("https://github.com/").is_err());
        assert!(parse_remote("file:///C:/Work/repo").is_err());
        assert!(parse_remote_from("git", "https://github.com/org/repo.git").is_ok());
        assert!(parse_remote_from("devops", "https://github.com/org/repo.git").is_err());
        assert!(parse_remote_from(
            "devops",
            "https://dev.azure.com/your-org/your-project/_git/RepoName"
        )
        .is_ok());
        assert!(parse_remote_from(
            "git",
            "https://dev.azure.com/your-org/your-project/_git/RepoName"
        )
        .is_err());
    }

    #[test]
    fn a_fetched_branch_is_read_without_changing_the_source() {
        let source = TempFolder::new().unwrap();
        let repo = source.0.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(
            repo.join("libman.json"),
            r#"{"libraries":[{"library":"jquery@3.6.0","destination":"wwwroot"}]}"#,
        )
        .unwrap();
        git_here(&repo, &["init", "-b", "main"]);
        git_here(&repo, &["config", "user.email", "test@example.com"]);
        git_here(&repo, &["config", "user.name", "Test"]);
        git_here(&repo, &["add", "libman.json"]);
        git_here(&repo, &["commit", "-m", "lib"]);
        git_here(&repo, &["checkout", "-b", "Otto1890/UAT"]);
        std::fs::write(
            repo.join("libman.json"),
            r#"{"libraries":[{"library":"jquery@3.7.1","destination":"wwwroot"}]}"#,
        )
        .unwrap();
        git_here(&repo, &["add", "libman.json"]);
        git_here(&repo, &["commit", "-m", "uat"]);

        let url = repo.to_string_lossy().into_owned();
        let (folder, branch) = fetch_branch(&url, Some("Otto1890/UAT")).unwrap();
        assert_eq!(branch, "Otto1890/UAT");
        assert!(clone_is_limited(&folder));
        let copied: Vec<String> = std::fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name != ".git")
            .collect();
        assert!(
            copied.iter().all(|name| name == "libman.json"),
            "copied {copied:?}"
        );
        let app = read_app(&folder, Some(&branch)).unwrap();
        assert!(app
            .packages
            .keys()
            .any(|p| p.name == "jquery" && p.version == "3.7.1"));
        std::fs::write(
            repo.join("libman.json"),
            r#"{"libraries":[{"library":"jquery@3.7.2","destination":"wwwroot"}]}"#,
        )
        .unwrap();
        git_here(&repo, &["add", "libman.json"]);
        git_here(&repo, &["commit", "-m", "uat-2"]);
        let (folder, branch) = fetch_branch(&url, Some("Otto1890/UAT")).unwrap();
        let app = read_app(&folder, Some(&branch)).unwrap();
        assert!(app
            .packages
            .keys()
            .any(|p| p.name == "jquery" && p.version == "3.7.2"));
        let main = read_app(&repo, Some("main")).unwrap();
        assert!(main
            .packages
            .keys()
            .any(|p| p.name == "jquery" && p.version == "3.6.0"));
        let _ = std::fs::remove_dir_all(folder);
    }

    fn git_here(folder: &Path, args: &[&str]) {
        let mut command = Command::new("git");
        command.arg("-C").arg(folder).args(args);
        command.env("GIT_TERMINAL_PROMPT", "0");
        let out = hidden(&mut command).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
