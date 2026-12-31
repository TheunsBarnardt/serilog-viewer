//! The rules that decide what Investigate flags as attack activity. The defaults are listed
//! here, and only what the user changed is saved on this PC. A rule set can be exported, so
//! each app can have its own.

use crate::evidence::{
    Call, SecurityKind, COMMAND, INJECTION, INTERNAL_URL, LOOKUP, SCRIPT, TRAVERSAL,
};
use crate::filter::TextPattern;
use crate::sequence::{Same, Step, What, MAX_STEPS};
use crate::watch::percent_decode;
use crate::wordlists::{clean_words, WordEdits, WordList, Words};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

const FLAG_AT: u32 = 40;
const ADMIN_PATH: &str = "*/Admin/*";
/// A score never goes above this, so points and the limit stop here too.
pub const MAX_POINTS: u32 = 100;
/// Taken off the score of a source that was already active a day or more before.
pub const KNOWN_SOURCE: u32 = 15;
pub const MAX_COUNT: u32 = 10_000;
pub const MAX_NOTE: usize = 1000;

/// The order is the order of [`RULES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    Injection,
    Command,
    InternalUrl,
    Lookup,
    Traversal,
    Script,
    ScannerPath,
    AttackTool,
    FailedAuth,
    SlowLogin,
    OtpSend,
    OtpCheck,
    SignInRefused,
    UnsignedToken,
    SharedToken,
    ManyUsers,
    Burst,
    Allowed,
    Walk,
    AccessDenied,
    NoSignIn,
    OtherSecurity,
    RoleChange,
    EmailChange,
    PasswordReset,
    AccountChange,
    AdminWork,
}

/// The rule behind a finding: one from [`RULES`], or one the user added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleId {
    BuiltIn(Rule),
    Own(u64),
}

impl From<Rule> for RuleId {
    fn from(rule: Rule) -> Self {
        Self::BuiltIn(rule)
    }
}

impl PartialEq<Rule> for RuleId {
    fn eq(&self, rule: &Rule) -> bool {
        *self == Self::BuiltIn(*rule)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Minutes,
    Hours,
}

impl Unit {
    pub fn label(self) -> &'static str {
        match self {
            Self::Minutes => "minutes",
            Self::Hours => "hours",
        }
    }

    fn ms(self) -> i64 {
        match self {
            Self::Minutes => 60_000,
            Self::Hours => 60 * 60_000,
        }
    }

    /// One week.
    pub fn max(self) -> u32 {
        match self {
            Self::Minutes => 7 * 24 * 60,
            Self::Hours => 7 * 24,
        }
    }
}

pub struct RuleInfo {
    pub rule: Rule,
    pub group: &'static str,
    pub name: &'static str,
    pub about: &'static str,
    points: u32,
    /// Points in the more serious case, and when that is.
    pub serious: Option<(u32, &'static str)>,
    /// How many are needed, and of what.
    pub at_least: Option<(u32, &'static str)>,
    /// Period the calls have to fall in, and how to read it.
    pub window: Option<(u32, Unit, &'static str)>,
}

const REQUESTS: &str = "Attack text in requests";
const LOGINS: &str = "Logins, OTPs and tokens";
const PATTERNS: &str = "Patterns over many calls";
const CHANGES: &str = "Changes to roles and accounts";
const WORKED: &str = "when a call returned 200";
const MANY: &str = "with 5 calls or 3 records";

const fn sign(
    rule: Rule,
    name: &'static str,
    about: &'static str,
    points: u32,
    serious: Option<(u32, &'static str)>,
) -> RuleInfo {
    RuleInfo {
        rule,
        group: REQUESTS,
        name,
        about,
        points,
        serious,
        at_least: None,
        window: None,
    }
}

const fn change(
    rule: Rule,
    name: &'static str,
    about: &'static str,
    points: u32,
    serious: Option<(u32, &'static str)>,
) -> RuleInfo {
    RuleInfo {
        group: CHANGES,
        ..sign(rule, name, about, points, serious)
    }
}

pub const RULES: &[RuleInfo] = &[
    sign(
        Rule::Injection,
        "Query injection",
        "Text that closes a value early to change a SQL or OData query.",
        40,
        Some((60, WORKED)),
    ),
    sign(
        Rule::Command,
        "Command injection",
        "A shell separator followed by a system command.",
        40,
        Some((50, WORKED)),
    ),
    sign(
        Rule::InternalUrl,
        "Request to an internal address",
        "A URL that makes the server open something only the server can reach.",
        40,
        Some((50, WORKED)),
    ),
    sign(
        Rule::Lookup,
        "Log4Shell lookup",
        "Text such as ${jndi: that a logger could run.",
        40,
        None,
    ),
    sign(
        Rule::Traversal,
        "Path traversal",
        "Text such as ../ to reach files outside the site.",
        40,
        None,
    ),
    sign(
        Rule::Script,
        "Script injection",
        "Script tags or javascript: links in a value.",
        40,
        None,
    ),
    sign(
        Rule::ScannerPath,
        "Scanner path",
        "Requests for files such as .env, .git or wp-admin.",
        25,
        None,
    ),
    sign(
        Rule::AttackTool,
        "Attack tool",
        "The user agent names a tool such as sqlmap or nikto. Your own security test can too.",
        25,
        None,
    ),
    RuleInfo {
        rule: Rule::FailedAuth,
        group: LOGINS,
        name: "Failed authentication",
        about: "Many failed logins on one endpoint, compared with the logins that worked.",
        points: 40,
        serious: Some((50, "with twice as many, or many different tokens")),
        at_least: Some((10, "failed logins")),
        window: Some((90, Unit::Minutes, "Longest pause between two failures")),
    },
    RuleInfo {
        rule: Rule::SlowLogin,
        group: LOGINS,
        name: "Slow login attack",
        about: "Failed logins from one source or for one account, spread out to stay unnoticed.",
        points: 40,
        serious: Some((50, "with twice as many")),
        at_least: Some((10, "failed logins")),
        window: Some((24, Unit::Hours, "Within")),
    },
    RuleInfo {
        rule: Rule::OtpSend,
        group: LOGINS,
        name: "Many OTP requests",
        about: "One source asks for many OTPs. For one account, 60% of the number is enough.",
        points: 40,
        serious: Some((50, "with twice as many")),
        at_least: Some((10, "OTP requests")),
        window: Some((15, Unit::Minutes, "Within")),
    },
    RuleInfo {
        rule: Rule::OtpCheck,
        group: LOGINS,
        name: "OTP guessing",
        about: "One source sends many wrong OTPs. For one account, 60% of the number is enough.",
        points: 40,
        serious: Some((50, "with twice as many")),
        at_least: Some((10, "wrong OTPs")),
        window: Some((15, Unit::Minutes, "Within")),
    },
    RuleInfo {
        rule: Rule::SignInRefused,
        group: LOGINS,
        name: "Sign-in refused",
        about: "Failed sign-ins in the Blackbox security events. Half the number gives half the points, fewer is a weak sign.",
        points: 40,
        serious: None,
        at_least: Some((10, "events")),
        window: Some((60, Unit::Minutes, "Within")),
    },
    RuleInfo {
        rule: Rule::UnsignedToken,
        group: LOGINS,
        name: "Unsigned token",
        about: "A login token without a signature, so anyone could have made it.",
        points: 60,
        serious: None,
        at_least: None,
        window: None,
    },
    RuleInfo {
        rule: Rule::SharedToken,
        group: LOGINS,
        name: "Token used from several addresses",
        about: "The same login token came from more than one address.",
        points: 15,
        serious: Some((25, "from 3 or more addresses")),
        at_least: None,
        window: None,
    },
    RuleInfo {
        rule: Rule::ManyUsers,
        group: LOGINS,
        name: "Tokens for many users",
        about: "One source used the tokens of several users. An office network can too.",
        points: 15,
        serious: None,
        at_least: Some((3, "users")),
        window: None,
    },
    RuleInfo {
        rule: Rule::Burst,
        group: PATTERNS,
        name: "Burst of rejected calls",
        about: "Many calls answered with 401, 403, 405, 415 or 429 in a short time.",
        points: 20,
        serious: None,
        at_least: Some((10, "rejected calls")),
        window: Some((5, Unit::Minutes, "Within")),
    },
    RuleInfo {
        rule: Rule::Allowed,
        group: PATTERNS,
        name: "Rejected, then allowed",
        about: "An endpoint or login that kept failing and then worked. Without a known source, twice the number is needed.",
        points: 30,
        serious: None,
        at_least: Some((5, "rejections first")),
        window: Some((12, Unit::Hours, "Longest pause before it worked")),
    },
    RuleInfo {
        rule: Rule::Walk,
        group: PATTERNS,
        name: "Walking through records",
        about: "One endpoint called with many different IDs. Without a known source, more IDs in less time are needed and it gives fewer points.",
        points: 35,
        serious: None,
        at_least: Some((15, "different IDs")),
        window: Some((10, Unit::Minutes, "Within")),
    },
    RuleInfo {
        rule: Rule::AccessDenied,
        group: PATTERNS,
        name: "Access denied",
        about: "Signed in but not allowed, in the Blackbox security events. Fewer is a weak sign.",
        points: 20,
        serious: None,
        at_least: Some((3, "events")),
        window: Some((60, Unit::Minutes, "Within")),
    },
    RuleInfo {
        rule: Rule::NoSignIn,
        group: PATTERNS,
        name: "Many requests without a sign-in",
        about: "Expired sessions cause these too, so it is a weak sign.",
        points: 10,
        serious: None,
        at_least: Some((10, "events")),
        window: Some((60, Unit::Minutes, "Within")),
    },
    RuleInfo {
        rule: Rule::OtherSecurity,
        group: PATTERNS,
        name: "Other security event",
        about: "Blackbox security events of a type the viewer does not know.",
        points: 0,
        serious: None,
        at_least: None,
        window: None,
    },
    change(
        Rule::RoleChange,
        "Roles changed",
        "A successful change to a role or permission. 10 points more when the endpoint is new.",
        25,
        None,
    ),
    change(
        Rule::EmailChange,
        "Email or phone changed",
        "A successful change to an email address or phone number. 10 points more when the endpoint is new.",
        10,
        Some((25, MANY)),
    ),
    change(
        Rule::PasswordReset,
        "Password reset",
        "A successful change to a password, PIN or OTP. 10 points more when the endpoint is new.",
        10,
        Some((25, MANY)),
    ),
    change(
        Rule::AccountChange,
        "User or account changed",
        "A successful change to a user, profile, client or account. 10 points more when the endpoint is new.",
        10,
        Some((25, MANY)),
    ),
    change(
        Rule::AdminWork,
        "Admin function used by someone else",
        "A successful change on an admin path by a user who is not in your list of known admins. Not checked while that list is empty.",
        40,
        None,
    ),
];

impl Rule {
    pub fn info(self) -> &'static RuleInfo {
        &RULES[self as usize]
    }

    pub fn defaults(self) -> RuleSettings {
        let info = self.info();
        RuleSettings {
            enabled: true,
            points: info.points,
            serious: info.serious.map_or(0, |(points, _)| points),
            at_least: info.at_least.map_or(0, |(n, _)| n),
            window: info.window.map_or(0, |(n, _, _)| n),
            skip: Vec::new(),
        }
    }

    /// The rule behind [`Call::attack`].
    pub fn of_attack(reason: &str) -> Self {
        match reason {
            INJECTION => Self::Injection,
            COMMAND => Self::Command,
            INTERNAL_URL => Self::InternalUrl,
            LOOKUP => Self::Lookup,
            TRAVERSAL => Self::Traversal,
            SCRIPT => Self::Script,
            _ => Self::ScannerPath,
        }
    }

    pub fn of_security(name: &str, words: &Words) -> Option<Self> {
        match SecurityKind::of(name, words) {
            SecurityKind::Ordinary => None,
            SecurityKind::Failed => Some(Self::SignInRefused),
            SecurityKind::Denied => Some(Self::AccessDenied),
            SecurityKind::Challenge => Some(Self::NoSignIn),
            SecurityKind::Unknown => Some(Self::OtherSecurity),
        }
    }

    /// The word lists this rule reads.
    pub fn lists(self) -> &'static [WordList] {
        use WordList as W;
        match self {
            Self::Injection => &[W::Sql],
            Self::Command => &[W::Command],
            Self::InternalUrl => &[W::InternalHosts, W::LinkFields],
            Self::Lookup => &[W::Lookup],
            Self::Traversal => &[W::Traversal],
            Self::Script => &[W::Script],
            Self::ScannerPath => &[W::ScannerPaths],
            Self::AttackTool => &[W::ScannerTools],
            Self::FailedAuth | Self::SlowLogin => &[W::LoginFirst, W::LoginWords, W::LoginNames],
            Self::OtpSend => &[W::OtpWords, W::OtpSend],
            Self::OtpCheck => &[W::OtpWords, W::OtpCheck],
            Self::SignInRefused => &[W::EventFailed],
            Self::AccessDenied => &[W::EventDenied],
            Self::NoSignIn => &[W::EventChallenge],
            Self::Walk => &[
                W::ClientFields,
                W::AccountFields,
                W::UserFields,
                W::OtherFields,
            ],
            Self::RoleChange => &[W::ChangeVerbs, W::RoleWords],
            Self::EmailChange => &[W::ChangeVerbs, W::EmailWords],
            Self::PasswordReset => &[W::ChangeVerbs, W::PasswordWords],
            Self::AccountChange => &[W::ChangeVerbs, W::AccountWords],
            Self::AdminWork => &[W::ChangeVerbs],
            Self::UnsignedToken
            | Self::SharedToken
            | Self::ManyUsers
            | Self::Burst
            | Self::Allowed
            | Self::OtherSecurity => &[],
        }
    }
}

/// What can be changed about one rule. Fields the rule does not use are 0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleSettings {
    pub enabled: bool,
    pub points: u32,
    pub serious: u32,
    pub at_least: u32,
    /// In the unit of [`RuleInfo::window`].
    pub window: u32,
    /// Calls to these paths are left out. Same patterns as in Watch rules.
    #[serde(default)]
    pub skip: Vec<String>,
}

impl RuleSettings {
    pub fn points_for(&self, serious: bool) -> u32 {
        if serious {
            self.serious
        } else {
            self.points
        }
    }

    /// Values that make sense for this rule, whatever was typed or in the file.
    fn cleaned(&self, rule: Rule) -> Self {
        let info = rule.info();
        Self {
            enabled: self.enabled,
            points: self.points.min(MAX_POINTS),
            serious: info.serious.map_or(0, |_| self.serious.min(MAX_POINTS)),
            at_least: info
                .at_least
                .map_or(0, |_| self.at_least.clamp(2, MAX_COUNT)),
            window: info
                .window
                .map_or(0, |(_, unit, _)| self.window.clamp(1, unit.max())),
            skip: parse_paths(&self.skip.join(",")),
        }
    }
}

/// Paths as typed, split at commas and spaces.
pub fn parse_paths(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for path in raw.split([',', ';', ' ', '\n', '\t']).map(str::trim) {
        if !path.is_empty() && !out.iter().any(|p| p == path) {
            out.push(path.to_string());
        }
    }
    out
}

/// A rule the user added. A call matches when it fits every field that is filled in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OwnRule {
    /// Marks on findings refer to this, so it is never used again for another rule.
    pub id: u64,
    pub name: String,
    /// What happens in the attack, what can go wrong, and how to stop it with one step per line.
    /// Written by the user and shown with the findings.
    pub about: String,
    pub risk: String,
    pub prevent: String,
    pub enabled: bool,
    pub points: u32,
    pub at_least: u32,
    /// Minutes.
    pub window: u32,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    /// `401`, or `5xx` for a whole group.
    pub statuses: Vec<String>,
    /// Looked for in the path, the query string and the request body.
    pub text: Vec<String>,
    pub skip: Vec<String>,
    /// Things that happen one after the other. With these the fields above are not used, except
    /// for the points and the paths to skip.
    pub sequence: Vec<Step>,
    /// Who has to do all the steps.
    pub same: Same,
}

impl Default for OwnRule {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            about: String::new(),
            risk: String::new(),
            prevent: String::new(),
            enabled: true,
            points: FLAG_AT,
            at_least: 1,
            window: 60,
            methods: Vec::new(),
            paths: Vec::new(),
            statuses: Vec::new(),
            text: Vec::new(),
            skip: Vec::new(),
            sequence: Vec::new(),
            same: Same::default(),
        }
    }
}

impl OwnRule {
    /// Without a condition the rule would match every call, so it is not used.
    pub fn is_complete(&self) -> bool {
        if !self.sequence.is_empty() {
            return self.sequence.len() > 1
                && self
                    .sequence
                    .iter()
                    .all(|s| s.what != What::Any || !s.paths.is_empty());
        }
        [&self.methods, &self.paths, &self.statuses, &self.text]
            .iter()
            .any(|list| !list.is_empty())
    }

    pub fn title(&self) -> &str {
        match self.name.trim() {
            "" => "Rule without a name",
            name => name,
        }
    }

    /// The lines of [`Self::prevent`], without the marks of a list.
    pub fn steps(&self) -> Vec<String> {
        self.prevent
            .lines()
            .map(|l| l.trim().trim_start_matches(['-', '*', '•']).trim())
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    fn cleaned(&self) -> Self {
        Self {
            id: self.id,
            name: self.name.trim().chars().take(80).collect(),
            about: clean_note(&self.about),
            risk: clean_note(&self.risk),
            prevent: clean_note(&self.prevent),
            enabled: self.enabled,
            points: self.points.min(MAX_POINTS),
            at_least: self.at_least.clamp(1, MAX_COUNT),
            window: self.window.clamp(1, Unit::Minutes.max()),
            methods: parse_paths(&self.methods.join(",").to_ascii_uppercase()),
            paths: parse_paths(&self.paths.join(",")),
            statuses: parse_statuses(&self.statuses.join(",")),
            text: clean_words(self.text.iter().map(String::as_str)),
            skip: parse_paths(&self.skip.join(",")),
            sequence: self
                .sequence
                .iter()
                .take(MAX_STEPS)
                .map(|s| Step {
                    what: s.what,
                    at_least: s.at_least.clamp(1, MAX_COUNT),
                    within: s.within.clamp(1, Unit::Minutes.max()),
                    paths: parse_paths(&s.paths.join(",")),
                })
                .collect(),
            same: self.same,
        }
    }
}

fn clean_note(text: &str) -> String {
    let text: String = text.trim().chars().take(MAX_NOTE).collect();
    text.trim_end().to_string()
}

/// Statuses such as `401` and `5xx`. Anything else is left out.
pub fn parse_statuses(raw: &str) -> Vec<String> {
    let mut list = parse_paths(&raw.to_ascii_lowercase());
    list.retain(|s| {
        s.len() == 3
            && s.starts_with(|c: char| ('1'..='5').contains(&c))
            && (s.ends_with("xx") || s.chars().all(|c| c.is_ascii_digit()))
    });
    list
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AttackRules {
    /// Points a source needs to be flagged.
    pub flag_at: u32,
    /// Only the rules that differ from their defaults.
    changed: BTreeMap<Rule, RuleSettings>,
    pub words: WordEdits,
    pub own: Vec<OwnRule>,
    /// Users whose email, password and account changes are normal work. Role changes are not.
    pub admins: Vec<String>,
    /// Paths that only admins should use for changes.
    pub admin_paths: Vec<String>,
}

impl Default for AttackRules {
    fn default() -> Self {
        Self {
            flag_at: FLAG_AT,
            changed: BTreeMap::new(),
            words: WordEdits::default(),
            own: vec![OwnRule {
                id: 1,
                ..crate::advice::STARTERS[0].rule()
            }],
            admins: Vec::new(),
            admin_paths: vec![ADMIN_PATH.into()],
        }
    }
}

impl AttackRules {
    pub fn get(&self, rule: Rule) -> RuleSettings {
        self.changed
            .get(&rule)
            .cloned()
            .unwrap_or_else(|| rule.defaults())
    }

    pub fn set(&mut self, rule: Rule, settings: RuleSettings) {
        if settings == rule.defaults() {
            self.changed.remove(&rule);
        } else {
            self.changed.insert(rule, settings);
        }
    }

    pub fn is_changed(&self, rule: Rule) -> bool {
        self.changed.contains_key(&rule)
    }

    pub fn cleaned(&self) -> Self {
        let mut out = Self {
            flag_at: self.flag_at.clamp(1, MAX_POINTS),
            changed: BTreeMap::new(),
            words: self.words.cleaned(),
            own: Vec::new(),
            admins: clean_words(self.admins.iter().map(String::as_str)),
            admin_paths: parse_paths(&self.admin_paths.join(",")),
        };
        for (rule, settings) in &self.changed {
            out.set(*rule, settings.cleaned(*rule));
        }
        for own in &self.own {
            let mut own = own.cleaned();
            if own.id == 0 || out.own.iter().any(|o| o.id == own.id) {
                own.id = self
                    .own
                    .iter()
                    .chain(&out.own)
                    .map(|o| o.id)
                    .max()
                    .unwrap_or(0)
                    + 1;
            }
            out.own.push(own);
        }
        out
    }

    /// The same rules with other admins. A rule set is made to be shared, a list of user IDs is
    /// not, so export, import and the defaults leave the admins as they are.
    pub fn with_admins(self, admins: &[String]) -> Self {
        Self {
            admins: admins.to_vec(),
            ..self
        }
    }

    /// Adds a rule under a new ID and returns the ID.
    pub fn add_own(&mut self, rule: OwnRule) -> u64 {
        let last = self.own.iter().map(|o| o.id).max().unwrap_or(0);
        let now = chrono::Utc::now().timestamp_millis().max(0) as u64;
        let id = now.max(last + 1);
        self.own.push(OwnRule { id, ..rule });
        id
    }

    /// Reads an exported rule set. Any other JSON file would look like a set without changes,
    /// so that is an error.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let wrong = "This is not a rule set exported from Attack rules.";
        let value: serde_json::Value =
            serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| wrong)?;
        if value.get("flag_at").is_none() {
            return Err(wrong.into());
        }
        serde_json::from_value::<Self>(value)
            .map(|rules| rules.cleaned())
            .map_err(|e| format!("This rule set cannot be used: {e}"))
    }

    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }

    /// How the results differ from what the defaults would find. Also used in the PDF, so a
    /// reader knows what was not checked.
    pub fn note(&self) -> Option<String> {
        if *self == Self::default() {
            return None;
        }
        let names = |test: &dyn Fn(&RuleSettings) -> bool| {
            self.changed
                .iter()
                .filter(|(_, s)| test(s))
                .map(|(rule, _)| rule.info().name)
                .collect::<Vec<_>>()
                .join("; ")
        };
        let mut out = "The attack rules on this PC were changed.".to_string();
        let own = |test: &dyn Fn(&OwnRule) -> bool| {
            let list: Vec<&str> = self
                .own
                .iter()
                .filter(|o| test(o))
                .map(OwnRule::title)
                .collect();
            list.join("; ")
        };
        for (label, list) in [
            ("Not checked", names(&|s| !s.enabled)),
            (
                "Checked except for some paths",
                names(&|s| s.enabled && !s.skip.is_empty()),
            ),
            (
                "Other points or limits",
                names(&|s| s.enabled && s.skip.is_empty()),
            ),
            ("Own rules", own(&|o| o.enabled && o.is_complete())),
            (
                "Own rules not checked",
                own(&|o| !(o.enabled && o.is_complete())),
            ),
            ("Changed word lists", self.words.changed().join("; ")),
        ] {
            if !list.is_empty() {
                out.push_str(&format!(" {label}: {list}."));
            }
        }
        if self.flag_at != FLAG_AT {
            out.push_str(&format!(
                " A source is flagged at {} points instead of {FLAG_AT}.",
                self.flag_at
            ));
        }
        if !self.admins.is_empty() {
            out.push_str(&format!(
                " Email, password and account changes by {} known admin(s) were not counted.",
                self.admins.len()
            ));
        }
        if self.admin_paths != [ADMIN_PATH] {
            out.push_str(" Other paths count as admin functions.");
        }
        Some(out)
    }
}

/// [`AttackRules`] prepared for checking many calls.
pub struct ActiveRules {
    settings: Vec<RuleSettings>,
    skip: Vec<Vec<TextPattern>>,
    pub words: Words,
    /// The rules of the user that are on and complete.
    pub own: Vec<ActiveOwn>,
    admins: HashSet<String>,
    admin_paths: Vec<TextPattern>,
}

pub struct ActiveOwn {
    pub rule: OwnRule,
    paths: Vec<TextPattern>,
    skip: Vec<TextPattern>,
    step_paths: Vec<Vec<TextPattern>>,
}

impl ActiveOwn {
    pub fn matches(&self, call: &Call) -> bool {
        let rule = &self.rule;
        let path = |list: &[TextPattern]| list.iter().any(|p| p.is_match(&call.path));
        let status = call.status.to_string();
        // What the API sent to other services did not come from a client.
        rule.sequence.is_empty()
            && !call.outgoing
            && (rule.methods.is_empty() || rule.methods.contains(&call.method))
            && (rule.statuses.is_empty()
                || rule
                    .statuses
                    .iter()
                    .any(|s| status.starts_with(s.trim_end_matches('x')) && status.len() == 3))
            && (rule.paths.is_empty() || path(&self.paths))
            && !path(&self.skip)
            && (rule.text.is_empty() || self.has_text(call))
    }

    pub fn step_matches(&self, step: usize, call: &Call) -> bool {
        let path = |list: &[TextPattern]| list.iter().any(|p| p.is_match(&call.path));
        let paths = &self.step_paths[step];
        self.rule.sequence[step].what.matches(call)
            && (paths.is_empty() || path(paths))
            && !path(&self.skip)
    }

    fn has_text(&self, call: &Call) -> bool {
        let found = |text: &str| {
            let text = text.to_lowercase();
            self.rule.text.iter().any(|w| text.contains(w.as_str()))
        };
        // Joined, so `format=all` can be asked for as well as `all`.
        found(&percent_decode(&call.path))
            || call
                .params
                .iter()
                .any(|(k, v)| found(&format!("{k}={}", percent_decode(v))))
            || call
                .body_fields
                .iter()
                .any(|(k, v)| found(&format!("{k}={v}")))
            || call.body_rest.iter().any(|t| found(t))
    }

    pub fn window_ms(&self) -> i64 {
        i64::from(self.rule.window) * Unit::Minutes.ms()
    }
}

impl ActiveRules {
    pub fn new(rules: &AttackRules) -> Self {
        let settings: Vec<RuleSettings> = RULES
            .iter()
            .map(|i| rules.get(i.rule).cleaned(i.rule))
            .collect();
        let patterns = |list: &[String]| -> Vec<TextPattern> {
            list.iter().map(|p| TextPattern::parse(p)).collect()
        };
        let skip = settings.iter().map(|s| patterns(&s.skip)).collect();
        let own = rules
            .own
            .iter()
            .map(OwnRule::cleaned)
            .filter(|o| o.enabled && o.is_complete())
            .map(|rule| ActiveOwn {
                paths: patterns(&rule.paths),
                skip: patterns(&rule.skip),
                step_paths: rule.sequence.iter().map(|s| patterns(&s.paths)).collect(),
                rule,
            })
            .collect();
        Self {
            settings,
            skip,
            words: Words::new(&rules.words),
            own,
            admins: rules.admins.iter().map(|a| a.to_lowercase()).collect(),
            admin_paths: patterns(&rules.admin_paths),
        }
    }

    pub fn by_admin(&self, call: &Call) -> bool {
        call.actor().is_some_and(|user| self.admins.contains(user))
    }

    /// A change that only admins should make, by a user who is not one.
    pub fn admin_work_by_other(&self, call: &Call) -> bool {
        !self.admins.is_empty()
            && !call.outgoing
            && call.ok()
            && call.effect.is_change()
            && call.actor().is_some()
            && !self.by_admin(call)
            && self.admin_paths.iter().any(|p| p.is_match(&call.path))
    }

    pub fn get(&self, rule: Rule) -> &RuleSettings {
        &self.settings[rule as usize]
    }

    /// True when the rule is on and does not skip the path of this call.
    pub fn covers(&self, rule: Rule, call: &Call) -> bool {
        self.settings[rule as usize].enabled
            && !self.skip[rule as usize]
                .iter()
                .any(|p| p.is_match(&call.path))
    }

    pub fn at_least(&self, rule: Rule) -> usize {
        self.get(rule).at_least as usize
    }

    pub fn window_ms(&self, rule: Rule) -> i64 {
        let unit = rule.info().window.map_or(0, |(_, unit, _)| unit.ms());
        i64::from(self.get(rule).window) * unit
    }
}

fn rules_path() -> Option<PathBuf> {
    Some(crate::prefs::data_dir()?.join("attack-rules.json"))
}

pub fn load_rules() -> AttackRules {
    rules_path().map(|p| load_from(&p)).unwrap_or_default()
}

fn load_from(path: &Path) -> AttackRules {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<AttackRules>(&text).ok())
        .unwrap_or_default()
        .cleaned()
}

pub fn save_rules(rules: &AttackRules) -> Result<(), String> {
    save_to(
        &rules_path().ok_or("No folder to save the rules in.")?,
        rules,
    )
}

/// Also used for an export.
pub fn save_to(path: &Path, rules: &AttackRules) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(path, rules.to_json()?).map_err(|e| format!("Could not save the rules: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_in_the_order_of_the_rules() {
        for (n, info) in RULES.iter().enumerate() {
            assert_eq!(info.rule as usize, n, "{}", info.name);
        }
        assert_eq!(Rule::AdminWork as usize + 1, RULES.len());
    }

    #[test]
    fn only_changes_are_saved_and_they_come_back() {
        let mut rules = AttackRules::default();
        let mut burst = Rule::Burst.defaults();
        burst.at_least = 50;
        burst.skip = vec!["*/Health*".into()];
        rules.set(Rule::Burst, burst.clone());
        rules.set(Rule::Walk, Rule::Walk.defaults());
        let path = std::env::temp_dir().join(format!("attack-rules-{}.json", std::process::id()));
        save_to(&path, &rules).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let back = load_from(&path);
        let _ = std::fs::remove_file(&path);
        assert!(text.contains("burst") && !text.contains("walk"));
        assert_eq!(back, rules);
        assert_eq!(back.get(Rule::Burst), burst);
        assert_eq!(load_from(Path::new("missing.json")), AttackRules::default());
    }

    #[test]
    fn values_out_of_range_are_corrected() {
        let mut rules = AttackRules {
            flag_at: 0,
            ..Default::default()
        };
        rules.set(
            Rule::Burst,
            RuleSettings {
                enabled: true,
                points: 900,
                serious: 7,
                at_least: 0,
                window: 0,
                skip: vec!["".into(), " /a, /b ".into(), "/a".into()],
            },
        );
        let clean = rules.cleaned();
        let burst = clean.get(Rule::Burst);
        assert_eq!(clean.flag_at, 1);
        assert_eq!(
            (burst.points, burst.serious, burst.at_least, burst.window),
            (100, 0, 2, 1)
        );
        assert_eq!(
            burst.skip,
            vec!["/a", "/b"],
            "an empty path would skip every call"
        );
    }

    #[test]
    fn a_rule_set_can_move_to_another_pc() {
        let mut rules = AttackRules::default();
        rules.words.set(WordList::OtpWords, ["passcode"]);
        rules.own.clear();
        let id = rules.add_own(OwnRule::default());
        assert_ne!(id, rules.add_own(OwnRule::default()));
        rules.own[0] = OwnRule {
            id,
            name: " Price scraping ".into(),
            risk: " Competitors copy our prices. \n".into(),
            prevent: "- Limit calls\n\n * Ask for a login".into(),
            methods: vec!["get".into()],
            statuses: vec!["2xx".into(), "abc".into(), "404".into()],
            text: vec!["Export=ALL".into()],
            at_least: 0,
            ..Default::default()
        };
        let sent = rules.cleaned();
        assert_eq!(sent.own[0].name, "Price scraping");
        assert_eq!(sent.own[0].risk, "Competitors copy our prices.");
        assert_eq!(sent.own[0].steps(), vec!["Limit calls", "Ask for a login"]);
        assert_eq!(sent.own[0].methods, vec!["GET"]);
        assert_eq!(sent.own[0].statuses, vec!["2xx", "404"]);
        assert_eq!(sent.own[0].text, vec!["export=all"]);
        assert_eq!(sent.own[0].at_least, 1);
        assert_eq!(
            AttackRules::from_json(&sent.to_json().unwrap()),
            Ok(sent.clone())
        );
        let note = sent.note().unwrap();
        assert!(note.contains("Own rules: Price scraping."), "{note}");
        assert!(
            note.contains("Own rules not checked: Rule without a name."),
            "{note}"
        );
        assert!(note.contains("Changed word lists: OTP."), "{note}");
    }

    #[test]
    fn admins_are_cleaned_and_stay_out_of_a_shared_rule_set() {
        let rules = AttackRules {
            admins: vec![
                " Jane@Example.com ".into(),
                "jane@example.com".into(),
                "".into(),
            ],
            ..Default::default()
        }
        .cleaned();
        assert_eq!(rules.admins, vec!["jane@example.com"]);
        let note = rules.note().unwrap();
        assert!(note.contains("1 known admin") && !note.contains("jane"));
        assert!(!rules.with_admins(&[]).to_json().unwrap().contains("jane"));
    }

    #[test]
    fn only_a_rule_set_can_be_imported() {
        for text in [
            "",
            "{}",
            "[1]",
            r#"{"Timestamp":"2026-01-05"}"#,
            r#"{"flag_at":"x"}"#,
        ] {
            assert!(AttackRules::from_json(text).is_err(), "{text}");
        }
        // Saved before word lists and own rules existed.
        let old = AttackRules::from_json(r#"{"flag_at":50,"changed":{}}"#).unwrap();
        assert_eq!((old.flag_at, old.own), (50, AttackRules::default().own));
    }

    #[test]
    fn two_own_rules_never_share_an_id() {
        let rules = AttackRules {
            own: vec![
                OwnRule {
                    id: 3,
                    ..Default::default()
                };
                3
            ],
            ..Default::default()
        };
        let ids: Vec<u64> = rules.cleaned().own.iter().map(|o| o.id).collect();
        assert_eq!(ids, vec![3, 4, 5]);
    }

    #[test]
    fn the_note_names_what_was_not_checked() {
        let mut rules = AttackRules::default();
        assert_eq!(rules.note(), None);
        let mut off = Rule::Burst.defaults();
        off.enabled = false;
        rules.set(Rule::Burst, off);
        rules.flag_at = 60;
        let note = rules.note().unwrap();
        assert!(note.contains("Not checked: Burst of rejected calls."));
        assert!(note.contains("60 points instead of 40"));
    }
}
