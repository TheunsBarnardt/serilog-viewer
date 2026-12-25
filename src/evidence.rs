//! Turns log events into HTTP calls and pulls out the evidence each call carries:
//! query fields, record IDs, token claims, and what the endpoint does.

use crate::model::{path_template, LogEntry};
use crate::watch::{parse_query_params, percent_decode};
use base64::Engine;
use serde_json::Value;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

/// How the client address of a call is known.
#[derive(Debug, Clone, PartialEq)]
pub enum IpLink {
    Unknown,
    /// Written in the log event.
    Recorded(String),
    /// One Cloudflare call matches on time, method, path and query string.
    Exact(String),
    /// Only one address made this call at that time, but the query could not be compared.
    Likely(String),
    /// Several addresses made the same call at the same time.
    Ambiguous(Vec<String>),
}

impl IpLink {
    pub fn ip(&self) -> Option<&str> {
        match self {
            Self::Recorded(ip) | Self::Exact(ip) | Self::Likely(ip) => Some(ip),
            Self::Unknown | Self::Ambiguous(_) => None,
        }
    }

    pub fn is_proven(&self) -> bool {
        matches!(self, Self::Recorded(_) | Self::Exact(_))
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Recorded(_) => "recorded",
            Self::Exact(_) => "exact match",
            Self::Likely(_) => "likely match",
            Self::Ambiguous(_) => "ambiguous",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RecordKind {
    Client,
    Account,
    User,
    DynamicsUser,
    Email,
    IdNumber,
    Document,
}

impl RecordKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Client => "Client",
            Self::Account => "Account",
            Self::User => "User",
            Self::DynamicsUser => "Dynamics user",
            Self::Email => "Email or username",
            Self::IdNumber => "ID number",
            Self::Document => "Document",
        }
    }

    fn from_param(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "crmnumber" | "crmno" | "crm" | "clientid" | "clientnumber" => Self::Client,
            "account" | "accountnumber" | "accountno" | "externalaccount" => Self::Account,
            "userid" | "aspnetuserid" | "aspuserid" | "systemuserid" => Self::User,
            "dynamicsuserid" | "dynamicuserid" | "contactid" => Self::DynamicsUser,
            "email" | "emailaddress" | "username" => Self::Email,
            "identitynumber" | "idnumber" | "passportnumber" => Self::IdNumber,
            "docid" | "documentid" => Self::Document,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Record {
    pub kind: RecordKind,
    pub value: String,
}

/// Claims read from a token in a URL. The signature is not checked, so these are claims only.
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    /// Hash of the token, so two uses can be compared without keeping the token.
    pub key: u64,
    pub user: Option<String>,
    pub roles: Vec<String>,
    /// Signed with `alg: none`, which means not signed at all.
    pub unsigned: bool,
}

/// What a successful call to an endpoint does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Effect {
    Login,
    ChangeRole,
    ChangeEmail,
    ChangePassword,
    ChangeAccount,
    ChangeOther,
    ReadData,
    Other,
}

impl Effect {
    pub fn is_change(self) -> bool {
        self.is_sensitive_change() || self == Self::ChangeOther
    }

    pub fn is_sensitive_change(self) -> bool {
        matches!(
            self,
            Self::ChangeRole | Self::ChangeEmail | Self::ChangePassword | Self::ChangeAccount
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    /// Index into the loaded log entries.
    pub entry: usize,
    /// When the call was logged, epoch milliseconds.
    pub time_ms: i64,
    /// Log time minus the elapsed time.
    pub start_ms: i64,
    pub method: String,
    /// Path without the query string.
    pub path: String,
    /// Path with IDs collapsed, for display.
    pub route: String,
    /// Lowercase route. The same endpoint is logged with different casing.
    pub route_key: String,
    pub status: i64,
    pub params: Vec<(String, String)>,
    pub records: Vec<Record>,
    pub token: Option<Token>,
    pub user: Option<String>,
    pub ip: IpLink,
    pub server: String,
    pub correlation: Option<String>,
    pub effect: Effect,
    /// Set when the request itself looks like an attack.
    pub attack: Option<&'static str>,
}

/// Text that closes a value early to change a SQL or OData query.
pub const INJECTION: &str = "Query injection";

impl Call {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn rejected(&self) -> bool {
        matches!(self.status, 401 | 403 | 405 | 415 | 429)
    }

    pub fn denied(&self) -> bool {
        matches!(self.status, 401 | 403)
    }
}

/// One call per HTTP request, in time order.
pub fn collect_calls(entries: &[LogEntry]) -> Vec<Call> {
    let mut calls: Vec<Call> = Vec::new();
    // A request can be written by both the file log and Blackbox.
    let mut seen: HashMap<(String, String, i64), usize> = HashMap::new();
    // The API writes the logged-in user only into the text of its error events.
    let users: HashMap<&str, String> = entries
        .iter()
        .filter_map(|e| {
            let user = crate::clusters::report_field(&e.message, "User")?;
            Some((e.correlation_id()?, user.to_ascii_lowercase()))
        })
        .collect();
    for (i, entry) in entries.iter().enumerate() {
        let Some(mut call) = call_from_entry(i, entry) else { continue };
        if call.user.is_none() {
            call.user = call.correlation.as_deref().and_then(|c| users.get(c).cloned());
        }
        if let Some(corr) = call.correlation.clone() {
            let key = (corr, format!("{} {}", call.method, call.route_key), call.status);
            if let Some(&at) = seen.get(&key) {
                let first = &mut calls[at];
                if first.ip == IpLink::Unknown {
                    first.ip = call.ip;
                }
                first.user = first.user.take().or(call.user);
                continue;
            }
            seen.insert(key, calls.len());
        }
        calls.push(call);
    }
    calls.sort_by_key(|c| c.time_ms);
    calls
}

fn call_from_entry(index: usize, entry: &LogEntry) -> Option<Call> {
    let time_ms = entry.timestamp?.timestamp_millis();
    let method = entry.request_method()?;
    let status = entry.effective_status()?;
    let path = entry.request_path_base()?;
    let query = entry.query_string().unwrap_or_default();
    let mut call = build_call(index, time_ms, method, path, &query, status);
    call.start_ms = time_ms - entry.elapsed_ms().unwrap_or(0.0).max(0.0) as i64;
    call.user = entry.user_id().map(str::to_ascii_lowercase);
    if let Some(ip) = entry.source_ip() {
        call.ip = IpLink::Recorded(ip.to_string());
    }
    call.server = ["MachineName", "Server"]
        .iter()
        .find_map(|k| entry.properties.get(*k).and_then(Value::as_str))
        .unwrap_or("")
        .to_string();
    call.correlation = entry.correlation_id().map(str::to_string);
    Some(call)
}

pub fn build_call(
    entry: usize,
    time_ms: i64,
    method: &str,
    path: &str,
    query: &str,
    status: i64,
) -> Call {
    let method = method.to_ascii_uppercase();
    let params = parse_query_params(query);
    let route = path_template(path);
    let attack = attack_reason(path, &params);
    let token = params.iter().find_map(|(_, v)| read_token(v));
    let mut records: Vec<Record> = params
        .iter()
        .filter_map(|(name, value)| {
            let kind = RecordKind::from_param(name)?;
            Some(Record { kind, value: record_value(value)? })
        })
        .collect();
    records.sort();
    records.dedup();
    Call {
        entry,
        time_ms,
        start_ms: time_ms,
        path: path.to_string(),
        route_key: route.to_ascii_lowercase(),
        effect: classify_route(&route, &method),
        method,
        route,
        status,
        params,
        records,
        token,
        user: None,
        ip: IpLink::Unknown,
        server: String::new(),
        correlation: None,
        attack,
    }
}

/// A usable ID, or `None` for empty placeholders and attack text.
fn record_value(raw: &str) -> Option<String> {
    let value = raw.trim();
    let placeholder = matches!(
        value.to_ascii_lowercase().as_str(),
        "" | "0" | "null" | "undefined" | "string" | "00000000-0000-0000-0000-000000000000"
    );
    if placeholder || value.len() > 100 || injection_reason(value).is_some() {
        return None;
    }
    if value.contains(['<', '>', '\'', '"', '*', '%']) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

// ---- Tokens ----

fn read_token(value: &str) -> Option<Token> {
    let value = value.trim();
    let mut parts = value.split('.');
    let (header, payload) = (parts.next()?, parts.next()?);
    if !header.starts_with("eyJ") {
        return None;
    }
    let claims = decode_json(payload)?;
    let unsigned = decode_json(header)
        .and_then(|h| h.get("alg").and_then(Value::as_str).map(|a| a.eq_ignore_ascii_case("none")))
        .unwrap_or(false);
    let mut user = None;
    let mut roles = Vec::new();
    for (name, value) in claims.as_object()? {
        // Long claim names are URIs such as `http://schemas…/claims/role`.
        match name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase().as_str() {
            "nameidentifier" | "nameid" | "sub" | "userid" | "uid" => {
                user = user.or_else(|| value.as_str().map(|s| s.to_ascii_lowercase()));
            }
            "role" | "roles" => match value {
                Value::String(s) => roles.push(s.clone()),
                Value::Array(list) => {
                    roles.extend(list.iter().filter_map(Value::as_str).map(str::to_string));
                }
                _ => {}
            },
            _ => {}
        }
    }
    roles.sort();
    roles.dedup();
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    Some(Token { key: hasher.finish(), user, roles, unsigned })
}

fn decode_json(part: &str) -> Option<Value> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

// ---- What the endpoint does ----

const CHANGE_VERBS: &[&str] = &[
    "add", "update", "edit", "delete", "remove", "insert", "reset", "activate", "deactivate",
    "link", "delink", "unlink", "create", "set", "change", "upload", "save", "assign", "revoke",
    "approve", "register", "import", "enable", "disable", "forgot", "resend",
];
/// Verbs that are also matched as a prefix, for names like `Edituser`.
const VERB_PREFIXES: &[&str] = &["edit", "delete", "update", "insert", "remove", "reset", "delink"];
const DATA_WORDS: &[&str] = &[
    "client", "clients", "account", "accounts", "crm", "crms", "portfolio", "portfolios",
    "dashboard", "document", "documents", "bank", "banking", "user", "users", "identity", "idor",
    "passport", "statement", "statements", "transaction", "transactions", "holdings", "contact",
    "contacts", "individual", "profile", "subscription", "balance", "email", "username",
];
/// Endpoints that touch the words above but hold no personal data.
const NOT_DATA_WORDS: &[&str] = &["faq", "lookup", "notification", "notifications", "tab", "category"];

fn classify_route(route: &str, method: &str) -> Effect {
    let segments: Vec<&str> = route.split('/').filter(|s| !s.is_empty() && *s != "{id}").collect();
    let Some(last) = segments.last() else { return Effect::Other };
    let mut words = camel_words(last);
    // `Edituser` has no capital to split on.
    if let Some(rest) = words
        .first()
        .and_then(|w| VERB_PREFIXES.iter().find_map(|v| w.strip_prefix(v)))
        .filter(|rest| rest.len() > 2)
    {
        words.insert(1, rest.to_string());
    }
    let has = |w: &str| words.iter().any(|x| x.starts_with(w));
    let first = words.first().map(String::as_str).unwrap_or("");
    // `LoginAnalysis` starts with login but only reports on sign-ins.
    if has("authenticate")
        || (matches!(first, "login" | "signin") && !has("analysis"))
        || last.eq_ignore_ascii_case("token")
    {
        return Effect::Login;
    }
    let verb = CHANGE_VERBS.contains(&first)
        || VERB_PREFIXES.iter().any(|v| first.starts_with(v))
        || matches!(method, "DELETE" | "PUT" | "PATCH");
    if verb {
        // Writing an activity log entry is not a change anyone needs to undo.
        if has("activity") || has("log") {
            return Effect::Other;
        }
        if has("role") || has("permission") {
            return Effect::ChangeRole;
        }
        if has("password") || has("otp") || has("pin") {
            return Effect::ChangePassword;
        }
        if has("email") || has("mobile") || has("phone") {
            return Effect::ChangeEmail;
        }
        // Asking for a forgotten username changes nothing, but it can reveal one.
        if first == "forgot" {
            return Effect::ReadData;
        }
        if has("user") || has("profile") || has("client") || has("account") {
            return Effect::ChangeAccount;
        }
        return Effect::ChangeOther;
    }
    let controller = segments.iter().rev().nth(1).map(|s| camel_words(s)).unwrap_or_default();
    let data = words.iter().chain(&controller).any(|w| DATA_WORDS.contains(&w.as_str()));
    if data && !words.iter().any(|w| NOT_DATA_WORDS.contains(&w.as_str())) {
        Effect::ReadData
    } else {
        Effect::Other
    }
}

/// `GetUserByID` → `get`, `user`, `by`, `id`.
fn camel_words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut words = Vec::new();
    let mut word = String::new();
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            continue;
        }
        let after_lower = i > 0 && chars[i - 1].is_ascii_lowercase();
        let before_lower = i > 0
            && chars[i - 1].is_ascii_uppercase()
            && chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
        if ch.is_ascii_uppercase() && (after_lower || before_lower) && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        word.push(ch.to_ascii_lowercase());
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

// ---- Attack text ----

fn attack_reason(path: &str, params: &[(String, String)]) -> Option<&'static str> {
    // Attackers often encode twice to get past filters.
    let path = percent_decode(&percent_decode(path)).to_ascii_lowercase();
    let texts = || params.iter().flat_map(|(k, v)| [percent_decode(k), percent_decode(v)]);
    if injection_reason(&path).is_some() || texts().any(|t| injection_reason(&t).is_some()) {
        return Some(INJECTION);
    }
    let traversal = |t: &str| {
        ["../", "..\\", "/etc/passwd", "win.ini"].iter().any(|p| t.contains(p))
    };
    if traversal(&path) || texts().any(|t| traversal(&t.to_ascii_lowercase())) {
        return Some("Path traversal");
    }
    let script = |t: &str| ["<script", "javascript:", "onerror="].iter().any(|p| t.contains(p));
    if script(&path) || texts().any(|t| script(&t.to_ascii_lowercase())) {
        return Some("Script injection");
    }
    const SCANNED: &[&str] = &[
        ".env", ".git", ".aws", ".svn", "wp-", "phpmyadmin", "actuator", "web.config",
        "xmlrpc.php", "cgi-bin",
    ];
    if path.split('/').any(|seg| SCANNED.iter().any(|s| seg.starts_with(s))) {
        return Some("Scanner path");
    }
    None
}

fn query_text(text: &str) -> String {
    let lower = text.to_ascii_lowercase().replace("/**/", " ").replace('+', " ");
    lower.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// OData filters, which Dynamics uses, compare with words instead of symbols.
fn is_odata(text: &str) -> bool {
    [" eq ", " ne ", " gt ", " lt ", " ge ", " le ", "contains(", "startswith(", "endswith("]
        .iter()
        .any(|p| text.contains(p))
}

/// True when the injected text uses OData syntax rather than SQL.
pub fn uses_odata(call: &Call) -> bool {
    call.params.iter().any(|(_, v)| {
        let text = query_text(&percent_decode(v));
        injection_reason(&text).is_some() && is_odata(&text)
    })
}

/// Conservative check. Names such as `O'Reilly` must not match.
pub fn injection_reason(text: &str) -> Option<&'static str> {
    let text = query_text(text);
    const CLEAR: &[&str] = &[
        "union select", "union all select", "waitfor delay", "information_schema", "xp_cmdshell",
        "sysobjects", "pg_sleep(", "benchmark(", "or 1=1", "or '1'='1",
    ];
    if CLEAR.iter().any(|p| text.contains(p)) {
        return Some("SQL keywords");
    }
    for (i, _) in text.match_indices(['\'', '"']) {
        let rest = text[i + 1..].trim_start_matches([' ', ')', '%']);
        if rest.starts_with("--") || rest.starts_with(';') || rest.starts_with("union ") {
            return Some("SQL after a quote");
        }
        let condition = rest.strip_prefix("or ").or_else(|| rest.strip_prefix("and "));
        if condition.is_some_and(|c| {
            c.contains(['=', '<', '>', '('])
                || c.contains(" like ")
                || c.contains("select")
                || is_odata(c)
        }) {
            return Some("condition after a quote");
        }
    }
    None
}

// ---- Masking ----

/// Short masked form that still lets two rows be told apart.
pub fn mask_record(record: &Record) -> String {
    let value = &record.value;
    match record.kind {
        RecordKind::IdNumber => "[id number]".into(),
        _ => match value.split_once('@') {
            Some((name, domain)) => {
                format!("{}***@{domain}", name.chars().take(1).collect::<String>())
            }
            None => mask_tail(value),
        },
    }
}

pub fn mask_tail(value: &str) -> String {
    let count = value.chars().count();
    let keep = (count / 3).min(4);
    format!("***{}", value.chars().skip(count - keep).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(header: &str, claims: &str) -> String {
        let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!("{}.{}.sig", e.encode(header), e.encode(claims))
    }

    fn call(method: &str, path: &str, query: &str, status: i64) -> Call {
        build_call(0, 0, method, path, query, status)
    }

    #[test]
    fn injection_is_found_but_names_with_apostrophes_are_not() {
        for bad in ["x' OR 1=1--", "a@b.c' or 'a'='a", "'; drop table t", "1 UNION/**/SELECT 1", "x') and (select 1)=1", "x' or name eq 'y", "x'\tand a ne 'b"] {
            assert!(injection_reason(bad).is_some(), "{bad}");
        }
        for good in ["O'Reilly", "D'Angelo and Sons", "Smiths' and Co", "the clients' or users", "union street", "a@b.com"] {
            assert!(injection_reason(good).is_none(), "{good}");
        }
    }

    #[test]
    fn odata_injection_is_told_apart_from_sql() {
        assert!(uses_odata(&call("GET", "/A/B", "?email=x'+or+contains(name,'a')+or+a+eq+'b", 200)));
        assert!(!uses_odata(&call("GET", "/A/B", "?email=x'+or+'1'='1", 200)));
        assert!(!uses_odata(&call("GET", "/A/B", "?q=a+eq+b", 200)));
    }

    #[test]
    fn double_encoded_attacks_are_decoded() {
        assert_eq!(call("GET", "/Api/File", "?p=%252e%252e%252fweb", 400).attack, Some("Path traversal"));
        assert_eq!(call("GET", "/.git/config", "", 404).attack, Some("Scanner path"));
        assert_eq!(call("GET", "/Api/Crm/Client", "?crmNo=12", 200).attack, None);
    }

    #[test]
    fn field_spellings_map_to_one_record() {
        let a = call("GET", "/A/Portfolio/Dashboard", "?crmNumber=ABC1", 200);
        let b = call("GET", "/A/Portfolio/Dashboard", "?crmno=abc1", 200);
        assert_eq!(a.records, b.records);
        assert!(call("GET", "/A/B", "?crmNo=null&userId=", 200).records.is_empty());
        assert!(call("GET", "/A/B", "?email=x'+or+1=1--", 200).records.is_empty());
    }

    #[test]
    fn token_claims_are_read_without_keeping_the_token() {
        let t = token(
            r#"{"alg":"none"}"#,
            r#"{"http://schemas.xmlsoap.org/ws/claims/nameidentifier":"U-1","http://x/claims/role":["Admin","Admin"]}"#,
        );
        let read = call("POST", "/A/Auth/TokenAuthenticate", &format!("?token={t}"), 200).token.unwrap();
        assert_eq!(read.user.as_deref(), Some("u-1"));
        assert_eq!(read.roles, vec!["Admin"]);
        assert!(read.unsigned);
        assert!(read_token("not-a-token").is_none());
    }

    #[test]
    fn user_is_read_from_the_error_text_of_the_same_request() {
        let line = |props: &str, message: &str| format!(
            "{{\"Timestamp\":\"2026-01-05T04:00:00Z\",\"Level\":\"Error\",\"MessageTemplate\":\"{message}\",\"Properties\":{{\"RequestId\":\"r1\"{props}}}}}"
        );
        let text = [
            line("", "<b>Path</b>: /A/B<br><b>User</b>: U-7<br><b>Host</b>: web"),
            line(",\"RequestMethod\":\"GET\",\"RequestPath\":\"/A/B\",\"StatusCode\":500", "HTTP"),
        ].join("\n");
        let entries = crate::parse::parse_ndjson(&text, std::path::Path::new("t.json"), 0).entries;
        assert_eq!(collect_calls(&entries)[0].user.as_deref(), Some("u-7"));
    }

    #[test]
    fn routes_are_classified_by_what_they_do() {
        let effect = |m: &str, p: &str| call(m, p, "", 200).effect;
        assert_eq!(effect("POST", "/A/Auth/TokenAuthenticate"), Effect::Login);
        assert_eq!(effect("POST", "/A/Auth/Account/Login"), Effect::Login);
        assert_eq!(effect("GET", "/A/Admin/LoginAnalysis"), Effect::Other);
        assert_eq!(effect("POST", "/A/Admin/AddUserRoles"), Effect::ChangeRole);
        assert_eq!(effect("POST", "/A/Auth/UpdateUserEmail"), Effect::ChangeEmail);
        assert_eq!(effect("POST", "/A/Admin/ResetPasswordTemp"), Effect::ChangePassword);
        assert_eq!(effect("POST", "/A/Admin/Edituser"), Effect::ChangeAccount);
        // Changes sent as GET still count as changes.
        assert_eq!(effect("GET", "/A/Admin/DelinkProfile"), Effect::ChangeAccount);
        assert_eq!(effect("POST", "/A/Admin/InsertUserActivity"), Effect::Other);
        assert_eq!(effect("GET", "/A/Auth/LinkedCrmAccounts"), Effect::ReadData);
        assert_eq!(effect("GET", "/A/Portfolio/IsShowPortfolioTab"), Effect::Other);
        assert_eq!(effect("GET", "/A/Admin/getWebsiteFaqByCategory"), Effect::Other);
    }

    #[test]
    fn masks_keep_rows_distinguishable() {
        let r = |kind, value: &str| Record { kind, value: value.into() };
        assert_eq!(mask_record(&r(RecordKind::Email, "jane@example.com")), "j***@example.com");
        assert_eq!(mask_record(&r(RecordKind::Client, "123456789")), "***789");
        assert_eq!(mask_record(&r(RecordKind::IdNumber, "8001015009087")), "[id number]");
        assert_eq!(mask_tail("ab"), "***");
    }
}
