//! The words Investigate looks for: attack text, and how an app names its fields and endpoints.
//! The defaults are listed here. Another app can add its own names or remove ones that do not fit.

use crate::evidence::RecordKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// The order is the order of [`LISTS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WordList {
    Sql,
    Command,
    Lookup,
    Traversal,
    Script,
    InternalHosts,
    ScannerPaths,
    ScannerTools,
    ClientFields,
    AccountFields,
    UserFields,
    DynamicsUserFields,
    EmailFields,
    IdNumberFields,
    DocumentFields,
    OtherFields,
    SecretFields,
    LinkFields,
    LoginFirst,
    LoginWords,
    LoginNames,
    NotLogin,
    OtpWords,
    OtpSend,
    OtpCheck,
    ChangeVerbs,
    ChangePrefixes,
    NotChange,
    RoleWords,
    PasswordWords,
    EmailWords,
    AccountWords,
    DataWords,
    NotData,
    EventOk,
    EventFailed,
    EventDenied,
    EventChallenge,
}

pub struct ListInfo {
    pub list: WordList,
    pub group: &'static str,
    pub name: &'static str,
    pub about: &'static str,
    pub defaults: &'static [&'static str],
}

const TEXT: &str = "Attack text";
const FIELDS: &str = "Field names in URLs and request bodies";
const ENDPOINTS: &str = "Words in endpoint names";
const EVENTS: &str = "Blackbox security events";

const fn list(
    list: WordList,
    group: &'static str,
    name: &'static str,
    about: &'static str,
    defaults: &'static [&'static str],
) -> ListInfo {
    ListInfo {
        list,
        group,
        name,
        about,
        defaults,
    }
}

pub const LISTS: &[ListInfo] = &[
    list(
        WordList::Sql,
        TEXT,
        "SQL text",
        "Text that is always query injection. Injection after a quote is found without this list.",
        &[
            "union select",
            "union all select",
            "waitfor delay",
            "information_schema",
            "xp_cmdshell",
            "sysobjects",
            "pg_sleep(",
            "benchmark(",
            "or 1=1",
            "or '1'='1",
        ],
    ),
    list(
        WordList::Command,
        TEXT,
        "System commands",
        "Only counts directly after a separator such as ; | or &.",
        &[
            "whoami",
            "cat /",
            "ls -",
            "ls /",
            "id;",
            "uname -",
            "wget http",
            "wget -",
            "curl http",
            "curl -",
            "nslookup",
            "ping -",
            "nc -",
            "bash -",
            "sh -",
            "/bin/",
            "powershell -",
            "powershell.exe",
            "cmd.exe",
            "cmd /c",
            "certutil -",
            "ipconfig",
            "ifconfig",
            "net user",
        ],
    ),
    list(
        WordList::Lookup,
        TEXT,
        "Log4Shell text",
        "Lookups that a logger could run.",
        &["${jndi:", "${${", "${lower:", "${upper:", "${env:"],
    ),
    list(
        WordList::Traversal,
        TEXT,
        "Path traversal text",
        "Ways to reach files outside the site.",
        &["../", "..\\", "/etc/passwd", "win.ini"],
    ),
    list(
        WordList::Script,
        TEXT,
        "Script text",
        "Script that a browser could run.",
        &["<script", "javascript:", "onerror="],
    ),
    list(
        WordList::InternalHosts,
        TEXT,
        "Internal addresses",
        "Hosts only the server can reach. Private IP addresses and localhost are found without this list.",
        &[
            "169.254.169.254",
            "metadata.google.internal",
            "100.100.100.200",
        ],
    ),
    list(
        WordList::ScannerPaths,
        TEXT,
        "Scanner paths",
        "A part of the path that starts with one of these. Remove the ones your app really has.",
        &[
            ".env",
            ".git",
            ".aws",
            ".svn",
            "wp-",
            "phpmyadmin",
            "actuator",
            "web.config",
            "xmlrpc.php",
            "cgi-bin",
        ],
    ),
    list(
        WordList::ScannerTools,
        TEXT,
        "Attack tools",
        "Names in the user agent.",
        &[
            "sqlmap",
            "nikto",
            "nuclei",
            "nmap",
            "masscan",
            "zgrab",
            "gobuster",
            "dirbuster",
            "dirsearch",
            "feroxbuster",
            "ffuf",
            "wfuzz",
            "wpscan",
            "acunetix",
            "netsparker",
            "nessus",
            "openvas",
            "zaproxy",
            "burpsuite",
            "arachni",
            "havij",
            "jaeles",
        ],
    ),
    list(
        WordList::ClientFields,
        FIELDS,
        "Client",
        "Fields that hold a client or customer number.",
        &["crmnumber", "crmno", "crm", "clientid", "clientnumber"],
    ),
    list(
        WordList::AccountFields,
        FIELDS,
        "Account",
        "Fields that hold an account number.",
        &["account", "accountnumber", "accountno", "externalaccount"],
    ),
    list(
        WordList::UserFields,
        FIELDS,
        "User",
        "Fields that hold a user ID.",
        &["userid", "aspnetuserid", "aspuserid", "systemuserid"],
    ),
    list(
        WordList::DynamicsUserFields,
        FIELDS,
        "Dynamics user",
        "Fields that hold a Dynamics user or contact ID.",
        &["dynamicsuserid", "dynamicuserid", "contactid"],
    ),
    list(
        WordList::EmailFields,
        FIELDS,
        "Email or username",
        "Fields that hold an email address or username.",
        &["email", "emailaddress", "username"],
    ),
    list(
        WordList::IdNumberFields,
        FIELDS,
        "ID number",
        "Fields that hold an identity or passport number. These are always fully masked.",
        &["identitynumber", "idnumber", "passportnumber"],
    ),
    list(
        WordList::DocumentFields,
        FIELDS,
        "Document",
        "Fields that hold a document ID.",
        &["docid", "documentid"],
    ),
    list(
        WordList::OtherFields,
        FIELDS,
        "Other record",
        "IDs of anything else worth protecting in your app, such as orderid or policynumber.",
        &[],
    ),
    list(
        WordList::SecretFields,
        FIELDS,
        "Fields never to read",
        "Body fields whose name contains one of these are skipped. Passwords, tokens and OTPs always are.",
        &[],
    ),
    list(
        WordList::LinkFields,
        FIELDS,
        "Links for the browser",
        "The browser opens these, not the server, so an internal address is normal here.",
        &[
            "return", "redirect", "callback", "refer", "origin", "logout",
        ],
    ),
    list(
        WordList::LoginFirst,
        ENDPOINTS,
        "Login: first word",
        "The endpoint is a login when its name starts with this word, such as LoginUser.",
        &["login", "signin"],
    ),
    list(
        WordList::LoginWords,
        ENDPOINTS,
        "Login: any word",
        "The endpoint is a login when a word in its name starts with this, such as TokenAuthenticate.",
        &["authenticate"],
    ),
    list(
        WordList::LoginNames,
        ENDPOINTS,
        "Login: whole name",
        "The endpoint is a login when this is its whole name, such as /connect/token.",
        &["token"],
    ),
    list(
        WordList::NotLogin,
        ENDPOINTS,
        "Not a login",
        "Names with this word only report on logins, such as LoginAnalysis.",
        &["analysis"],
    ),
    list(
        WordList::OtpWords,
        ENDPOINTS,
        "OTP",
        "Names that contain this are about one-time PINs.",
        &["otp"],
    ),
    list(
        WordList::OtpSend,
        ENDPOINTS,
        "OTP: sends one",
        "Together with an OTP word, the endpoint sends a PIN.",
        &["send", "request", "generate"],
    ),
    list(
        WordList::OtpCheck,
        ENDPOINTS,
        "OTP: checks one",
        "Together with an OTP word, the endpoint checks a PIN.",
        &["verify", "validate", "confirm", "check"],
    ),
    list(
        WordList::ChangeVerbs,
        ENDPOINTS,
        "Change: first word",
        "The endpoint changes something when its name starts with this word. PUT, PATCH and DELETE always do.",
        &[
            "add",
            "update",
            "edit",
            "delete",
            "remove",
            "insert",
            "reset",
            "activate",
            "deactivate",
            "link",
            "delink",
            "unlink",
            "create",
            "set",
            "change",
            "upload",
            "save",
            "assign",
            "revoke",
            "approve",
            "register",
            "import",
            "enable",
            "disable",
            "forgot",
            "resend",
        ],
    ),
    list(
        WordList::ChangePrefixes,
        ENDPOINTS,
        "Change: first letters",
        "The same, for names without a capital for the next word, such as Edituser.",
        &[
            "edit", "delete", "update", "insert", "remove", "reset", "delink",
        ],
    ),
    list(
        WordList::NotChange,
        ENDPOINTS,
        "Not a change",
        "Writing one of these is not a change anyone needs to undo.",
        &["activity", "log"],
    ),
    list(
        WordList::RoleWords,
        ENDPOINTS,
        "Roles",
        "A change to one of these counts for Roles changed.",
        &["role", "permission"],
    ),
    list(
        WordList::PasswordWords,
        ENDPOINTS,
        "Passwords",
        "A change to one of these counts for Password reset.",
        &["password", "otp", "pin"],
    ),
    list(
        WordList::EmailWords,
        ENDPOINTS,
        "Email and phone",
        "A change to one of these counts for Email or phone changed.",
        &["email", "mobile", "phone"],
    ),
    list(
        WordList::AccountWords,
        ENDPOINTS,
        "Users and accounts",
        "A change to one of these counts for User or account changed.",
        &["user", "profile", "client", "account"],
    ),
    list(
        WordList::DataWords,
        ENDPOINTS,
        "Personal data",
        "Endpoints or controllers with this exact word return personal or client data.",
        &[
            "client",
            "clients",
            "account",
            "accounts",
            "crm",
            "crms",
            "portfolio",
            "portfolios",
            "dashboard",
            "document",
            "documents",
            "bank",
            "banking",
            "user",
            "users",
            "identity",
            "idor",
            "passport",
            "statement",
            "statements",
            "transaction",
            "transactions",
            "holdings",
            "contact",
            "contacts",
            "individual",
            "profile",
            "subscription",
            "balance",
            "email",
            "username",
        ],
    ),
    list(
        WordList::NotData,
        ENDPOINTS,
        "Not personal data",
        "Endpoints with this exact word hold no personal data, whatever else they are called.",
        &[
            "faq",
            "lookup",
            "notification",
            "notifications",
            "tab",
            "category",
        ],
    ),
    list(
        WordList::EventOk,
        EVENTS,
        "Worked",
        "Last part of the event type, such as success in authentication.success. These are ignored.",
        &["success", "succeeded", "permit", "permitted", "granted"],
    ),
    list(
        WordList::EventFailed,
        EVENTS,
        "Sign-in refused",
        "Last part of the event type for a refused login or token.",
        &["failed", "failure"],
    ),
    list(
        WordList::EventDenied,
        EVENTS,
        "Access denied",
        "Last part of the event type for someone who is signed in but not allowed.",
        &["forbid", "forbidden", "denied", "deny"],
    ),
    list(
        WordList::EventChallenge,
        EVENTS,
        "Asked to sign in",
        "Last part of the event type for a request without a sign-in.",
        &["challenge"],
    ),
];

/// One letter would match almost everything.
const MIN_LETTERS: usize = 2;
const MAX_LETTERS: usize = 200;

/// Words as they are compared: lowercase, without spaces around them, each one once.
pub fn clean_words<'a>(words: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for word in words {
        let word = word.trim().to_lowercase();
        if (MIN_LETTERS..=MAX_LETTERS).contains(&word.chars().count()) && !out.contains(&word) {
            out.push(word);
        }
    }
    out
}

/// Difference from the defaults, so words added to the defaults later still arrive.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
struct Edit {
    added: Vec<String>,
    removed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WordEdits(BTreeMap<WordList, Edit>);

impl WordList {
    pub fn info(self) -> &'static ListInfo {
        &LISTS[self as usize]
    }

    /// The record a field list stands for.
    fn record(self) -> Option<RecordKind> {
        Some(match self {
            Self::ClientFields => RecordKind::Client,
            Self::AccountFields => RecordKind::Account,
            Self::UserFields => RecordKind::User,
            Self::DynamicsUserFields => RecordKind::DynamicsUser,
            Self::EmailFields => RecordKind::Email,
            Self::IdNumberFields => RecordKind::IdNumber,
            Self::DocumentFields => RecordKind::Document,
            Self::OtherFields => RecordKind::Other,
            _ => return None,
        })
    }
}

impl WordEdits {
    pub fn get(&self, list: WordList) -> Vec<String> {
        let defaults = list.info().defaults.iter().map(|w| w.to_string());
        let Some(edit) = self.0.get(&list) else {
            return defaults.collect();
        };
        let mut out: Vec<String> = defaults.filter(|w| !edit.removed.contains(w)).collect();
        for word in &edit.added {
            if !out.contains(word) {
                out.push(word.clone());
            }
        }
        out
    }

    pub fn set<'a>(&mut self, list: WordList, words: impl IntoIterator<Item = &'a str>) {
        let words = clean_words(words);
        let defaults = list.info().defaults;
        let edit = Edit {
            removed: defaults
                .iter()
                .filter(|d| !words.iter().any(|w| w == *d))
                .map(|d| d.to_string())
                .collect(),
            added: words
                .into_iter()
                .filter(|w| !defaults.contains(&w.as_str()))
                .collect(),
        };
        if edit == Edit::default() {
            self.0.remove(&list);
        } else {
            self.0.insert(list, edit);
        }
    }

    pub fn reset(&mut self, list: WordList) {
        self.0.remove(&list);
    }

    pub fn is_changed(&self, list: WordList) -> bool {
        self.0.contains_key(&list)
    }

    /// Names of the changed lists.
    pub fn changed(&self) -> Vec<&'static str> {
        self.0.keys().map(|l| l.info().name).collect()
    }

    /// The same edits, whatever was written in the file by hand.
    pub fn cleaned(&self) -> Self {
        let mut out = Self::default();
        for list in self.0.keys() {
            out.set(*list, self.get(*list).iter().map(String::as_str));
        }
        out
    }
}

/// All lists, prepared for checking many calls.
#[derive(Debug, Clone)]
pub struct Words {
    lists: Vec<Vec<String>>,
    fields: HashMap<String, RecordKind>,
}

impl Default for Words {
    fn default() -> Self {
        Self::new(&WordEdits::default())
    }
}

impl Words {
    pub fn new(edits: &WordEdits) -> Self {
        let mut fields = HashMap::new();
        for info in LISTS {
            if let Some(kind) = info.list.record() {
                for word in edits.get(info.list) {
                    fields.entry(word).or_insert(kind);
                }
            }
        }
        Self {
            lists: LISTS.iter().map(|i| edits.get(i.list)).collect(),
            fields,
        }
    }

    pub fn get(&self, list: WordList) -> &[String] {
        &self.lists[list as usize]
    }

    /// True when the whole text is in the list.
    pub fn is(&self, list: WordList, text: &str) -> bool {
        self.get(list).iter().any(|w| w == text)
    }

    /// True when the text contains a word of the list.
    pub fn within(&self, list: WordList, text: &str) -> bool {
        self.get(list).iter().any(|w| text.contains(w.as_str()))
    }

    /// True when the text starts with a word of the list.
    pub fn starts(&self, list: WordList, text: &str) -> bool {
        self.get(list).iter().any(|w| text.starts_with(w.as_str()))
    }

    pub fn record_kind(&self, field: &str) -> Option<RecordKind> {
        self.fields.get(&field.to_ascii_lowercase()).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_in_order_and_the_defaults_are_clean() {
        for (n, info) in LISTS.iter().enumerate() {
            assert_eq!(info.list as usize, n, "{}", info.name);
            assert_eq!(
                clean_words(info.defaults.iter().copied()),
                info.defaults,
                "{}",
                info.name
            );
        }
        assert_eq!(WordList::EventChallenge as usize + 1, LISTS.len());
    }

    #[test]
    fn edits_keep_only_the_difference() {
        let mut edits = WordEdits::default();
        edits.set(WordList::LoginFirst, ["login", " SSO ", "sso", "", "x"]);
        assert_eq!(edits.get(WordList::LoginFirst), vec!["login", "sso"]);
        let text = serde_json::to_string(&edits).unwrap();
        assert_eq!(
            text,
            r#"{"login_first":{"added":["sso"],"removed":["signin"]}}"#
        );
        assert_eq!(serde_json::from_str::<WordEdits>(&text).unwrap(), edits);
        assert_eq!(edits.cleaned(), edits);
        edits.set(WordList::LoginFirst, ["signin", "login"]);
        assert_eq!(edits, WordEdits::default());
    }
}
