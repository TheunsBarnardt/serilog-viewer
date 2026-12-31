//! What each attack rule protects against: the risk, how to prevent it and what to check when it
//! is found. The viewer only reads logs, so preventing is done in the app or its firewall.

use crate::attack_rules::{OwnRule, Rule, RuleId};
use crate::investigate::{outcomes, routes, Incident, Investigation, Severity};
use crate::sequence::{Step, What};
use std::collections::BTreeSet;

pub struct Advice {
    /// What the attacker can reach.
    pub risk: &'static str,
    /// What to change in the app or firewall, most useful first.
    pub prevent: &'static [&'static str],
    /// What to look at when the rule finds something.
    pub check: &'static str,
}

/// A match, so a new rule cannot be added without advice.
pub fn advice(rule: Rule) -> Advice {
    match rule {
        Rule::Injection => Advice {
            risk: "The attacker can read, change or delete data in the database, also data of other clients.",
            prevent: &[
                "Use parameters in every query. Never put a value from the request into SQL or OData text.",
                "Check the type, length and format of every field, and answer 400 when it is wrong.",
                "Give the database user of the app only the rights it needs.",
            ],
            check: "If a call returned 200, find out what that endpoint returns and treat that data as seen by the attacker.",
        },
        Rule::Command => Advice {
            risk: "The attacker can run programs on the server and take it over.",
            prevent: &[
                "Do not start system commands with values from a request. Use a library for the task.",
                "If a command is needed, pass each value as a separate argument and only accept values from a fixed list.",
                "Run the app under an account with few rights.",
            ],
            check: "If a call returned 200, check the server for new files, processes and accounts from that moment on.",
        },
        Rule::InternalUrl => Advice {
            risk: "The server opens addresses for the attacker, such as internal systems or the cloud address that hands out keys.",
            prevent: &[
                "Only let the server open addresses from a fixed list.",
                "Refuse internal IP addresses, also after a redirect and after looking up the name.",
                "Block outgoing traffic the server does not need in the firewall.",
            ],
            check: "If a call returned 200, check what the server opened and replace any keys it could have returned.",
        },
        Rule::Lookup => Advice {
            risk: "An old Log4j version runs code from the attacker as soon as it logs this text.",
            prevent: &[
                "Update Log4j to 2.17.1 or later in every Java system that gets this data, also search and log servers.",
                "Block outgoing LDAP and RMI traffic from servers.",
                "Turn on the Log4Shell rule in the web firewall.",
            ],
            check: "A .NET app is not affected itself. Check the Java systems behind it for outgoing connections at that time.",
        },
        Rule::Traversal => Advice {
            risk: "The attacker can read files outside the site, such as settings with passwords and keys.",
            prevent: &[
                "Do not build file paths from request values. Look the file up by an ID.",
                "Work out the full path and refuse it when it is outside the allowed folder.",
                "Give the app account read access to only the folders it needs.",
            ],
            check: "If a call returned 200, check whether a file was sent. If it held passwords or keys, replace them.",
        },
        Rule::Script => Advice {
            risk: "The script can run in the browser of another user or an admin and act with their login.",
            prevent: &[
                "Encode every value when it is shown on a page. Most frameworks do this unless it is turned off.",
                "Clean HTML that users may enter with a tested library.",
                "Set a Content-Security-Policy that blocks inline scripts, and make login cookies HttpOnly.",
            ],
            check: "If a call returned 200, look for the text in the saved data and remove it before someone opens that page.",
        },
        Rule::ScannerPath => Advice {
            risk: "Someone is looking for forgotten files and admin pages. A .env or .git file can give away passwords and code.",
            prevent: &[
                "Publish only the files the site needs, without .env, .git, backups and test pages.",
                "Answer 404 for unknown paths, not the start page with a 200.",
                "Block these paths in the web firewall and limit how fast one address can call.",
            ],
            check: "Open the paths that returned 200 yourself. Often it is just the start page.",
        },
        Rule::AttackTool => Advice {
            risk: "Someone tests the app for weak spots automatically. What the tool finds is used later.",
            prevent: &[
                "Block known attack tools in the web firewall. This only stops the simple ones, because the name is easy to change.",
                "Limit how fast one address can call.",
                "Test the app yourself with the same tools and fix what they find.",
            ],
            check: "Ask if a security test was planned. If not, look at what else this source did, and which calls returned 200.",
        },
        Rule::FailedAuth => Advice {
            risk: "The attacker guesses passwords, or tries passwords stolen from other sites, until an account opens.",
            prevent: &[
                "Limit login attempts per account and per address, and make each next attempt wait longer.",
                "Ask for a second step at login, such as an OTP or an authenticator app.",
                "Give the same answer for a wrong user name and a wrong password.",
                "Refuse passwords that are known to be stolen.",
            ],
            check: "See if a login from the same source worked afterwards. If so, end the sessions of that user and reset the password.",
        },
        Rule::SlowLogin => Advice {
            risk: "Guessing slowly stays below a limit per minute, so an account can be opened without anyone noticing.",
            prevent: &[
                "Count failed logins per account over a whole day as well, not only per minute.",
                "Ask for a second step at login.",
                "Tell users by email about failed logins and logins from a new device.",
            ],
            check: "See which accounts were tried and whether one of them logged in later from an address it never used before.",
        },
        Rule::OtpSend => Advice {
            risk: "Every OTP by SMS costs money, and the user can get so many that they give one away.",
            prevent: &[
                "Limit OTP requests per account, per phone number and per address.",
                "Make the user wait before asking for the next one.",
                "Set a maximum per day for the whole app, with an alert.",
            ],
            check: "Check the SMS costs of that day, and warn the user if it was about one account.",
        },
        Rule::OtpCheck => Advice {
            risk: "A short code can be guessed when there is no limit. That opens the account without the phone.",
            prevent: &[
                "Cancel the OTP after 3 to 5 wrong tries.",
                "Let an OTP work once and for a few minutes only.",
                "Count wrong tries per account, so that changing the address does not help.",
            ],
            check: "See if an OTP was accepted after the wrong ones. If so, end the sessions of that user and ask if it was them.",
        },
        Rule::SignInRefused => Advice {
            risk: "Many refused sign-ins can mean someone tries passwords or tokens they should not have.",
            prevent: &[
                "Limit sign-in attempts per account and per address.",
                "Ask for a second step at login.",
                "Keep tokens valid for a short time.",
            ],
            check: "See if a sign-in from the same source worked afterwards. An app with an old password can also cause this.",
        },
        Rule::UnsignedToken => Advice {
            risk: "If the API accepts this token, anyone can sign in as any user or as an admin, without a password.",
            prevent: &[
                "Check the signature, issuer, audience and expiry of every token before using anything in it.",
                "Accept only the algorithm you sign with, and refuse a token with alg none.",
                "Take the role from your own database, not from a token that is not checked yet.",
                "Answer 401 for a wrong token, not 500.",
            ],
            check: "See if a call with this token returned 200. If not, the attempt failed. If so, fix the check first and then look at everything done with it.",
        },
        Rule::SharedToken => Advice {
            risk: "A stolen token works like a login. Whoever has it is that user until it expires.",
            prevent: &[
                "Keep access tokens valid for minutes, and replace the refresh token every time it is used.",
                "Send tokens in a header or an HttpOnly cookie, never in the URL, because URLs end up in logs.",
                "End the session when a refresh token is used twice.",
            ],
            check: "A phone that moves from Wi-Fi to mobile data does this too. Addresses in different countries are a stronger sign.",
        },
        Rule::ManyUsers => Advice {
            risk: "One person may be using several accounts that were taken over.",
            prevent: &[
                "Ask for a second step when an account signs in from a new device.",
                "Limit how many accounts can sign in from one address in a short time.",
                "Give users a way to see and end their sessions.",
            ],
            check: "Find out if the address is an office or a partner. If not, contact the users and end their sessions.",
        },
        Rule::Burst => Advice {
            risk: "Someone tries many calls to find one that is not protected.",
            prevent: &[
                "Require a sign-in for every endpoint by default, and open only the ones that must be public.",
                "Limit how fast one address can call, and block it for a while after many refusals.",
                "Test the rights of every endpoint with a user who should not have access.",
            ],
            check: "Look at the calls from this source that did return 200. An app with an expired login can also cause this.",
        },
        Rule::Allowed => Advice {
            risk: "The attacker may have found a password or a way around a check.",
            prevent: &[
                "Lock the login for a while after several failures, also when the next password is right.",
                "Ask for a second step at login.",
                "Check rights on the server for every call, not only in the screen.",
            ],
            check: "Look at everything this source did after the first call that worked. A user who mistyped a password does this too.",
        },
        Rule::Walk => Advice {
            risk: "By trying ID after ID, the attacker can read the data of all clients.",
            prevent: &[
                "Check for every record that it belongs to the signed-in user. A sign-in alone is not enough.",
                "Use long random IDs instead of numbers that count up.",
                "Limit how many different records one user can open in a short time.",
            ],
            check: "Treat every record that returned 200 as seen. What was affected lists them.",
        },
        Rule::AccessDenied => Advice {
            risk: "A signed-in user tries functions or data that are not theirs.",
            prevent: &[
                "Keep checking rights on the server for every call, as happened here.",
                "Hide functions a user may not use, so that this event stays rare.",
                "Send an alert when one user is refused several times.",
            ],
            check: "Ask the user, or check if their role is missing a right they need. If neither fits, end their session.",
        },
        Rule::NoSignIn => Advice {
            risk: "Someone may be looking for endpoints that answer without a sign-in.",
            prevent: &[
                "Require a sign-in for every endpoint by default.",
                "Limit how fast one address can call without a sign-in.",
            ],
            check: "Check that none of these calls returned data. Expired sessions are the usual cause.",
        },
        Rule::OtherSecurity => Advice {
            risk: "Not known. The app reported a security event the viewer has no meaning for.",
            prevent: &[
                "Find the event in the code of the app and decide if it matters.",
                "Add its ending to the right word list under Words and names, or add a security risk for it.",
            ],
            check: "Open the event and read what the app wrote.",
        },
        Rule::RoleChange => Advice {
            risk: "With a higher role, an attacker keeps access and can do everything that role can.",
            prevent: &[
                "Let only admins change roles, and check that on the server.",
                "Ask for a second step, or a second admin, for every role change.",
                "Log who changed whose role, and send an alert each time.",
            ],
            check: "Answer Is this OK? under Role changes. If it is not, undo the role and end the sessions of both users.",
        },
        Rule::EmailChange => Advice {
            risk: "Whoever owns the email address or phone number can reset the password and take over the account.",
            prevent: &[
                "Ask for the password or an OTP before the change.",
                "Send a message to the old address or number, with a way to undo it.",
                "Wait a while before the new address can be used to reset a password.",
            ],
            check: "Ask the user if they made the change. If not, put the old value back and end their sessions.",
        },
        Rule::PasswordReset => Advice {
            risk: "The attacker locks the user out and takes over the account.",
            prevent: &[
                "Use reset links that work once and for a short time only.",
                "End all other sessions when the password changes.",
                "Tell the user about every change by email or SMS.",
            ],
            check: "Ask the user if they did it. Many resets from one source are more serious than one.",
        },
        Rule::AccountChange => Advice {
            risk: "Changed bank, contact or profile details can be used for fraud.",
            prevent: &[
                "Check that the record belongs to the signed-in user before saving.",
                "Accept only the fields a user may change, and ignore the rest.",
                "Ask for a second step for bank and contact details, and keep the old values.",
            ],
            check: "Compare the new details with the old ones and ask the client before money is paid out.",
        },
        Rule::AdminWork => Advice {
            risk: "Someone who is not an admin uses admin functions. Either a check is missing or an account was taken over.",
            prevent: &[
                "Check the admin role on the server for every admin endpoint, not only in the menu.",
                "Ask admins for a second step at login.",
                "Keep admin endpoints off the internet if they are only used inside the company.",
            ],
            check: "If this user is an admin, add them to Known admins. If not, undo the change and find out why it was allowed.",
        },
    }
}

/// An attack the user can add as an own rule without starting from nothing.
pub struct Starter {
    pub name: &'static str,
    pub about: &'static str,
    risk: &'static str,
    prevent: &'static str,
    points: u32,
    /// Number of calls and minutes.
    calls: (u32, u32),
    methods: &'static [&'static str],
    paths: &'static [&'static str],
    statuses: &'static [&'static str],
    text: &'static [&'static str],
    /// Steps, with how many are needed and within how many minutes.
    sequence: &'static [(What, u32, u32)],
}

const TEXT_ONLY: Starter = Starter {
    name: "",
    about: "",
    risk: "",
    prevent: "",
    points: 40,
    calls: (1, 60),
    methods: &[],
    paths: &[],
    statuses: &[],
    text: &[],
    sequence: &[],
};

/// The first one is on by default.
pub const STARTERS: &[Starter] = &[
    Starter {
        name: "Break-in after failed logins",
        about: "Many failed logins for one user, then a login that works, then someone opens or edits details.",
        risk: "Someone guessed the password or OTP and is now using the account. They can see the client's data or change it.",
        prevent: "Lock the account for a while after several failed logins, also when the next password is right.\nAsk for a second step at login, and again before details are changed.\nTell the user by email or SMS about a login after failed tries.\nEnd all sessions of this user and reset the password when it was not them.",
        points: 60,
        sequence: &[
            (What::FailedLogin, 20, 60),
            (What::LoggedIn, 1, 30),
            (What::ViewedOrEdited, 1, 30),
        ],
        ..TEXT_ONLY
    },
    Starter {
        name: "Takeover after a password reset",
        about: "A password is changed, and soon after also the email address or phone number.",
        risk: "Someone who got into the account locks the real user out.",
        prevent: "Ask for an OTP on the old phone number before the email or phone can change.\nWait a day after a password reset before contact details can change.\nSend a message to the old address with a way to undo the change.",
        sequence: &[(What::PasswordChanged, 1, 60), (What::EmailChanged, 1, 60)],
        ..TEXT_ONLY
    },
    Starter {
        name: "NoSQL injection",
        about: "Operators such as $ne in a field, to change a MongoDB query.",
        risk: "The attacker can sign in without a password or read data of other users.",
        prevent: "Accept only plain text and numbers in fields, never an object.\nRefuse field names that start with $.\nBuild queries with the typed functions of the database driver.",
        text: &["\"$ne\":", "\"$gt\":", "\"$regex\":", "\"$where\":", "[$ne]", "[$gt]", "[$regex]", "[$where]"],
        ..TEXT_ONLY
    },
    Starter {
        name: "Extra fields to gain rights",
        about: "A request with a field the screen does not send, such as isAdmin.",
        risk: "If the API saves every field it gets, a user can make themselves admin.",
        prevent: "Accept only the fields a user may change.\nSet roles and rights on the server, never from the request.\nCheck the role of the user before saving.",
        methods: &["POST", "PUT", "PATCH"],
        text: &["isadmin=true", "isadmin=1", "is_admin=true", "is_admin=1", "role=admin", "roles=admin"],
        ..TEXT_ONLY
    },
    Starter {
        name: "XML external entity",
        about: "XML that makes the server open a file or an address.",
        risk: "The attacker can read files on the server or reach internal systems.",
        prevent: "Turn off DTDs and external entities in the XML reader.\nAccept JSON only, if XML is not needed.",
        text: &["<!entity", "file:///"],
        ..TEXT_ONLY
    },
    Starter {
        name: "Template injection",
        about: "Text that a page or email template would run as code.",
        risk: "The attacker can run code on the server.",
        prevent: "Never use text from a user as a template, only as a value in one.\nUse a template engine that cannot run code.",
        text: &["{{7*7}}", "${7*7}", "#{7*7}", "<%=", "__class__"],
        ..TEXT_ONLY
    },
    Starter {
        name: "Prototype pollution",
        about: "Field names that change how JavaScript objects work.",
        risk: "The attacker can get around checks or stop a Node.js server.",
        prevent: "Refuse the names __proto__, constructor and prototype.\nUpdate the libraries that merge objects.",
        text: &["__proto__", "constructor.prototype", "constructor[prototype]"],
        ..TEXT_ONLY
    },
    Starter {
        name: "GraphQL schema request",
        about: "Asks a GraphQL API for all its types and fields.",
        risk: "The attacker gets a full map of the API, also of the parts that are not public.",
        prevent: "Turn off introspection in production.\nCheck rights for every field, not only for the endpoint.",
        points: 25,
        text: &["__schema", "introspectionquery"],
        ..TEXT_ONLY
    },
    Starter {
        name: "Dangerous file upload",
        about: "A file name that a server could run as a program.",
        risk: "If the file can be opened through the site, the attacker controls the server.",
        prevent: "Accept only the file types you need, and check the content as well as the name.\nSave uploads outside the site, under a new name.\nScan every upload for viruses.",
        methods: &["POST", "PUT"],
        text: &[".php", ".phtml", ".jsp", ".exe"],
        ..TEXT_ONLY
    },
    Starter {
        name: "Large data export",
        about: "One source downloads or exports many times.",
        risk: "Client data leaves the company in bulk.",
        prevent: "Limit the number of exports per user per day.\nLet only the roles that need it export data.\nSend an alert for a large export.",
        calls: (10, 60),
        paths: &["*/Export*", "*/Download*"],
        statuses: &["2xx"],
        ..TEXT_ONLY
    },
    Starter {
        name: "Flood of calls to one endpoint",
        about: "Very many calls in a short time. Fill in the path to watch.",
        risk: "The app gets slow or stops for everyone, or its data is copied by a script.",
        prevent: "Limit the number of calls per address and per user.\nTurn on DDoS and bot protection in the web firewall.\nCache answers that are the same for everyone.",
        calls: (300, 5),
        ..TEXT_ONLY
    },
    Starter {
        name: "Forced server errors",
        about: "One source causes many server errors.",
        risk: "The attacker looks for input the app cannot handle, which can be a way in or can stop the app.",
        prevent: "Check input before using it, and answer 400 when it is wrong.\nDo not show error details to the caller.\nFix the errors that this source found.",
        points: 25,
        calls: (20, 10),
        statuses: &["5xx"],
        ..TEXT_ONLY
    },
];

impl Starter {
    pub fn rule(&self) -> OwnRule {
        let list = |words: &[&str]| words.iter().map(|w| w.to_string()).collect();
        OwnRule {
            name: self.name.into(),
            about: self.about.into(),
            risk: self.risk.into(),
            prevent: self.prevent.into(),
            points: self.points,
            at_least: self.calls.0,
            window: self.calls.1,
            methods: list(self.methods),
            paths: list(self.paths),
            statuses: list(self.statuses),
            text: list(self.text),
            sequence: self
                .sequence
                .iter()
                .map(|&(what, at_least, within)| Step {
                    what,
                    at_least,
                    within,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }
}

/// One thing to fix, for all findings of the same rule.
#[derive(Debug, Clone, PartialEq)]
pub struct Fix {
    pub rule: RuleId,
    pub title: String,
    pub severity: Severity,
    /// True when at least one of the calls got a 2xx answer.
    pub succeeded: bool,
    /// Where it happened and how the app answered.
    pub place: String,
    /// Empty when the user did not describe an own rule.
    pub risk: String,
    pub prevent: Vec<String>,
    pub check: String,
}

/// What to fix, most serious first. Only what is part of the incident.
pub fn to_fix(inv: &Investigation, incident: &Incident) -> Vec<Fix> {
    let mut rules: Vec<RuleId> = Vec::new();
    for f in &incident.findings {
        if !rules.contains(&f.rule) {
            rules.push(f.rule);
        }
    }
    let mut out: Vec<Fix> = rules
        .into_iter()
        .filter_map(|rule| {
            let found = || incident.findings.iter().filter(|f| f.rule == rule);
            let calls: Vec<usize> = found()
                .flat_map(|f| f.calls.iter().copied())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let (title, risk, prevent, check) = match rule {
                RuleId::BuiltIn(r) => {
                    let a = advice(r);
                    (
                        r.info().name.to_string(),
                        a.risk.to_string(),
                        a.prevent.iter().map(|s| s.to_string()).collect(),
                        a.check.to_string(),
                    )
                }
                RuleId::Own(id) => {
                    let own = inv.rules.own.iter().find(|o| o.id == id)?;
                    (
                        own.title().to_string(),
                        own.risk.split_whitespace().collect::<Vec<_>>().join(" "),
                        own.steps(),
                        String::new(),
                    )
                }
            };
            Some(Fix {
                rule,
                title,
                severity: found().map(|f| f.severity).max()?,
                succeeded: calls.iter().any(|&i| inv.calls[i].ok()),
                place: format!(
                    "{}. {}",
                    routes(&inv.calls, &calls),
                    outcomes(&inv.calls, &calls)
                ),
                risk,
                prevent,
                check,
            })
        })
        .collect();
    out.sort_by_key(|f| std::cmp::Reverse((f.severity, f.succeeded)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attack_rules::{AttackRules, RULES};
    use crate::investigate::analyze_with;
    use crate::marks::Marks;
    use crate::parse::parse_ndjson;
    use std::path::Path;

    fn log(lines: &[(&str, &str, i64, serde_json::Value)]) -> Vec<crate::model::LogEntry> {
        let text: Vec<String> = lines
            .iter()
            .enumerate()
            .map(|(n, (method, path, status, body))| {
                serde_json::json!({
                    "Timestamp": format!("2026-01-05T10:00:{n:02}Z"),
                    "Level": "Information",
                    "MessageTemplate": "HTTP",
                    "Properties": {
                        "RequestMethod": method, "RequestPath": path, "StatusCode": status,
                        "ClientIp": "203.0.113.5", "CorrelationId": format!("c{n}"),
                        "Collection": "api_requests", "RequestBody": body.as_str().map_or_else(|| body.to_string(), str::to_string),
                    }
                })
                .to_string()
            })
            .collect();
        parse_ndjson(&text.join("\n"), Path::new("api.json"), 0).entries
    }

    #[test]
    fn every_rule_says_what_the_risk_is_and_how_to_prevent_it() {
        for info in RULES {
            let a = advice(info.rule);
            for text in a.prevent.iter().chain([&a.risk, &a.check]) {
                assert!(
                    text.len() > 20 && text.ends_with(['.', '?']),
                    "{}: {text}",
                    info.name
                );
            }
            assert!(a.prevent.len() >= 2, "{}", info.name);
        }
    }

    #[test]
    fn starters_are_described_and_only_the_flood_needs_a_path() {
        for s in STARTERS {
            let rule = s.rule();
            assert!(
                !rule.risk.is_empty() && rule.steps().len() >= 2,
                "{}",
                s.name
            );
            assert_eq!(
                rule.is_complete(),
                !s.name.starts_with("Flood"),
                "{}",
                s.name
            );
            let mut rules = AttackRules::default();
            rules.add_own(rule.clone());
            let clean = rules.cleaned();
            let saved = &clean.own[clean.own.len() - 1];
            assert_eq!(
                (&saved.text, &saved.prevent),
                (&rule.text, &rule.prevent),
                "{}",
                s.name
            );
        }
    }

    #[test]
    fn starters_find_their_attack_and_leave_ordinary_requests_alone() {
        use serde_json::json;
        let mut rules = AttackRules::default();
        for s in STARTERS.iter().filter(|s| s.calls.0 == 1) {
            rules.add_own(s.rule());
        }
        let found = |body: serde_json::Value| -> Vec<String> {
            let inv = analyze_with(&log(&[("POST", "/shop/save", 200, body)]), None, &rules);
            inv.findings
                .iter()
                .filter(|f| matches!(f.rule, RuleId::Own(_)))
                .map(|f| f.title.clone())
                .collect()
        };
        for (body, name) in [
            (json!({"user": {"$ne": 1}}), "NoSQL injection"),
            (json!("user[$ne]=1"), "NoSQL injection"),
            (
                json!({"name": "a", "isAdmin": true}),
                "Extra fields to gain rights",
            ),
            (json!({"roles": ["Admin"]}), "Extra fields to gain rights"),
            (
                json!("<!DOCTYPE a [<!ENTITY b SYSTEM \"x\">]>"),
                "XML external entity",
            ),
            (json!({"name": "{{7*7}}"}), "Template injection"),
            (json!({"__proto__": {"a": true}}), "Prototype pollution"),
            (
                json!({"query": "{ __schema { types } }"}),
                "GraphQL schema request",
            ),
            (json!({"fileName": "a.php"}), "Dangerous file upload"),
        ] {
            assert_eq!(found(body.clone()), vec![name], "{body}");
        }
        for body in [
            json!({"name": "Jane", "isAdmin": false, "price": "$new 100", "file": "report.pdf"}),
            json!("name=Jane&note=ok"),
            json!({"password": {"$ne": 1}}),
        ] {
            assert!(found(body.clone()).is_empty(), "{body}");
        }
    }

    #[test]
    fn the_fix_list_has_one_entry_per_rule_with_the_advice_of_the_user() {
        let mut rules = AttackRules::default();
        rules.add_own(OwnRule {
            name: "Night export".into(),
            risk: "Client data\nleaves the company.".into(),
            prevent: "- Limit exports\n- Ask for a reason".into(),
            paths: vec!["*/Export*".into()],
            points: 45,
            ..Default::default()
        });
        let none = serde_json::json!({});
        let entries = log(&[
            ("GET", "/shop/Export", 200, none.clone()),
            ("GET", "/shop/items?q=x' or 1=1--", 500, none.clone()),
            ("GET", "/shop/items?q=y' or 1=1--", 200, none),
        ]);
        let inv = analyze_with(&entries, None, &rules.cleaned());
        let fixes = to_fix(&inv, &inv.reviewed(&Marks::default()));
        let titles: Vec<&str> = fixes.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(titles, vec!["Query injection", "Night export"]);
        assert!(
            fixes[0].succeeded && fixes[0].place.contains("/shop/items"),
            "{:?}",
            fixes[0]
        );
        assert!(!fixes[0].check.is_empty());
        assert_eq!(fixes[1].risk, "Client data leaves the company.");
        assert_eq!(fixes[1].prevent, vec!["Limit exports", "Ask for a reason"]);
        assert!(to_fix(&inv, &Incident::default()).is_empty());
    }
}
