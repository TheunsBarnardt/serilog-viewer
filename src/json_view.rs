use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonTokenKind {
    Key,
    String,
    Number,
    Bool,
    Null,
    Punct,
    Whitespace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonToken {
    pub kind: JsonTokenKind,
    pub text: String,
}

/// Pretty-print a JSON value and tokenize it for VS Code Dark+ style highlighting.
pub fn highlight_json(value: &Value) -> Vec<JsonToken> {
    let pretty = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    highlight_pretty_json(&pretty)
}

/// Tokenize JSON that is already pretty-printed.
pub fn highlight_pretty_json(pretty: &str) -> Vec<JsonToken> {
    tokenize_pretty_json(pretty)
}

fn tokenize_pretty_json(s: &str) -> Vec<JsonToken> {
    let mut tokens = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut expecting_key = false;
    let mut stack: Vec<char> = Vec::new();

    while i < bytes.len() {
        let c = bytes[i] as char;

        if c.is_whitespace() {
            let start = i;
            while i < bytes.len() && (bytes[i] as char).is_whitespace() {
                i += 1;
            }
            tokens.push(JsonToken {
                kind: JsonTokenKind::Whitespace,
                text: s[start..i].to_string(),
            });
            continue;
        }

        match c {
            '{' => {
                stack.push('{');
                expecting_key = true;
                tokens.push(punct("{"));
                i += 1;
            }
            '[' => {
                stack.push('[');
                expecting_key = false;
                tokens.push(punct("["));
                i += 1;
            }
            '}' | ']' => {
                stack.pop();
                expecting_key = false;
                tokens.push(punct(&c.to_string()));
                i += 1;
            }
            ':' => {
                expecting_key = false;
                tokens.push(punct(":"));
                i += 1;
            }
            ',' => {
                expecting_key = stack.last() == Some(&'{');
                tokens.push(punct(","));
                i += 1;
            }
            '"' => {
                let (text, next) = read_string(s, i);
                let kind = if expecting_key {
                    JsonTokenKind::Key
                } else {
                    JsonTokenKind::String
                };
                tokens.push(JsonToken { kind, text });
                i = next;
            }
            _ if c == 't' || c == 'f' || c == 'n' || c == '-' || c.is_ascii_digit() => {
                if s[i..].starts_with("true") {
                    tokens.push(JsonToken {
                        kind: JsonTokenKind::Bool,
                        text: "true".into(),
                    });
                    i += 4;
                } else if s[i..].starts_with("false") {
                    tokens.push(JsonToken {
                        kind: JsonTokenKind::Bool,
                        text: "false".into(),
                    });
                    i += 5;
                } else if s[i..].starts_with("null") {
                    tokens.push(JsonToken {
                        kind: JsonTokenKind::Null,
                        text: "null".into(),
                    });
                    i += 4;
                } else {
                    let start = i;
                    i += 1;
                    while i < bytes.len() {
                        let ch = bytes[i] as char;
                        if ch.is_ascii_digit()
                            || ch == '.'
                            || ch == 'e'
                            || ch == 'E'
                            || ch == '+'
                            || ch == '-'
                        {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    tokens.push(JsonToken {
                        kind: JsonTokenKind::Number,
                        text: s[start..i].to_string(),
                    });
                }
            }
            _ => {
                tokens.push(punct(&c.to_string()));
                i += 1;
            }
        }
    }

    tokens
}

fn punct(text: &str) -> JsonToken {
    JsonToken {
        kind: JsonTokenKind::Punct,
        text: text.to_string(),
    }
}

fn read_string(s: &str, start: usize) -> (String, usize) {
    let bytes = s.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c == '\\' {
            i += 2;
            continue;
        }
        if c == '"' {
            i += 1;
            break;
        }
        i += 1;
    }
    (s[start..i].to_string(), i)
}

/// Split `text` into (is_hit, slice) runs for a case-insensitive search needle.
pub fn split_search_hits(text: &str, needle: &str) -> Vec<(bool, String)> {
    let literal = needle.trim().replace('*', "").replace('?', "");
    if literal.is_empty() {
        return vec![(false, text.to_string())];
    }
    let lower = text.to_ascii_lowercase();
    let find = literal.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(&find) {
        let idx = start + rel;
        if idx > start {
            out.push((false, text[start..idx].to_string()));
        }
        let end = idx + find.len();
        out.push((true, text[idx..end].to_string()));
        start = end;
        if find.is_empty() {
            break;
        }
    }
    if start < text.len() {
        out.push((false, text[start..].to_string()));
    }
    if out.is_empty() {
        out.push((false, text.to_string()));
    }
    out
}

pub fn token_class(kind: JsonTokenKind) -> &'static str {
    match kind {
        JsonTokenKind::Key => "json-key",
        JsonTokenKind::String => "json-string",
        JsonTokenKind::Number => "json-number",
        JsonTokenKind::Bool => "json-bool",
        JsonTokenKind::Null => "json-null",
        JsonTokenKind::Punct => "json-punct",
        JsonTokenKind::Whitespace => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn splits_search_hits() {
        let parts = split_search_hits("TokenAuthenticate failed", "auth");
        assert!(parts
            .iter()
            .any(|(hit, slice)| *hit && slice.eq_ignore_ascii_case("Auth")));
    }

    #[test]
    fn highlights_keys_and_strings() {
        let tokens = highlight_json(&json!({"Level":"Error","Feed":6460}));
        assert!(tokens
            .iter()
            .any(|t| t.kind == JsonTokenKind::Key && t.text.contains("Level")));
        assert!(tokens
            .iter()
            .any(|t| t.kind == JsonTokenKind::String && t.text.contains("Error")));
        assert!(tokens
            .iter()
            .any(|t| t.kind == JsonTokenKind::Number && t.text == "6460"));
    }

    #[test]
    fn highlights_already_pretty_json() {
        let pretty = "{\n  \"Level\": \"Error\"\n}";
        let tokens = highlight_pretty_json(pretty);
        assert!(tokens
            .iter()
            .any(|t| t.kind == JsonTokenKind::Key && t.text.contains("Level")));
        assert!(tokens
            .iter()
            .any(|t| t.kind == JsonTokenKind::String && t.text.contains("Error")));
    }
}
