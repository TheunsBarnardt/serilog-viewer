//! Hide tokens, passwords, and identity numbers in UI and export text.

const KEYS: &[&str] = &[
    "token",
    "password",
    "passwd",
    "pwd",
    "secret",
    "authorization",
    "apikey",
    "api_key",
    "access_token",
    "refresh_token",
    "idnumber",
    "id_number",
    "identity",
    "identitynumber",
    "passportnumber",
    "temppass",
    "temppassword",
    "newpassword",
    "oldpassword",
    "confirmpassword",
    "otp",
];

pub fn redact_text(input: &str) -> String {
    let mut out = redact_query(input);
    out = redact_bearer(&out);
    out = redact_jwt(&out);
    redact_sa_id(&out)
}

pub fn redact_json_text(input: &str) -> String {
    redact_text(input)
}

fn redact_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some((key, eq)) = key_at(input, i) {
            if KEYS.iter().any(|k| key.eq_ignore_ascii_case(k)) {
                out.push_str(&input[i..eq + 1]);
                i = eq + 1;
                while i < bytes.len() && !is_delim(bytes[i]) {
                    i += 1;
                }
                out.push_str("[redacted]");
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn key_at(input: &str, i: usize) -> Option<(&str, usize)> {
    let bytes = input.as_bytes();
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    let mut j = i;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    if j == i || j >= bytes.len() || bytes[j] != b'=' {
        return None;
    }
    Some((&input[i..j], j))
}

fn is_delim(b: u8) -> bool {
    matches!(
        b,
        b'&' | b' ' | b'"' | b'\'' | b',' | b'}' | b']' | b'\n' | b'\r'
    )
}

fn redact_bearer(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut from = 0usize;
    while let Some(idx) = lower[from..].find("bearer ") {
        let start = from + idx + 7;
        let mut end = start;
        while end < bytes.len() && !bytes[end].is_ascii_whitespace() && bytes[end] != b'"' {
            end += 1;
        }
        out.push_str(&input[from..start]);
        out.push_str("[redacted]");
        from = end;
    }
    out.push_str(&input[from..]);
    out
}

/// JWTs anywhere in the text, including ones with no `token=` in front.
fn redact_jwt(input: &str) -> String {
    let bytes = input.as_bytes();
    let part = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    let mut out = String::with_capacity(input.len());
    let mut from = 0usize;
    while let Some(idx) = input[from..].find("eyJ") {
        let start = from + idx;
        let mut end = start;
        while end < bytes.len() && part(bytes[end]) {
            end += 1;
        }
        out.push_str(&input[from..start]);
        if input[start..end].contains('.') {
            out.push_str("[redacted]");
        } else {
            out.push_str(&input[start..end]);
        }
        from = end;
    }
    out.push_str(&input[from..]);
    out
}

fn redact_sa_id(input: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            if i - start == 13 {
                out.push_str("[id]");
            } else {
                out.extend(&chars[start..i]);
            }
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_token_and_password() {
        let text = redact_text("/Auth?token=abc.def&user=a password=secret");
        assert!(text.contains("token=[redacted]"));
        assert!(text.contains("password=[redacted]"));
        assert!(!text.contains("abc.def"));
    }

    #[test]
    fn redacts_temporary_passwords_id_numbers_and_loose_tokens() {
        let text = redact_text("/A?tempPass=Hello1&identityNumber=A123&page=2");
        assert_eq!(
            text,
            "/A?tempPass=[redacted]&identityNumber=[redacted]&page=2"
        );
        let text = redact_text("Bearer one Bearer two eyJhbGci.eyJzdWIi.sig end");
        assert_eq!(text, "Bearer [redacted] Bearer [redacted] [redacted] end");
    }

    #[test]
    fn keeps_accented_text_intact() {
        assert_eq!(redact_text("Café → token=x"), "Café → token=[redacted]");
    }
}
