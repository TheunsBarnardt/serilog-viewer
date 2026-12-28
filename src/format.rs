use serde_json::Value;
use std::collections::BTreeMap;

/// Render a Serilog message template by substituting `{Name}` / `{Name:format}` from properties.
pub fn render_message(template: &str, properties: &BTreeMap<String, Value>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                out.push('{');
                continue;
            }

            let mut name = String::new();
            let mut closed = false;
            while let Some(&nc) = chars.peek() {
                chars.next();
                if nc == '}' {
                    closed = true;
                    break;
                }
                name.push(nc);
            }

            if !closed {
                out.push('{');
                out.push_str(&name);
                continue;
            }

            if name.is_empty() {
                out.push_str("{}");
                continue;
            }

            // Drop format specifier: `{Elapsed:0.0000}` -> `Elapsed`
            let prop_name = name.split(':').next().unwrap_or(&name).trim();
            match properties.get(prop_name) {
                Some(val) => out.push_str(&value_to_display(val)),
                None => {
                    out.push('{');
                    out.push_str(&name);
                    out.push('}');
                }
            }
        } else if c == '}' {
            if chars.peek() == Some(&'}') {
                chars.next();
                out.push('}');
            } else {
                out.push('}');
            }
        } else {
            out.push(c);
        }
    }

    out
}

fn value_to_display(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Epoch milliseconds as `17 Dec 05:21:33`, or only the time when `date` is false.
pub fn clock(ms: i64, tz_minutes: i32, date: bool) -> String {
    let Some(utc) = chrono::DateTime::from_timestamp_millis(ms) else {
        return "-".into();
    };
    let local = utc + chrono::Duration::minutes(i64::from(tz_minutes));
    local
        .format(if date { "%-d %b %H:%M:%S" } else { "%H:%M:%S" })
        .to_string()
}

/// UTC day, counted from 1970.
pub fn day_of(ms: i64) -> i64 {
    ms.div_euclid(24 * 3_600_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn substitutes_simple_props() {
        let mut props = BTreeMap::new();
        props.insert("Url".into(), json!("https://example.com"));
        let msg = render_message("Health check OK: {Url}", &props);
        assert_eq!(msg, "Health check OK: https://example.com");
    }

    #[test]
    fn strips_format_specifier() {
        let mut props = BTreeMap::new();
        props.insert("Elapsed".into(), json!(12.3456));
        let msg = render_message("responded in {Elapsed:0.0000} ms", &props);
        assert_eq!(msg, "responded in 12.3456 ms");
    }
}
