//! Seq-like query bar: `Level = Error and RequestPath like '/Auth%' and Elapsed > 1000`.

use crate::filter::TextPattern;
use crate::model::LogEntry;

#[derive(Debug, Clone)]
enum Cmp {
    Eq,
    Ne,
    Like,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Debug, Clone)]
struct Clause {
    field: String,
    cmp: Cmp,
    value: String,
}

#[derive(Debug, Clone, Default)]
pub struct Query {
    groups: Vec<Vec<Clause>>,
}

impl Query {
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        if input.is_empty() {
            return Ok(Self::default());
        }
        let mut groups = Vec::new();
        for or_part in split_top(input, "or") {
            let mut clauses = Vec::new();
            for and_part in split_top(&or_part, "and") {
                clauses.push(parse_clause(and_part.trim())?);
            }
            if !clauses.is_empty() {
                groups.push(clauses);
            }
        }
        Ok(Self { groups })
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn matches(&self, entry: &LogEntry) -> bool {
        if self.groups.is_empty() {
            return true;
        }
        self.groups
            .iter()
            .any(|group| group.iter().all(|c| clause_matches(c, entry)))
    }
}

fn split_top(input: &str, keyword: &str) -> Vec<String> {
    let lower = input.to_ascii_lowercase();
    let needle = format!(" {keyword} ");
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let bytes = lower.as_bytes();
    while i < bytes.len() {
        if bytes[i..].starts_with(needle.as_bytes()) {
            parts.push(input[start..i].trim().to_string());
            i += needle.len();
            start = i;
            continue;
        }
        i += 1;
    }
    parts.push(input[start..].trim().to_string());
    parts.into_iter().filter(|p| !p.is_empty()).collect()
}

fn parse_clause(raw: &str) -> Result<Clause, String> {
    let ops = [
        (">=", Cmp::Ge),
        ("<=", Cmp::Le),
        ("!=", Cmp::Ne),
        ("=", Cmp::Eq),
        (">", Cmp::Gt),
        ("<", Cmp::Lt),
    ];
    let lower = raw.to_ascii_lowercase();
    if let Some(idx) = lower.find(" like ") {
        return build_clause(&raw[..idx], Cmp::Like, &raw[idx + 6..]);
    }
    for (token, cmp) in ops {
        if let Some(idx) = raw.find(token) {
            return build_clause(&raw[..idx], cmp, &raw[idx + token.len()..]);
        }
    }
    Err(format!("\"{raw}\" needs a comparison such as = or like"))
}

fn build_clause(field: &str, cmp: Cmp, value: &str) -> Result<Clause, String> {
    let (field, value) = (field.trim(), value.trim());
    if field.is_empty() {
        return Err("add a field name before the comparison".into());
    }
    if value.is_empty() {
        return Err(format!("add a value for {field}"));
    }
    Ok(Clause {
        field: field.to_string(),
        cmp,
        value: unquote(value),
    })
}

fn unquote(value: &str) -> String {
    let v = value.trim();
    let quoted =
        (v.starts_with('\'') && v.ends_with('\'')) || (v.starts_with('"') && v.ends_with('"'));
    if quoted && v.len() >= 2 {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

fn field_text(entry: &LogEntry, field: &str) -> String {
    match field.to_ascii_lowercase().as_str() {
        "level" => entry.level.as_str().to_string(),
        "message" => entry.message.clone(),
        "messagetemplate" | "template" => entry.message_template.clone(),
        "exception" => entry.exception.clone().unwrap_or_default(),
        "sourcecontext" => entry.source_context().unwrap_or("").to_string(),
        "requestpath" | "path" => entry.request_path_base().unwrap_or("").to_string(),
        "requestmethod" | "method" => entry.request_method().unwrap_or("").to_string(),
        "statuscode" | "status" => entry
            .effective_status()
            .map(|c| c.to_string())
            .unwrap_or_default(),
        "elapsed" => entry
            .elapsed_ms()
            .map(|v| v.to_string())
            .unwrap_or_default(),
        "traceid" => entry.trace_id.clone().unwrap_or_default(),
        "requestid" => entry.request_id().unwrap_or("").to_string(),
        other => entry
            .properties
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(other))
            .map(|(_, v)| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_default(),
    }
}

fn clause_matches(clause: &Clause, entry: &LogEntry) -> bool {
    let left = field_text(entry, &clause.field);
    match clause.cmp {
        Cmp::Eq => left.eq_ignore_ascii_case(&clause.value),
        Cmp::Ne => !left.eq_ignore_ascii_case(&clause.value),
        Cmp::Like => TextPattern::parse(&like_to_glob(&clause.value)).is_match(&left),
        Cmp::Gt | Cmp::Ge | Cmp::Lt | Cmp::Le => {
            let Ok(lv) = left.parse::<f64>() else {
                return false;
            };
            let Ok(rv) = clause.value.parse::<f64>() else {
                return false;
            };
            match clause.cmp {
                Cmp::Gt => lv > rv,
                Cmp::Ge => lv >= rv,
                Cmp::Lt => lv < rv,
                Cmp::Le => lv <= rv,
                _ => false,
            }
        }
    }
}

fn like_to_glob(pattern: &str) -> String {
    pattern.replace('%', "*").replace('_', "?")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LogLevel;

    #[test]
    fn query_matches_level_and_elapsed() {
        let mut entry = LogEntry::test_entry(0, LogLevel::Error, "timeout");
        entry
            .properties
            .insert("Elapsed".into(), serde_json::json!(1500.0));
        entry.fill_cached_fields();
        let q = Query::parse("Level = Error and Elapsed > 1000").unwrap();
        assert!(q.matches(&entry));
        let miss = Query::parse("Level = Information").unwrap();
        assert!(!miss.matches(&entry));
    }

    #[test]
    fn half_typed_query_does_not_panic() {
        for input in [
            "Level = '",
            "Level = \"",
            "Message = café and Level = Error",
            "é",
        ] {
            let _ = Query::parse(input);
        }
    }

    #[test]
    fn clause_without_field_or_value_is_an_error() {
        assert!(Query::parse("Level = ").is_err());
        assert!(Query::parse("= Error").is_err());
        assert!(Query::parse("Exception = ''").is_ok());
    }
}
