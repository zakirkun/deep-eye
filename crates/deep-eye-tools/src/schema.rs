//! URL extraction from arbitrary tool arguments and a strict JSON-Schema subset.

use reqwest::Url;
use serde_json::Value;
use std::collections::BTreeSet;

/// Argument keys conventionally holding a URL. Their values are always treated as URLs.
const URL_KEYS: &[&str] = &["url", "href", "target", "endpoint", "uri"];

fn scheme_urls(s: &str, out: &mut BTreeSet<String>) {
    let trimmed = s.trim();
    if trimmed.parse::<Url>().is_ok() {
        out.insert(trimmed.to_string());
        return;
    }
    // URL embedded in a larger string (query param, prose, JSON-ish blob):
    // per whitespace token, the part from the first http(s):// scheme onward.
    for token in trimmed.split_whitespace() {
        let candidate = match (token.find("https://"), token.find("http://")) {
            (Some(a), Some(b)) => &token[a.min(b)..],
            (Some(a), None) | (None, Some(a)) => &token[a..],
            (None, None) => token,
        };
        let candidate = candidate.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
            )
        });
        if !candidate.is_empty() && candidate.parse::<Url>().is_ok() {
            out.insert(candidate.to_string());
        }
    }
}

fn walk(value: &Value, key: Option<&str>, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                walk(v, Some(k), out);
            }
        }
        Value::Array(items) => {
            for item in items {
                // Keep the parent key so `{"urls": ["..."]}` elements stay URL-bearing.
                walk(item, key, out);
            }
        }
        Value::String(s) => {
            let url_bearing =
                key.map(|k| URL_KEYS.contains(&k.to_ascii_lowercase().as_str())) == Some(true);
            let before = out.len();
            scheme_urls(s, out);
            // Fail closed: an unparseable URL-bearing value is still returned so the
            // scope check rejects it instead of silently ignoring it.
            if url_bearing && out.len() == before && !s.trim().is_empty() {
                out.insert(s.trim().to_string());
            }
        }
        _ => {}
    }
}

/// Every URL-like string in `value`, deduplicated: values under URL-bearing keys
/// (any nesting, arrays included) and absolute URLs embedded in any string.
pub fn extract_urls(value: &Value) -> Vec<String> {
    let mut out = BTreeSet::new();
    walk(value, None, &mut out);
    out.into_iter().collect()
}

/// Validate `args` against a JSON-Schema subset: `type`, `required`, `enum`,
/// `maxLength`, `properties`, `additionalProperties: false`.
///
/// `type` is enforced for every declared property; unsupported keywords are ignored.
/// Unknown `type` values are rejected rather than silently accepted.
pub fn validate(input_schema: &Value, args: &Value) -> Result<(), String> {
    let Some(obj) = args.as_object() else {
        return Err("arguments must be a JSON object".into());
    };
    let Some(schema) = input_schema.as_object() else {
        return Ok(());
    };
    if let Some(required) = schema.get("required").and_then(|v| v.as_array()) {
        for field in required {
            if let Some(name) = field.as_str() {
                if !obj.contains_key(name) {
                    return Err(format!("missing required field '{name}'"));
                }
            }
        }
    }
    let props = schema.get("properties").and_then(|v| v.as_object());
    if schema.get("additionalProperties").and_then(|v| v.as_bool()) == Some(false) {
        for key in obj.keys() {
            if props.map(|p| p.contains_key(key)) != Some(true) {
                return Err(format!("unknown field '{key}'"));
            }
        }
    }
    if let Some(props) = props {
        for (name, prop_schema) in props {
            if let Some(value) = obj.get(name) {
                check_value(name, prop_schema, value)?;
            }
        }
    }
    Ok(())
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn type_matches(ty: &str, value: &Value) -> Result<bool, String> {
    Ok(match ty {
        "string" => value.is_string(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "null" => value.is_null(),
        other => return Err(format!("unsupported schema type '{other}'")),
    })
}

fn check_value(name: &str, schema: &Value, value: &Value) -> Result<(), String> {
    let Some(schema) = schema.as_object() else {
        return Ok(());
    };
    if let Some(ty) = schema.get("type").and_then(|v| v.as_str()) {
        if !type_matches(ty, value)? {
            return Err(format!(
                "field '{name}' must be {ty}, got {}",
                json_type_name(value)
            ));
        }
    }
    if let Some(options) = schema.get("enum").and_then(|v| v.as_array()) {
        if !options.contains(value) {
            return Err(format!("field '{name}' must be one of {options:?}"));
        }
    }
    if let Some(max) = schema.get("maxLength").and_then(|v| v.as_u64()) {
        match value {
            Value::String(s) if s.chars().count() as u64 > max => {
                return Err(format!("field '{name}' exceeds maxLength {max}"));
            }
            Value::Array(a) if a.len() as u64 > max => {
                return Err(format!("field '{name}' exceeds maxItems {max}"));
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_urls_from_any_key_arrays_and_embedded() {
        let args = json!({
            "url": "https://a.example/",
            "href": "https://b.example/x",
            "target": "http://c.example/",
            "endpoint": "https://d.example/api",
            "uri": "https://e.example/",
            "nested": {"deep": ["https://f.example/", {"link": "https://g.example/"}]},
            "payload": "redirect=https://h.example/cb&x=1",
            "note": "no url here",
            "count": 3
        });
        let urls = extract_urls(&args);
        for host in ["a", "b", "c", "d", "e", "f", "g", "h"] {
            assert!(
                urls.iter().any(|u| u.contains(&format!("{host}.example"))),
                "missing {host}: {urls:?}"
            );
        }
        assert_eq!(urls.len(), 8);
    }

    #[test]
    fn url_bearing_key_with_non_url_value_is_still_extracted() {
        // Scope check then rejects it (fail closed) instead of silently ignoring it.
        let args = json!({"url": "not a url"});
        assert_eq!(extract_urls(&args), vec!["not a url".to_string()]);
    }

    #[test]
    fn validates_types_required_enum_length_and_extra_fields() {
        let schema = json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "maxLength": 10},
                "mode": {"type": "string", "enum": ["fast", "deep"]},
                "n": {"type": "integer"}
            },
            "required": ["url"],
            "additionalProperties": false
        });
        assert!(validate(&schema, &json!({"url": "https://x/"})).is_ok());
        assert!(validate(&schema, &json!({}))
            .unwrap_err()
            .contains("required"));
        assert!(validate(&schema, &json!({"url": 1}))
            .unwrap_err()
            .contains("must be string"));
        assert!(validate(&schema, &json!({"url": "x", "mode": "slow"}))
            .unwrap_err()
            .contains("one of"));
        assert!(validate(&schema, &json!({"url": "0123456789A"}))
            .unwrap_err()
            .contains("maxLength"));
        assert!(validate(&schema, &json!({"url": "x", "extra": 1}))
            .unwrap_err()
            .contains("unknown field"));
        assert!(validate(&schema, &json!({"url": "x", "n": 1.5}))
            .unwrap_err()
            .contains("integer"));
        assert!(validate(&schema, &json!([]))
            .unwrap_err()
            .contains("object"));
    }
}
