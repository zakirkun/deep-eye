//! OpenAPI/Swagger ingest parity (`modules/openapi_ingest`).

use regex::Regex;
use serde_json::Value;

/// Parse OpenAPI spec JSON or YAML (subset: paths/methods/parameters/server).
pub fn load_openapi_str(source: &str) -> Result<Value, String> {
    if let Ok(v) = serde_json::from_str::<Value>(source) {
        return Ok(v);
    }
    let yaml: deep_eye_core::yaml::Value =
        deep_eye_core::yaml::from_str(source).map_err(|e| e.to_string())?;
    serde_json::to_value(&yaml).map_err(|e| e.to_string())
}

pub fn expand_endpoints(spec: &Value, base_url: &str) -> Vec<String> {
    let base = base_url.trim_end_matches('/');
    let base_path = spec.get("basePath").and_then(|v| v.as_str()).unwrap_or("");
    let mut out = Vec::new();
    let Some(paths) = spec.get("paths").and_then(|v| v.as_object()) else {
        return out;
    };
    let template = Regex::new(r"\{[^}]+\}").unwrap();
    for (path, item) in paths {
        if !item.is_object() {
            continue;
        }
        let cleaned = template.replace_all(path, "1");
        out.push(format!("{base}{base_path}{cleaned}"));
    }
    out.sort();
    out.dedup();
    out
}

pub fn load_openapi_file(path: &str) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    load_openapi_str(&text)
}

pub async fn load_openapi_source(
    source: &str,
    http: &crate::http::HttpClient,
) -> Result<Value, String> {
    if source.starts_with("http://") || source.starts_with("https://") {
        let resp = http.get(source, None).await.map_err(|e| e.to_string())?;
        load_openapi_str(&resp.body)
    } else {
        load_openapi_file(source)
    }
}
