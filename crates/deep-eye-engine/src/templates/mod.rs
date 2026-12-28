//! Nuclei-style YAML template engine parity (`modules/template_engine`).
//! Parser, loader, matcher, executor, no shell, no eval beyond safe DSL.

use crate::findings::Vuln;
use crate::http::{HttpClient, HttpMethod, HttpResponse};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum TemplateError {
    #[error("template parse error: {0}")]
    Parse(String),
    #[error("invalid template: {0}")]
    Invalid(String),
    #[error("template I/O error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateInfo {
    pub name: String,
    pub severity: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub classification: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateMatcher {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub part: Option<String>,
    #[serde(default)]
    pub words: Vec<String>,
    #[serde(default)]
    pub regex: Vec<String>,
    #[serde(default)]
    pub status: Vec<u16>,
    #[serde(default)]
    pub size: Vec<usize>,
    #[serde(default)]
    pub dsl: Vec<String>,
    #[serde(default)]
    pub condition: Option<String>,
    #[serde(default, rename = "case-insensitive")]
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateHttpBlock {
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Vec<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default, rename = "matchers-condition")]
    pub matchers_condition: Option<String>,
    #[serde(default)]
    pub matchers: Vec<TemplateMatcher>,
    #[serde(default)]
    pub extractors: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Template {
    pub id: String,
    pub info: TemplateInfo,
    pub http: Vec<TemplateHttpBlock>,
    #[serde(default)]
    pub source_path: Option<String>,
}

pub fn parse_template(yaml: &str, source_path: &str) -> Result<Template, TemplateError> {
    let value: deep_eye_core::yaml::Value =
        deep_eye_core::yaml::from_str(yaml).map_err(|e| TemplateError::Parse(e.to_string()))?;
    let data: serde_json::Value =
        serde_json::to_value(&value).map_err(|e| TemplateError::Parse(e.to_string()))?;
    let obj = data
        .as_object()
        .ok_or_else(|| TemplateError::Invalid("top-level must be a mapping".into()))?;
    for key in ["id", "info", "http"] {
        if !obj.contains_key(key) {
            return Err(TemplateError::Invalid(format!(
                "missing required field '{key}'"
            )));
        }
    }
    let info_obj = obj
        .get("info")
        .and_then(|v| v.as_object())
        .ok_or_else(|| TemplateError::Invalid("info must be object".into()))?;
    let name = info_obj
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| TemplateError::Invalid("info.name required".into()))?;
    let severity = info_obj
        .get("severity")
        .and_then(|v| v.as_str())
        .ok_or_else(|| TemplateError::Invalid("info.severity required".into()))?;
    if !["critical", "high", "medium", "low", "info"]
        .contains(&severity.to_ascii_lowercase().as_str())
    {
        return Err(TemplateError::Invalid(format!(
            "invalid severity '{severity}'"
        )));
    }
    let http_val = obj
        .get("http")
        .and_then(|v| v.as_array())
        .ok_or_else(|| TemplateError::Invalid("http must be array".into()))?;
    if http_val.is_empty() {
        return Err(TemplateError::Invalid("http must be non-empty".into()));
    }
    let id = obj
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let tags = info_obj
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let references = info_obj
        .get("references")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let author = info_obj
        .get("author")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let description = info_obj
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let classification = info_obj
        .get("classification")
        .and_then(|v| v.as_object())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    let info = TemplateInfo {
        name: name.to_string(),
        severity: severity.to_ascii_lowercase(),
        author,
        description,
        tags,
        references,
        classification,
    };
    let mut blocks = Vec::new();
    for block_val in http_val {
        let block: TemplateHttpBlock = serde_json::from_value(block_val.clone())
            .map_err(|e| TemplateError::Invalid(e.to_string()))?;
        if block.path.is_empty() {
            return Err(TemplateError::Invalid("http block requires path".into()));
        }
        for m in &block.matchers {
            if !["status", "word", "regex", "size", "dsl"].contains(&m.kind.as_str()) {
                return Err(TemplateError::Invalid(format!(
                    "invalid matcher type '{}'",
                    m.kind
                )));
            }
        }
        blocks.push(block);
    }
    Ok(Template {
        id,
        info,
        http: blocks,
        source_path: Some(source_path.to_string()),
    })
}

pub fn parse_template_file(path: &Path) -> Result<Template, TemplateError> {
    let text = std::fs::read_to_string(path).map_err(|e| TemplateError::Io(e.to_string()))?;
    parse_template(&text, &path.to_string_lossy())
}

pub fn load_templates(
    directories: &[String],
    tag_filters: Option<&[String]>,
    severity_filter: Option<&[String]>,
) -> Vec<Template> {
    let tags: std::collections::HashSet<String> = tag_filters
        .unwrap_or(&[])
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let sevs: std::collections::HashSet<String> = severity_filter
        .unwrap_or(&[])
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut out = Vec::new();
    for dir in directories {
        let root = PathBuf::from(dir);
        if !root.is_dir() {
            continue;
        }
        collect_templates(&root, &tags, &sevs, &mut out);
    }
    out
}

fn collect_templates(
    dir: &Path,
    tags: &std::collections::HashSet<String>,
    sevs: &std::collections::HashSet<String>,
    out: &mut Vec<Template>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_templates(&path, tags, sevs, out);
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext != "yaml" && ext != "yml" {
            continue;
        }
        if let Ok(tpl) = parse_template_file(&path) {
            let tpl_tags: std::collections::HashSet<String> = tpl
                .info
                .tags
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();
            if !tags.is_empty() && tags.is_disjoint(&tpl_tags) {
                continue;
            }
            if !sevs.is_empty() && !sevs.contains(&tpl.info.severity) {
                continue;
            }
            out.push(tpl);
        }
    }
}

pub fn substitute_vars(text: &str, base_url: &str) -> String {
    let hostname = url::Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_default();
    let base = base_url.trim_end_matches('/');
    text.replace("{{BaseURL}}", base)
        .replace("{{Hostname}}", &hostname)
        .replace("{{RandomString}}", "deepeye01234567")
}

fn get_part(resp: &HttpResponse, part: &str) -> String {
    match part {
        "header" => resp
            .headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\r\n"),
        "body" => resp.body.clone(),
        "response" | "all" => {
            let h = resp
                .headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>()
                .join("\r\n");
            format!("{h}\r\n\r\n{}", resp.body)
        }
        _ => String::new(),
    }
}

pub fn match_single(resp: &HttpResponse, m: &TemplateMatcher) -> bool {
    match m.kind.as_str() {
        "status" => m.status.contains(&resp.status),
        "size" => m.size.contains(&resp.body.len()),
        "word" => {
            let part = m.part.as_deref().unwrap_or("body");
            let mut text = get_part(resp, part);
            let words: Vec<String> = if m.case_insensitive {
                text = text.to_ascii_lowercase();
                m.words.iter().map(|w| w.to_ascii_lowercase()).collect()
            } else {
                m.words.clone()
            };
            let results: Vec<bool> = words.iter().map(|w| text.contains(w)).collect();
            if m.condition
                .as_deref()
                .unwrap_or("or")
                .eq_ignore_ascii_case("and")
            {
                !results.is_empty() && results.iter().all(|b| *b)
            } else {
                results.iter().any(|b| *b)
            }
        }
        "regex" => {
            let part = m.part.as_deref().unwrap_or("body");
            let text = get_part(resp, part);
            let results: Vec<bool> = m
                .regex
                .iter()
                .map(|pat| {
                    Regex::new(pat)
                        .map(|re| re.is_match(&text))
                        .unwrap_or(false)
                })
                .collect();
            if m.condition
                .as_deref()
                .unwrap_or("or")
                .eq_ignore_ascii_case("and")
            {
                !results.is_empty() && results.iter().all(|b| *b)
            } else {
                results.iter().any(|b| *b)
            }
        }
        "dsl" => {
            let body = resp.body.to_ascii_lowercase();
            let results: Vec<bool> = m
                .dsl
                .iter()
                .map(|expr| eval_dsl(expr, resp.status, &body))
                .collect();
            if m.condition
                .as_deref()
                .unwrap_or("and")
                .eq_ignore_ascii_case("or")
            {
                results.iter().any(|b| *b)
            } else {
                !results.is_empty() && results.iter().all(|b| *b)
            }
        }
        _ => false,
    }
}

/// Safe DSL subset: `status_code == 200`, `contains(body, "x")`, `len(body) > 0`, `&&`, `||`, `!`.
pub fn eval_dsl(expr: &str, status: u16, body: &str) -> bool {
    let e = expr.trim();
    if let Some((l, r)) = e.split_once("&&") {
        return eval_dsl(l.trim(), status, body) && eval_dsl(r.trim(), status, body);
    }
    if let Some((l, r)) = e.split_once("||") {
        return eval_dsl(l, status, body) || eval_dsl(r, status, body);
    }
    if let Some(rest) = e.strip_prefix('!') {
        return !eval_dsl(rest, status, body);
    }
    // contains() must be evaluated before generic `==` splitting (its argument may contain '=').
    if let Some(inner) = e
        .strip_prefix("contains(body,")
        .and_then(|s| s.strip_suffix(')'))
    {
        let needle = inner.trim().trim_matches('"').trim_matches('\'');
        return body.contains(&needle.to_ascii_lowercase()) || body.contains(needle);
    }
    let e = e.trim_matches(|c| c == '(' || c == ')').trim();
    if let Some((l, r)) = e.split_once("==") {
        let (l, r) = (l.trim(), r.trim());
        if l == "status_code" {
            return r.parse::<u16>().map(|n| n == status).unwrap_or(false);
        }
        return false;
    }
    if let Some((l, r)) = e.split_once("!=") {
        let (l, r) = (l.trim(), r.trim());
        if l == "status_code" {
            return r.parse::<u16>().map(|n| n != status).unwrap_or(false);
        }
        return false;
    }
    if let Some(rest) = e.strip_prefix("len(body)") {
        if let Some(rhs) = rest.trim().strip_prefix(">=") {
            return rhs
                .trim()
                .parse::<usize>()
                .map(|n| body.len() >= n)
                .unwrap_or(false);
        }
        if let Some(rhs) = rest.trim().strip_prefix('>') {
            return rhs
                .trim()
                .parse::<usize>()
                .map(|n| body.len() > n)
                .unwrap_or(false);
        }
    }
    false
}

pub fn evaluate_matchers(
    resp: &HttpResponse,
    matchers: &[TemplateMatcher],
    condition: &str,
) -> bool {
    if matchers.is_empty() {
        return false;
    }
    let results: Vec<bool> = matchers.iter().map(|m| match_single(resp, m)).collect();
    if condition.eq_ignore_ascii_case("and") {
        results.iter().all(|b| *b)
    } else {
        results.iter().any(|b| *b)
    }
}

pub async fn run_template(http: &HttpClient, template: &Template, target_url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    for block in &template.http {
        let method = block
            .method
            .as_deref()
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let condition = block.matchers_condition.as_deref().unwrap_or("or");
        for path in &block.path {
            let url = substitute_vars(path, target_url);
            let headers: BTreeMap<String, String> = block
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), substitute_vars(v, target_url)))
                .collect();
            let body = block.body.as_ref().map(|b| substitute_vars(b, target_url));
            let resp = match method.as_str() {
                "GET" => {
                    http.request(HttpMethod::Get, &url, Some(headers), None, None, None)
                        .await
                }
                "POST" => {
                    http.request(HttpMethod::Post, &url, Some(headers), body, None, None)
                        .await
                }
                "HEAD" => {
                    http.request(HttpMethod::Head, &url, Some(headers), None, None, None)
                        .await
                }
                "OPTIONS" => {
                    http.request(HttpMethod::Options, &url, Some(headers), None, None, None)
                        .await
                }
                _ => continue,
            };
            let Ok(resp) = resp else { continue };
            if !evaluate_matchers(&resp, &block.matchers, condition) {
                continue;
            }
            let mut v = Vuln::new(
                template.info.name.clone(),
                template.info.severity.clone(),
                &url,
                format!("template {} matched", template.id),
                template.info.references.join("; "),
            );
            v.description = template.info.description.clone();
            let cve_ids = template
                .info
                .classification
                .get("cve-id")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            match cve_ids {
                serde_json::Value::String(s) => v.cve_references.push(s),
                serde_json::Value::Array(a) => {
                    for item in a {
                        if let Some(s) = item.as_str() {
                            v.cve_references.push(s.to_string());
                        }
                    }
                }
                _ => {}
            }
            v.extra
                .insert("template_id".into(), serde_json::json!(template.id));
            v.extra.insert(
                "template_path".into(),
                serde_json::json!(template.source_path),
            );
            out.push(v);
        }
    }
    out
}
