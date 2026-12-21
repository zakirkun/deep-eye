//! Export formats parity: html, json, pdf (minimal text PDF), sarif, junit, csv, xlsx (SpreadsheetML),
//! plus diff renderer html/json/csv and report section helpers.

pub mod cyclonedx;

use crate::diff::ScanDiff;
use crate::findings::Vuln;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct ExportOptions {
    pub title: Option<String>,
    pub company_name: Option<String>,
    pub footer: Option<String>,
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn build_json(results: &Value) -> String {
    serde_json::to_string_pretty(results).unwrap_or_else(|_| "{}".into())
}

pub fn sarif_level(severity: &str) -> &'static str {
    match severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

pub fn build_sarif(results: &Value) -> String {
    let vulns = results
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut rules = Vec::new();
    let mut rule_ids = std::collections::BTreeSet::new();
    let mut findings = Vec::new();
    for v in &vulns {
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("unknown");
        let sev = v.get("severity").and_then(Value::as_str).unwrap_or("info");
        let rid = kind.to_ascii_lowercase().replace([' ', '(', ')'], "-");
        if rule_ids.insert(rid.clone()) {
            rules.push(serde_json::json!({
                "id": rid,
                "name": kind,
                "shortDescription": {"text": kind},
                "fullDescription": {"text": v.get("description").and_then(Value::as_str).unwrap_or(kind)},
                "defaultConfiguration": {"level": sarif_level(sev)},
            }));
        }
        let msg = format!(
            "{}. Evidence: {}",
            v.get("description").and_then(Value::as_str).unwrap_or(kind),
            v.get("evidence").and_then(Value::as_str).unwrap_or("N/A")
        );
        findings.push(serde_json::json!({
            "ruleId": rid,
            "level": sarif_level(sev),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": v.get("url").and_then(Value::as_str).unwrap_or(""), "uriBaseId": "TARGETROOT"}}}],
            "properties": {
                "severity": sev,
                "parameter": v.get("parameter").and_then(Value::as_str).unwrap_or(""),
                "payload": v.get("payload").and_then(Value::as_str).unwrap_or(""),
                "remediation": v.get("remediation").and_then(Value::as_str).unwrap_or(""),
            }
        }));
    }
    let sarif = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Deep Eye", "version": "1.4.0", "rules": rules}},
            "results": findings,
            "invocations": [{"executionSuccessful": true, "endTimeUtc": deep_eye_core::timeutil::Timestamp::now().format_compact_z()}]
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_default()
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn build_junit_xml(results: &Value) -> String {
    let vulns = results
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let target = results
        .get("target")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let n = vulns.len();
    let mut out = String::new();
    let _ = writeln!(out, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        out,
        r#"<testsuites name="Deep Eye" tests="{n}" failures="{n}" errors="0">"#
    );
    let _ = writeln!(
        out,
        r#"  <testsuite name="{}" tests="{n}" failures="{n}" errors="0" skipped="0">"#,
        xml_escape(target)
    );
    for v in &vulns {
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("unknown");
        let url = v.get("url").and_then(Value::as_str).unwrap_or("");
        let param = v.get("parameter").and_then(Value::as_str).unwrap_or("");
        let sev = v.get("severity").and_then(Value::as_str).unwrap_or("info");
        let name = if param.is_empty() {
            url.to_string()
        } else {
            format!("{url} [{param}]")
        };
        let msg = if param.is_empty() {
            kind.to_string()
        } else {
            format!("{kind} on parameter '{param}'")
        };
        let mut body = String::new();
        if let Some(p) = v.get("payload").and_then(Value::as_str) {
            if !p.is_empty() {
                let _ = writeln!(body, "Payload: {p}");
            }
        }
        if let Some(e) = v.get("evidence").and_then(Value::as_str) {
            let _ = writeln!(
                body,
                "Evidence: {}",
                e.chars().take(500).collect::<String>()
            );
        }
        if let Some(r) = v.get("remediation").and_then(Value::as_str) {
            let _ = writeln!(body, "Remediation: {r}");
        }
        if let Some(cves) = v.get("cve_references").and_then(Value::as_array) {
            if !cves.is_empty() {
                let list: Vec<String> = cves
                    .iter()
                    .filter_map(|c| c.as_str().map(String::from))
                    .collect();
                let _ = writeln!(body, "CVE: {}", list.join("; "));
            }
        }
        if body.trim().is_empty() {
            body.push_str("No additional details");
        }
        let _ = writeln!(
            out,
            r#"    <testcase classname="{}" name="{}" time="0">"#,
            xml_escape(kind),
            xml_escape(&name)
        );
        let _ = writeln!(
            out,
            r#"      <failure type="{}" message="{}">{}</failure>"#,
            xml_escape(sev),
            xml_escape(&msg),
            xml_escape(&body)
        );
        let _ = writeln!(out, "    </testcase>");
    }
    let _ = writeln!(out, "  </testsuite>");
    let _ = writeln!(out, "</testsuites>");
    out
}

pub fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn build_csv(results: &Value) -> String {
    let vulns = results
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut cols = vec![
        "type",
        "severity",
        "url",
        "parameter",
        "payload",
        "evidence",
        "description",
        "remediation",
        "cve_references",
        "compliance",
    ];
    let has_cvss = vulns.iter().any(|v| v.get("cvss_score").is_some());
    if has_cvss {
        cols.push("cvss_score");
    }
    let mut out = String::new();
    out.push_str(&cols.join(","));
    out.push('\n');
    for v in &vulns {
        let mut row = Vec::new();
        for c in &cols {
            let val = match *c {
                "cve_references" => v
                    .get(c)
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join("; ")
                    })
                    .unwrap_or_default(),
                "compliance" => v.get(c).map(|x| x.to_string()).unwrap_or_default(),
                "evidence" => v
                    .get(c)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .chars()
                    .take(500)
                    .collect(),
                _ => v
                    .get(c)
                    .map(|x| match x {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_default(),
            };
            row.push(csv_escape(&val));
        }
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

/// SpreadsheetML XML workbook (openpyxl-compatible alternative without extra crate).
pub fn build_xlsx_xml(results: &Value) -> String {
    let vulns = results
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out = String::new();
    let _ = writeln!(out, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        out,
        r#"<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">"#
    );
    let _ = writeln!(out, r#"  <Worksheet ss:Name="Vulnerabilities"><Table>"#);
    let headers = [
        "type",
        "severity",
        "url",
        "parameter",
        "evidence",
        "remediation",
        "cve_references",
    ];
    let _ = write!(out, "    <Row>");
    for h in headers {
        let _ = write!(
            out,
            r#"<Cell><Data ss:Type="String">{}</Data></Cell>"#,
            xml_escape(h)
        );
    }
    let _ = writeln!(out, "</Row>");
    for v in &vulns {
        let _ = write!(out, "    <Row>");
        for h in headers {
            let val = match h {
                "cve_references" => v
                    .get(h)
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join("; ")
                    })
                    .unwrap_or_default(),
                _ => v.get(h).and_then(Value::as_str).unwrap_or("").to_string(),
            };
            let _ = write!(
                out,
                r#"<Cell><Data ss:Type="String">{}</Data></Cell>"#,
                xml_escape(&val)
            );
        }
        let _ = writeln!(out, "</Row>");
    }
    let _ = writeln!(out, "  </Table></Worksheet>");
    let _ = writeln!(out, "</Workbook>");
    out
}

pub fn build_html(results: &Value, opts: &ExportOptions) -> String {
    let title = opts
        .title
        .clone()
        .unwrap_or_else(|| "Deep Eye Security Assessment Report".into());
    let target = results.get("target").and_then(Value::as_str).unwrap_or("");
    let vulns = results
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
    );
    let _ = writeln!(out, "<title>{}</title></head><body>", html_escape(&title));
    let _ = writeln!(
        out,
        "<h1>{}</h1><p>Target: {}</p>",
        html_escape(&title),
        html_escape(target)
    );
    for sev in ["critical", "high", "medium", "low", "info"] {
        let n = vulns
            .iter()
            .filter(|v| {
                v.get("severity")
                    .and_then(Value::as_str)
                    .map(|s| s.eq_ignore_ascii_case(sev))
                    .unwrap_or(false)
            })
            .count();
        let _ = writeln!(out, "<span class=\"sev-{}\">{}: {}</span> ", sev, sev, n);
    }
    let _ = writeln!(out, "<table id=\"vulnTable\"><thead><tr><th>Type</th><th>Severity</th><th>URL</th><th>Parameter</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>");
    for v in &vulns {
        let get = |k: &str| html_escape(v.get(k).and_then(Value::as_str).unwrap_or(""));
        let sev = v.get("severity").and_then(Value::as_str).unwrap_or("info");
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            get("type"),
            html_escape(sev),
            get("url"),
            get("parameter"),
            get("evidence"),
            get("remediation")
        );
    }
    let _ = writeln!(out, "</tbody></table>");
    if let Some(footer) = &opts.footer {
        let _ = writeln!(out, "<footer>{}</footer>", html_escape(footer));
    }
    let _ = writeln!(out, "</body></html>");
    out
}

/// Minimal valid PDF 1.4 single page text report (parity: always succeeds).
pub fn build_pdf_minimal(results: &Value, opts: &ExportOptions) -> Vec<u8> {
    let title = opts
        .title
        .clone()
        .unwrap_or_else(|| "Deep Eye Security Report".into());
    let mut lines = vec![
        title,
        format!(
            "Target: {}",
            results.get("target").and_then(Value::as_str).unwrap_or("")
        ),
        format!(
            "Total findings: {}",
            results
                .get("vulnerabilities")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0)
        ),
    ];
    if let Some(vulns) = results.get("vulnerabilities").and_then(Value::as_array) {
        for v in vulns.iter().take(40) {
            lines.push(format!(
                "[{}] {} - {}",
                v.get("severity").and_then(Value::as_str).unwrap_or(""),
                v.get("type").and_then(Value::as_str).unwrap_or(""),
                v.get("url").and_then(Value::as_str).unwrap_or("")
            ));
        }
    }
    fn esc(s: &str) -> String {
        s.replace('\\', "\\\\")
            .replace('(', "\\(")
            .replace(')', "\\)")
            .chars()
            .filter(|c| c.is_ascii())
            .collect()
    }
    let mut content = String::from("BT /F1 10 Tf 40 780 Td 14 TL\n");
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            content.push_str("T*\n");
        }
        content.push_str(&format!(
            "({}) Tj\n",
            esc(&line.chars().take(110).collect::<String>())
        ));
    }
    content.push_str("ET\n");
    let mut pdf = String::from("%PDF-1.4\n");
    let mut offsets = Vec::new();
    offsets.push(pdf.len());
    pdf.push_str("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n");
    offsets.push(pdf.len());
    pdf.push_str("2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n");
    offsets.push(pdf.len());
    pdf.push_str("3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n");
    offsets.push(pdf.len());
    pdf.push_str(&format!(
        "4 0 obj << /Length {} >> stream\n{}endstream\nendobj\n",
        content.len(),
        content
    ));
    offsets.push(pdf.len());
    pdf.push_str("5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n");
    let xref_pos = pdf.len();
    pdf.push_str(&format!(
        "xref\n0 {}\n0000000000 65535 f \n",
        offsets.len() + 1
    ));
    for off in &offsets {
        pdf.push_str(&format!("{off:010} 00000 n \n"));
    }
    pdf.push_str(&format!(
        "trailer << /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
        offsets.len() + 1,
        xref_pos
    ));
    pdf.into_bytes()
}

pub fn generate(
    results: &Value,
    format: &str,
    output_path: &Path,
    opts: &ExportOptions,
) -> Result<(), String> {
    let content: Vec<u8> = match format.to_ascii_lowercase().as_str() {
        "json" => build_json(results).into_bytes(),
        "html" => build_html(results, opts).into_bytes(),
        "sarif" => build_sarif(results).into_bytes(),
        "junit" => build_junit_xml(results).into_bytes(),
        "csv" => build_csv(results).into_bytes(),
        "xlsx" => build_xlsx_xml(results).into_bytes(),
        "pdf" => build_pdf_minimal(results, opts),
        other => return Err(format!("Unsupported format: {other}")),
    };
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    std::fs::write(output_path, content).map_err(|e| e.to_string())
}

pub fn render_diff_json(diff: &ScanDiff) -> String {
    serde_json::to_string_pretty(diff).unwrap_or_else(|_| "{}".into())
}

pub fn render_diff_csv(diff: &ScanDiff) -> String {
    let mut out = String::from("\u{feff}status,type,severity,url,parameter,payload,evidence\n");
    let mut rows: Vec<(&str, &Vuln)> = Vec::new();
    for v in &diff.new {
        rows.push(("new", v));
    }
    for v in &diff.fixed {
        rows.push(("fixed", v));
    }
    for v in &diff.unchanged {
        rows.push(("unchanged", v));
    }
    for (status, v) in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            status,
            csv_escape(&v.kind),
            csv_escape(&v.severity),
            csv_escape(&v.url),
            csv_escape(v.parameter.as_deref().unwrap_or("")),
            csv_escape(v.payload.as_deref().unwrap_or("")),
            csv_escape(&v.evidence.chars().take(500).collect::<String>())
        ));
    }
    out
}

pub fn render_diff_html(diff: &ScanDiff) -> String {
    let mut out = String::from("<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>Deep Eye Scan Diff</title></head><body>");
    let _ = writeln!(out, "<h1>Deep Eye Scan Diff</h1>");
    let _ = writeln!(
        out,
        "<p>New: {} Fixed: {} Severity changed: {} Unchanged: {} Net delta: {}</p>",
        diff.summary.new,
        diff.summary.fixed,
        diff.summary.severity_changed,
        diff.summary.unchanged,
        diff.summary.net_delta
    );
    for (title, list) in [("New", &diff.new), ("Fixed", &diff.fixed)] {
        let _ = writeln!(out, "<h2>{} ({})</h2><table><tr><th>Type</th><th>Severity</th><th>URL</th><th>Parameter</th></tr>", title, list.len());
        for v in list {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&v.kind),
                html_escape(&v.severity),
                html_escape(&v.url),
                html_escape(v.parameter.as_deref().unwrap_or(""))
            );
        }
        out.push_str("</table>");
    }
    out.push_str("</body></html>");
    out
}

pub fn export_plan() -> BTreeMap<&'static str, &'static str> {
    let mut m = BTreeMap::new();
    m.insert("html", "text/html");
    m.insert("json", "application/json");
    m.insert("pdf", "application/pdf");
    m.insert("sarif", "application/sarif+json");
    m.insert("junit", "application/xml");
    m.insert("csv", "text/csv");
    m.insert("xlsx", "application/vnd.ms-excel");
    m
}
