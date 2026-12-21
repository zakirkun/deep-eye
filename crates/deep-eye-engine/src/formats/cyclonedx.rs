//! CycloneDX 1.5 technology-inventory export (backlog A7).
//!
//! Builds a deterministic JSON SBOM from detected or externally supplied
//! technologies. Offline only: no target interaction, no network, no secrets.
//! Components are keyed by purl, merged by `bom-ref`, and serialized in sorted
//! order so the same input always yields byte-identical output.

use deep_eye_core::cpe::{Cpe23, Part};
use deep_eye_core::tech::{EvidenceMethod, Technology};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// One technology to place in the inventory.
///
/// Deliberately decoupled from the CVE crate: callers can build it from a
/// `Technology`, from scan output, or from a JSON fixture.
#[derive(Debug, Clone, Deserialize)]
pub struct InventoryTechnology {
    pub name: String,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    /// Explicit CPE 2.3 string; derived from vendor/product/version when absent.
    #[serde(default)]
    pub cpe: Option<String>,
    #[serde(default, deserialize_with = "deserialize_method")]
    pub method: Option<EvidenceMethod>,
    /// Overrides the evidence-method confidence when supplied.
    #[serde(default)]
    pub confidence: Option<f64>,
    /// Raw observations, e.g. `Server: nginx/1.25.3`.
    #[serde(default)]
    pub evidence: Vec<String>,
}

impl InventoryTechnology {
    /// Build an inventory entry from a normalized detection.
    pub fn from_technology(tech: &Technology, evidence: Vec<String>) -> Self {
        Self {
            name: tech.name.clone(),
            vendor: tech.vendor.clone(),
            product: tech.product.clone(),
            version: tech.version.clone(),
            cpe: None,
            method: Some(tech.method),
            confidence: None,
            evidence,
        }
    }

    fn method(&self) -> EvidenceMethod {
        self.method.unwrap_or(EvidenceMethod::Banner)
    }

    fn confidence(&self) -> f64 {
        self.confidence
            .unwrap_or_else(|| self.method().confidence())
    }
}

/// Accept both the enum's serde spelling and lowercase/hyphenated variants.
fn deserialize_method<'de, D>(deserializer: D) -> Result<Option<EvidenceMethod>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw.as_deref().and_then(|s| {
        match s
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_")
            .as_str()
        {
            "tlsordns" | "tls_or_dns" | "tls" | "dns" => Some(EvidenceMethod::TlsOrDns),
            "favicon" => Some(EvidenceMethod::Favicon),
            "html" | "body" => Some(EvidenceMethod::Html),
            "banner" => Some(EvidenceMethod::Banner),
            "header" => Some(EvidenceMethod::Header),
            _ => None,
        }
    }))
}

/// Parse an inventory document: either a bare array of technologies or an
/// object with a `technologies` (or `components`) array.
pub fn parse_inventory_json(raw: &str) -> Result<Vec<InventoryTechnology>, serde_json::Error> {
    #[derive(Deserialize)]
    struct Document {
        #[serde(default, alias = "components")]
        technologies: Vec<InventoryTechnology>,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Input {
        List(Vec<InventoryTechnology>),
        Document(Document),
    }

    match serde_json::from_str::<Input>(raw)? {
        Input::List(list) => Ok(list),
        Input::Document(doc) => Ok(doc.technologies),
    }
}

/// Build a CycloneDX 1.5 JSON SBOM as pretty-printed text.
pub fn build_cyclonedx(technologies: &[InventoryTechnology]) -> String {
    serde_json::to_string_pretty(&build_cyclonedx_value(technologies))
        .unwrap_or_else(|_| "{}".into())
}

/// Build the CycloneDX document as a JSON value.
pub fn build_cyclonedx_value(technologies: &[InventoryTechnology]) -> Value {
    let mut components: BTreeMap<String, Value> = BTreeMap::new();

    for tech in technologies {
        if tech.name.trim().is_empty() {
            continue;
        }
        let purl = build_purl(tech);
        let cpe = build_cpe(tech);
        let bom_ref = purl.clone();
        let component_type = component_type(tech);
        let evidence = evidence_entries(tech);

        match components.get_mut(&bom_ref) {
            Some(existing) => {
                let mut merged = existing
                    .get("evidence")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                merged.extend(evidence);
                merged.sort_by_key(|e| {
                    (
                        e.get("source")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        e.get("method")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        e.get("value")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    )
                });
                merged.dedup();
                if let Some(obj) = existing.as_object_mut() {
                    obj.insert("evidence".into(), Value::Array(merged));
                }
            }
            None => {
                let mut component = json!({
                    "bom-ref": bom_ref,
                    "type": component_type,
                    "name": tech.name,
                    "purl": purl,
                    "evidence": evidence,
                });
                if let Some(obj) = component.as_object_mut() {
                    if let Some(cpe) = cpe {
                        obj.insert("cpe".into(), Value::String(cpe));
                    }
                    if let Some(version) = tech
                        .version
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                    {
                        obj.insert("version".into(), Value::String(version.to_string()));
                    }
                }
                components.insert(bom_ref, component);
            }
        }
    }

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "deep-eye",
                    "version": env!("CARGO_PKG_VERSION"),
                }]
            }
        },
        "components": components.into_values().collect::<Vec<_>>(),
    })
}

fn component_type(tech: &InventoryTechnology) -> &'static str {
    let name = tech.name.to_ascii_lowercase();
    match name.as_str() {
        "jquery" | "react" | "vue" | "bootstrap" | "lodash" | "angular" => "library",
        _ => "application",
    }
}

fn build_purl(tech: &InventoryTechnology) -> String {
    let mut purl = format!("pkg:generic/{}", percent_encode(&tech.name));
    if let Some(version) = tech
        .version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        purl.push('@');
        purl.push_str(&percent_encode(version));
    }
    purl
}

fn build_cpe(tech: &InventoryTechnology) -> Option<String> {
    if let Some(cpe) = tech.cpe.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        return Some(cpe.to_string());
    }
    let vendor = tech
        .vendor
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("*");
    let product = tech
        .product
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or(tech.name.as_str());
    let version = tech
        .version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("*");
    Some(Cpe23::new(Part::Application, vendor, product, version).to_string())
}

fn evidence_entries(tech: &InventoryTechnology) -> Vec<Value> {
    let method = method_name(tech.method());
    let confidence = tech.confidence();
    let mut entries: Vec<Value> = tech
        .evidence
        .iter()
        .map(|e| e.trim())
        .filter(|e| !e.is_empty())
        .map(|e| {
            json!({
                "source": "fingerprint",
                "method": method,
                "confidence": confidence,
                "value": e,
            })
        })
        .collect();
    if entries.is_empty() {
        entries.push(json!({
            "source": "fingerprint",
            "method": method,
            "confidence": confidence,
        }));
    }
    entries.sort_by_key(|e| {
        (
            e.get("source")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            e.get("method")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            e.get("value")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        )
    });
    entries.dedup();
    entries
}

fn method_name(method: EvidenceMethod) -> &'static str {
    match method {
        EvidenceMethod::TlsOrDns => "tls_or_dns",
        EvidenceMethod::Favicon => "favicon",
        EvidenceMethod::Html => "html",
        EvidenceMethod::Banner => "banner",
        EvidenceMethod::Header => "header",
    }
}

/// Percent-encode everything outside the purl unreserved set.
fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nginx() -> InventoryTechnology {
        InventoryTechnology {
            name: "nginx".into(),
            vendor: Some("nginx".into()),
            product: Some("nginx".into()),
            version: Some("1.25.3".into()),
            cpe: None,
            method: Some(EvidenceMethod::Header),
            confidence: None,
            evidence: vec!["Server: nginx/1.25.3".into()],
        }
    }

    #[test]
    fn component_carries_required_fields() {
        let doc: Value =
            serde_json::from_str(&build_cyclonedx(&[nginx()])).expect("valid JSON SBOM");
        assert_eq!(doc["bomFormat"], "CycloneDX");
        assert_eq!(doc["specVersion"], "1.5");
        let component = &doc["components"][0];
        assert_eq!(component["bom-ref"], "pkg:generic/nginx@1.25.3");
        assert_eq!(component["type"], "application");
        assert_eq!(component["name"], "nginx");
        assert_eq!(component["version"], "1.25.3");
        assert_eq!(
            component["cpe"],
            "cpe:2.3:a:nginx:nginx:1.25.3:*:*:*:*:*:*:*"
        );
        assert_eq!(component["purl"], "pkg:generic/nginx@1.25.3");
        assert_eq!(component["evidence"][0]["method"], "header");
        assert_eq!(component["evidence"][0]["confidence"], 1.0);
        assert_eq!(component["evidence"][0]["value"], "Server: nginx/1.25.3");
    }

    #[test]
    fn golden_snapshot_is_stable() {
        let expected = r#"{
  "bomFormat": "CycloneDX",
  "components": [
    {
      "bom-ref": "pkg:generic/nginx@1.25.3",
      "cpe": "cpe:2.3:a:nginx:nginx:1.25.3:*:*:*:*:*:*:*",
      "evidence": [
        {
          "confidence": 1.0,
          "method": "header",
          "source": "fingerprint",
          "value": "Server: nginx/1.25.3"
        }
      ],
      "name": "nginx",
      "purl": "pkg:generic/nginx@1.25.3",
      "type": "application",
      "version": "1.25.3"
    }
  ],
  "metadata": {
    "tools": {
      "components": [
        {
          "name": "deep-eye",
          "type": "application",
          "version": "0.1.0"
        }
      ]
    }
  },
  "specVersion": "1.5",
  "version": 1
}"#;
        assert_eq!(build_cyclonedx(&[nginx()]), expected);
    }

    #[test]
    fn ordering_and_duplicates_are_deterministic() {
        let mut jquery = InventoryTechnology {
            name: "jQuery".into(),
            vendor: Some("jquery".into()),
            product: Some("jquery".into()),
            version: Some("3.6.0".into()),
            cpe: None,
            method: Some(EvidenceMethod::Html),
            confidence: Some(0.8),
            evidence: vec!["script src jquery-3.6.0.min.js".into()],
        };
        let mut nginx_dup = nginx();
        nginx_dup.evidence = vec!["X-Powered-By: nginx".into()];

        let forward = build_cyclonedx(&[nginx(), jquery.clone(), nginx_dup.clone()]);
        let reverse = build_cyclonedx(&[jquery.clone(), nginx_dup, nginx()]);
        assert_eq!(forward, reverse);

        let doc: Value = serde_json::from_str(&forward).unwrap();
        assert_eq!(doc["components"][0]["name"], "jQuery");
        assert_eq!(doc["components"][0]["type"], "library");
        assert_eq!(doc["components"][1]["name"], "nginx");
        assert_eq!(
            doc["components"][1]["evidence"].as_array().unwrap().len(),
            2
        );

        jquery.version = None;
        let doc: Value = serde_json::from_str(&build_cyclonedx(&[jquery])).unwrap();
        assert_eq!(doc["components"][0]["purl"], "pkg:generic/jQuery");
        assert_eq!(
            doc["components"][0]["cpe"],
            "cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*"
        );
    }

    #[test]
    fn parses_array_and_document_shapes() {
        let array = r#"[{"name":"nginx","vendor":"nginx","product":"nginx","version":"1.25.3","method":"header"}]"#;
        let list = parse_inventory_json(array).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].version.as_deref(), Some("1.25.3"));

        let doc = r#"{"technologies":[{"name":"Django","version":"4.2","method":"banner"}]}"#;
        let list = parse_inventory_json(doc).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "Django");
    }
}
