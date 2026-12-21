//! Attack-chain knowledge base: schema, validation, queries, corpus loading.

use std::fs;
use std::path::{Path, PathBuf};

use deep_eye_core::{ModuleCapability, ModuleKind};
use deep_eye_engine::attack_chains::{AttackChain, AttackChainKb, Category, Phase};
use tempfile::TempDir;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/attack_chains")
}

fn valid_chain(id: &str, product: &str, cve: &str) -> String {
    format!(
        r#"
id: {id}
name: Sample {id}
category: web-framework
tech_stack:
  - product: {product}
cve_ids: [{cve}]
prerequisites: [exposed service]
stages:
  - phase: initial-access
    summary: Reach the vulnerable endpoint
    observables: ["HTTP 200 on the endpoint"]
detection:
  sigma_rules: [Suspicious Request]
  attack_techniques: [T1190]
  log_sources: [webserver access log]
hardening: [upgrade]
mitigation: [virtual patch]
references:
  - https://nvd.nist.gov/vuln/detail/{cve}
safety:
  authorization: required
  weaponized: false
  notes: Behavior-level mapping.
"#
    )
}

fn write_chain(dir: &Path, file: &str, body: &str) {
    fs::create_dir_all(dir).expect("mkdir");
    fs::write(dir.join(file), body).expect("write fixture");
}

#[test]
fn parses_sample_fixtures() {
    let kb = AttackChainKb::load_dir(&fixtures_dir());
    assert!(kb.errors().is_empty(), "errors: {:?}", kb.errors());
    assert_eq!(kb.len(), 4);
    assert_eq!(kb.errors(), &[] as &[String]);

    let spring = kb.by_tech("spring framework");
    assert_eq!(spring.len(), 1);
    assert_eq!(spring[0].id, "ac-1001-spring4shell");
    assert_eq!(spring[0].category, Category::WebFramework);
    assert_eq!(spring[0].stages[0].phase, Phase::Recon);
    assert!(!spring[0].safety.weaponized);
}

#[test]
fn queries_are_case_insensitive_and_prefixed() {
    let kb = AttackChainKb::load_dir(&fixtures_dir());

    assert_eq!(kb.by_tech("SPRING").len(), 1);
    assert_eq!(kb.by_tech("citrix").len(), 1, "vendor match");
    assert_eq!(kb.by_tech("nope").len(), 0);

    assert_eq!(kb.by_cve("cve-2022-22965").len(), 1);
    assert_eq!(kb.by_cve("CVE-0000-0000").len(), 0);

    assert_eq!(kb.by_category(Category::CiCd).len(), 1);
    assert_eq!(kb.by_category(Category::Mobile).len(), 0);

    assert_eq!(kb.by_attack_technique("T1190").len(), 3);
    assert_eq!(
        kb.by_attack_technique("T1505").len(),
        1,
        "parent matches T1505.003"
    );
    assert_eq!(kb.by_attack_technique("T1505.003").len(), 1);

    let counts = kb.categories();
    assert_eq!(counts.get(&Category::WebFramework), Some(&1));
    assert_eq!(counts.get(&Category::Container), Some(&1));
}

#[test]
fn combined_filters_intersect() {
    let kb = AttackChainKb::load_dir(&fixtures_dir());

    let all = kb.filter(None, None, None);
    assert_eq!(all.len(), kb.len());

    let spring = kb.filter(Some("spring"), None, None);
    assert_eq!(spring.len(), 1);

    let mismatch = kb.filter(Some("spring"), Some("CVE-2021-22205"), None);
    assert!(mismatch.is_empty(), "filters must intersect, not union");

    let ci = kb.filter(Some("gitlab"), Some("CVE-2021-22205"), Some(Category::CiCd));
    assert_eq!(ci.len(), 1);

    let wrong_category = kb.filter(Some("gitlab"), None, Some(Category::Cloud));
    assert!(wrong_category.is_empty());
}

#[test]
fn rejects_invalid_entries() {
    let dir = TempDir::new().unwrap();

    let weaponized = valid_chain("ac-2001-weaponized", "Product W", "CVE-2021-1111")
        .replace("weaponized: false", "weaponized: true");
    write_chain(dir.path(), "weaponized.yaml", &weaponized);

    let bad_cve = valid_chain("ac-2002-bad-cve", "Product C", "CVE-21-1");
    write_chain(dir.path(), "bad_cve.yaml", &bad_cve);

    let no_stage = valid_chain("ac-2003-no-stage", "Product S", "CVE-2021-3333")
        .replace("stages:\n  - phase: initial-access\n    summary: Reach the vulnerable endpoint\n    observables: [\"HTTP 200 on the endpoint\"]", "stages: []");
    write_chain(dir.path(), "no_stage.yaml", &no_stage);

    let http_only = valid_chain("ac-2004-http-only", "Product H", "CVE-2021-4444")
        .replace("https://nvd.nist.gov", "http://nvd.nist.gov");
    write_chain(dir.path(), "http_only.yaml", &http_only);

    let dup_a = valid_chain("ac-2005-dup", "Product D", "CVE-2021-5555");
    let dup_b = valid_chain("ac-2005-dup", "Product E", "CVE-2021-6666");
    write_chain(dir.path(), "dup_a.yaml", &dup_a);
    write_chain(dir.path(), "dup_b.yaml", &dup_b);

    let kb = AttackChainKb::load_dir(dir.path());

    // Only one of the duplicate pair survives; every invalid file is dropped.
    assert_eq!(kb.len(), 1, "loaded: {:?}", kb.chains());
    assert_eq!(kb.chains()[0].id, "ac-2005-dup");

    let errors = kb.errors().join("\n");
    for needle in [
        "weaponized",
        "bad cve id",
        "no stages",
        "https reference",
        "duplicate id",
    ] {
        assert!(errors.contains(needle), "missing {needle:?} in:\n{errors}");
    }
}

#[test]
fn rejects_duplicate_tech_cve_pair() {
    let dir = TempDir::new().unwrap();
    write_chain(
        dir.path(),
        "a.yaml",
        &valid_chain("ac-3001-first", "Shared Product", "CVE-2021-7777"),
    );
    write_chain(
        dir.path(),
        "b.yaml",
        &valid_chain("ac-3002-second", "shared product", "CVE-2021-7777"),
    );

    let kb = AttackChainKb::load_dir(dir.path());
    assert_eq!(kb.len(), 1);
    assert!(
        kb.errors().join("\n").contains("duplicate (tech, cve)"),
        "{:?}",
        kb.errors()
    );
}

#[test]
fn missing_directory_is_empty_not_error() {
    let kb = AttackChainKb::load_dir(Path::new("/nonexistent/deep-eye-attack-chains"));
    assert!(kb.is_empty());
    assert!(kb.errors().is_empty());
}

#[test]
fn registered_as_offline_pipeline_module() {
    // Reference the module so its link-time descriptor is retained.
    let _ = AttackChainKb::default_dir();
    let registry = deep_eye_engine::modules::registry();
    let descriptor = registry
        .get("attack_chains")
        .expect("attack_chains registered");
    assert_eq!(descriptor.kind, ModuleKind::Pipeline);
    assert!(descriptor.capabilities.contains(ModuleCapability::OFFLINE));
}

#[test]
fn default_corpus_loads_when_present() {
    let dir = AttackChainKb::default_dir();
    if !dir.is_dir() {
        eprintln!("skip: corpus {} absent", dir.display());
        return;
    }
    let kb = AttackChainKb::load_default();
    if kb.is_empty() {
        eprintln!(
            "skip: corpus {} present but empty (corpus agent pending); errors: {:?}",
            dir.display(),
            kb.errors()
        );
        return;
    }
    assert!(
        kb.errors().is_empty(),
        "corpus errors: {:?}",
        kb.errors().iter().take(10).collect::<Vec<_>>()
    );
    assert!(
        kb.len() >= 100,
        "corpus has {} chains, expected >= 100",
        kb.len()
    );
}

#[test]
fn typed_model_round_trips_json() {
    let kb = AttackChainKb::load_dir(&fixtures_dir());
    let chain: &AttackChain = kb
        .by_cve("CVE-2022-22965")
        .pop()
        .expect("spring chain fixture");
    let json = serde_json::to_string(chain).expect("serialize");
    let back: AttackChain = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(&back, chain);
    assert!(json.contains("\"web-framework\""));
    assert!(json.contains("\"recon\""));
}
