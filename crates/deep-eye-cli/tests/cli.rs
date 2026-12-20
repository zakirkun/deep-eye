use std::process::Command;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_deep-eye")
}

#[test]
fn non_interactive_onboard_creates_valid_config_without_key_prompt() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config/config.yaml");
    let out = Command::new(bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "onboard",
            "--non-interactive",
            "--model",
            "orvexa/smart-chat",
            "--scope-hosts",
            "example.test",
        ])
        .env_remove("ORVEX_API_KEY")
        .env("DEEP_EYE_NONINTERACTIVE", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let yaml = std::fs::read_to_string(&cfg).unwrap();
    assert!(yaml.contains("api_key_env: ORVEX_API_KEY"));
    assert!(yaml.contains("base_url: https://api.orvex.id/v1"));
    assert!(yaml.contains("example.test"));
    assert!(!yaml.contains("ovx_live_"));
    // stderr warns about missing env key and never prints a key value
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ORVEX_API_KEY"));
}

#[test]
fn onboard_with_env_key_never_writes_key_plaintext() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config/config.yaml");
    let out = Command::new(bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "onboard",
            "--non-interactive",
        ])
        .env("ORVEX_API_KEY", "ovx_live_supersecretvalue12345")
        .output()
        .unwrap();
    assert!(out.status.success());
    let yaml = std::fs::read_to_string(&cfg).unwrap();
    assert!(!yaml.contains("supersecretvalue"));
    assert!(yaml.contains("api_key_env: ORVEX_API_KEY"));
}

#[test]
fn validate_rejects_placeholder_key_in_config() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        r#"
ai_providers:
  orvex:
    enabled: true
    api_key: "sk-your-api-key-here"
"#,
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["--config", cfg.to_str().unwrap(), "config", "validate"])
        .env_remove("ORVEX_API_KEY")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("placeholder") || stderr.contains("ORVEX_API_KEY"));
    assert!(!stderr.contains("sk-your-api-key-here"));
}

#[test]
fn skills_list_prints_repo_skills() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.yaml");
    let out = Command::new(bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "onboard",
            "--non-interactive",
        ])
        .env("ORVEX_API_KEY", "ovx_live_testkeyvalue123456")
        .output()
        .unwrap();
    assert!(out.status.success());
    // Config generated has .agents/skills; run from repo root context.
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let out = Command::new(bin())
        .current_dir(&root)
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "skills",
            "list",
            "--json",
        ])
        .env("ORVEX_API_KEY", "ovx_live_testkeyvalue123456")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(body.contains("\"pentest\""));
    assert!(body.contains("SKILL.md"));
}
