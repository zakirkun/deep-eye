use std::process::Command;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_deep-eye")
}

#[test]
fn onboard_rejects_foreign_endpoint_without_writing_config() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.yaml");
    let out = Command::new(bin())
        .arg("--config")
        .arg(&cfg)
        .args([
            "onboard",
            "--non-interactive",
            "--base-url",
            "https://api.orvex.id.invalid/v1",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Orvex requires"));
    assert!(!cfg.exists());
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

#[cfg(unix)]
#[test]
fn onboard_configures_integrations_starts_compose_and_tools_status_checks() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config/config.yaml");
    let compose = dir.path().join("compose.yml");
    std::fs::write(&compose, "services: {}\n").unwrap();
    let record = dir.path().join("docker-args.txt");
    let fake = dir.path().join("fake-docker.sh");
    std::fs::write(
        &fake,
        r#"#!/bin/sh
if [ -n "$FAKE_DOCKER_RECORD" ]; then printf '%s\n' "$*" >> "$FAKE_DOCKER_RECORD"; fi
case "$1" in
  --version) echo "Docker version 27.0.0, build fake" ;;
  info) echo "27.0.0" ;;
  image) echo "sha256:fake" ;;
  inspect) echo "true|running" ;;
  compose) echo "compose ok" ;;
  *) exit 0 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "onboard",
            "--non-interactive",
            "--caido-url",
            "http://127.0.0.1:8080",
            "--caido-token",
            "caido_live_supersecret123",
            "--searxng-url",
            "http://127.0.0.1:8888",
            "--searxng-secret",
            "searxngsupersecret123",
            "--env",
            "CUSTOM_API_KEY=customsecret123",
            "--start-docker",
        ])
        .env_remove("ORVEX_API_KEY")
        .env_remove("CAIDO_URL")
        .env_remove("CAIDO_ACCESS_TOKEN")
        .env_remove("SEARXNG_URL")
        .env_remove("SEARXNG_SECRET")
        .env("DEEP_EYE_DOCKER_BIN", &fake)
        .env("DEEP_EYE_SEARXNG_COMPOSE", &compose)
        .env("FAKE_DOCKER_RECORD", &record)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let yaml = std::fs::read_to_string(&cfg).unwrap();
    assert!(yaml.contains("proxy: http://127.0.0.1:8080"));
    assert!(yaml.contains("searxng_url: http://127.0.0.1:8888"));
    assert!(yaml.contains("name: caido"));
    assert!(yaml.contains("${CAIDO_ACCESS_TOKEN}"));
    assert!(yaml.contains("${CUSTOM_API_KEY}"));
    for secret in [
        "caido_live_supersecret123",
        "searxngsupersecret123",
        "customsecret123",
    ] {
        assert!(!yaml.contains(secret), "secret leaked into YAML: {secret}");
    }
    let dotenv = std::fs::read_to_string(dir.path().join(".env")).unwrap();
    assert!(dotenv.contains("CAIDO_ACCESS_TOKEN=caido_live_supersecret123"));
    assert!(dotenv.contains("SEARXNG_SECRET=searxngsupersecret123"));
    assert!(dotenv.contains("CUSTOM_API_KEY=customsecret123"));
    let calls = std::fs::read_to_string(&record).unwrap();
    assert!(calls.contains(&format!("compose -f {} up -d", compose.display())));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Docker compose: bundled SearXNG start requested."));
    assert!(stdout.contains("Container deep-eye-searxng: running (running)"));

    let status = Command::new(bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "tools",
            "status",
            "--container",
            "custom-one",
        ])
        .env("DEEP_EYE_DOCKER_BIN", &fake)
        .env("ORVEX_API_KEY", "ovx_live_testkeyvalue123456")
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&status.stderr)
    );
    let body: serde_json::Value =
        serde_json::from_slice(&status.stdout).expect("tools status must emit JSON");
    assert_eq!(body["cli_available"], true);
    assert_eq!(body["daemon_running"], true);
    assert_eq!(body["image_present"], true);
    assert_eq!(body["containers"][0]["name"], "custom-one");
    assert_eq!(body["containers"][0]["running"], true);
}

#[cfg(unix)]
#[test]
fn onboard_auto_builds_image_and_starts_tools_container() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config/config.yaml");
    let compose = dir.path().join("compose.yml");
    std::fs::write(&compose, "services: {}\n").unwrap();
    let record = dir.path().join("docker-args.txt");
    let built = dir.path().join("image-built");
    let started = dir.path().join("container-started");
    let fake = dir.path().join("fake-docker.sh");
    std::fs::write(
        &fake,
        r#"#!/bin/sh
if [ -n "$FAKE_DOCKER_RECORD" ]; then printf '%s\n' "$*" >> "$FAKE_DOCKER_RECORD"; fi
case "$1" in
  --version) echo "Docker version 27.0.0, build fake" ;;
  info) echo "27.0.0" ;;
  image) if [ -f "$FAKE_IMAGE_MARKER" ]; then echo "sha256:fake"; else exit 1; fi ;;
  inspect) if [ -f "$FAKE_CONTAINER_MARKER" ]; then echo "true|running"; else exit 1; fi ;;
  build) touch "$FAKE_IMAGE_MARKER"; echo "built" ;;
  run) touch "$FAKE_CONTAINER_MARKER"; echo "containerid" ;;
  start) touch "$FAKE_CONTAINER_MARKER"; echo "containerid" ;;
  compose) echo "compose ok" ;;
  *) exit 0 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "onboard",
            "--non-interactive",
            "--start-docker",
        ])
        .env_remove("ORVEX_API_KEY")
        .env_remove("SEARXNG_SECRET")
        .env("DEEP_EYE_DOCKER_BIN", &fake)
        .env("DEEP_EYE_SEARXNG_COMPOSE", &compose)
        .env("FAKE_DOCKER_RECORD", &record)
        .env("FAKE_IMAGE_MARKER", &built)
        .env("FAKE_CONTAINER_MARKER", &started)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let calls = std::fs::read_to_string(&record).unwrap();
    assert!(
        calls.contains("build -t deep-eye/kali-tools:latest"),
        "image build not invoked: {calls}"
    );
    assert!(
        calls.contains("run -d --name deep-eye-kali-tools"),
        "tools container not started: {calls}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Docker image deep-eye/kali-tools:latest: built"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Container deep-eye-kali-tools: running (running)"),
        "{stdout}"
    );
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
