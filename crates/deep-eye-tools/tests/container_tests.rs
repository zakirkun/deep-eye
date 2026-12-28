//! Container runtime tests against a fake `docker` script (no Docker, no scans).
#![cfg(unix)]

use deep_eye_core::scope::{ScopeConfig, ScopePolicy};
use deep_eye_tools::container::{
    docker_status, metadata, tool_specs, ContainerRuntime, ContainerTool, TOOL_REGISTRY,
};
use deep_eye_tools::{Tool, ToolError};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Records argv to `--fake-record=<path>` and acts on marker arguments.
const FAKE_DOCKER: &str = r#"#!/bin/sh
rec=""
sleep_mode=0
flood=0
secret=0
ctrl=0
fail=0
for a in "$@"; do
  case "$a" in
    --fake-record=*) rec="${a#--fake-record=}" ;;
    fake-sleep) sleep_mode=1 ;;
    fake-flood) flood=1 ;;
    fake-secret) secret=1 ;;
    fake-ctrl) ctrl=1 ;;
    fake-fail) fail=1 ;;
  esac
done
if [ -n "$rec" ]; then
  printf '%s\n' "$@" > "$rec"
fi
if [ "$sleep_mode" = 1 ]; then exec sleep 30; fi
if [ "$flood" = 1 ]; then
  i=0
  while [ "$i" -lt 200 ]; do printf '%0100d' 0; i=$((i+1)); done
fi
if [ "$secret" = 1 ]; then printf 'api_key=supersecretvalue123\n'; fi
if [ "$ctrl" = 1 ]; then printf '\033[31mred\033[0m\n'; fi
if [ "$fail" = 1 ]; then printf 'boom\n' >&2; exit 3; fi
printf 'fake docker ok\n'
"#;

/// One shared fake docker binary; `DEEP_EYE_DOCKER_BIN` set exactly once.
fn fake_docker() -> &'static Path {
    static SCRIPT: LazyLock<(tempfile::TempDir, PathBuf)> = LazyLock::new(|| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fake-docker.sh");
        std::fs::write(&path, FAKE_DOCKER).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::env::set_var("DEEP_EYE_DOCKER_BIN", &path);
        (dir, path)
    });
    &SCRIPT.1
}

fn runtime() -> ContainerRuntime {
    fake_docker();
    let mut rt = ContainerRuntime::new();
    rt.output_cap = 4096;
    rt
}

fn scope() -> ScopePolicy {
    ScopePolicy::from_config(&ScopeConfig {
        enabled: true,
        allowed_hosts: vec!["target.example".into()],
        ..Default::default()
    })
    .unwrap()
}

fn args_with_record(record: &Path, extra: &[&str]) -> serde_json::Value {
    let mut args: Vec<String> = vec![format!("--fake-record={}", record.display())];
    args.extend(extra.iter().map(|s| s.to_string()));
    json!({ "target": "https://target.example/", "args": args })
}

#[test]
fn docker_status_reports_cli_daemon_image_and_containers() {
    let docker = fake_docker();
    let status = docker_status(
        docker,
        "deep-eye/kali-tools:latest",
        &["deep-eye-searxng".to_string()],
    );
    assert!(status.cli_available, "got {status:?}");
    assert!(status.daemon_running, "got {status:?}");
    assert_eq!(status.image_present, Some(true));
    assert_eq!(status.containers.len(), 1);
    assert_eq!(status.containers[0].name, "deep-eye-searxng");
    assert!(!status.containers[0].running);
}

#[test]
fn docker_status_missing_binary_is_reported_not_panicked() {
    let status = docker_status(
        Path::new("/definitely/not/a/docker-binary"),
        "deep-eye/kali-tools:latest",
        &["deep-eye-searxng".to_string()],
    );
    assert!(!status.cli_available);
    assert!(!status.daemon_running);
    assert!(status.error.is_some());
    assert_eq!(status.containers[0].status, "docker-unavailable");
}

#[test]
fn registry_is_curated_and_unique() {
    let mut names = std::collections::BTreeSet::new();
    for meta in TOOL_REGISTRY {
        assert!(names.insert(meta.name), "duplicate tool {}", meta.name);
        assert!(!meta.binary.is_empty());
        assert!(meta.timeout_secs > 0);
    }
    let specs = tool_specs();
    assert_eq!(specs.len(), TOOL_REGISTRY.len());
    assert!(specs
        .iter()
        .all(|s| s.input_schema["required"][0] == "target"));
}

#[test]
fn unknown_tool_rejected() {
    assert!(metadata("definitely-not-a-tool").is_none());
    let err = ContainerTool::new(runtime(), scope(), "definitely-not-a-tool").unwrap_err();
    assert!(matches!(err, ToolError::UnknownTool(_)), "got {err:?}");
}

#[test]
fn argv_is_hardened_and_target_is_one_element() {
    let docker = fake_docker();
    let mut rt = ContainerRuntime::new();
    rt.env.insert("FOO".into(), "bar".into());
    let meta = metadata("nmap").unwrap();
    let argv = rt.docker_run_argv(meta, "https://target.example/", &["-p".into(), "80".into()]);

    let has_pair = |a: &str, b: &str| argv.windows(2).any(|w| w[0] == a && w[1] == b);
    assert_eq!(argv[0], docker.to_string_lossy());
    assert_eq!(argv[1], "run");
    assert!(argv.iter().any(|a| a == "--rm"));
    assert!(has_pair("--cap-drop", "ALL"));
    assert!(has_pair("--security-opt", "no-new-privileges:true"));
    assert!(has_pair("--user", "10001:10001"));
    assert!(has_pair("--pids-limit", "128"));
    assert!(has_pair("--memory", "512m"));
    assert!(has_pair("--cpus", "1.0"));
    assert!(has_pair("-e", "FOO=bar"));
    assert!(argv.iter().any(|a| a == "--read-only"));
    // No host mounts or docker socket, ever.
    assert!(!argv
        .iter()
        .any(|a| a == "-v" || a == "--volume" || a == "--mount"));
    assert!(!argv.iter().any(|a| a.contains("docker.sock")));
    // Only the explicit allowlist reaches the container, never the host env.
    assert!(!argv.iter().any(|a| a.starts_with("PATH=")));
    assert!(!argv.iter().any(|a| a.contains("--cap-drop ALL")));
    assert!(!has_pair("--network", "host"));

    let image = argv
        .iter()
        .position(|a| a == "deep-eye/kali-tools:latest")
        .unwrap();
    assert_eq!(argv[image + 1], "nmap");
    assert_eq!(
        argv.iter()
            .filter(|a| *a == "https://target.example/")
            .count(),
        1
    );
    assert_eq!(argv.last().unwrap(), "80");
}

#[tokio::test]
async fn out_of_scope_target_never_spawns_docker() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("argv.txt");
    let tool = ContainerTool::new(runtime(), scope(), "nmap").unwrap();
    let err = tool
        .execute(json!({
            "target": "https://evil.example/",
            "args": [format!("--fake-record={}", record.display())]
        }))
        .await
        .unwrap_err();
    assert!(matches!(err, ToolError::Denied { .. }), "got {err:?}");
    assert!(!record.exists(), "docker spawned for out-of-scope target");
}

#[tokio::test]
async fn in_scope_runs_and_keeps_argv_elements() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("argv.txt");
    let marker = dir.path().join("pwned");
    let tool = ContainerTool::new(runtime(), scope(), "nmap").unwrap();
    let injected = format!("; touch {}", marker.display());
    let out = tool
        .execute(args_with_record(&record, &[&injected]))
        .await
        .unwrap();
    assert!(out.ok, "summary: {}", out.summary);
    assert!(!marker.exists(), "shell metacharacters were interpreted");
    let recorded = std::fs::read_to_string(&record).unwrap();
    assert!(
        recorded.lines().any(|l| l == injected),
        "arg not passed as one element: {recorded}"
    );
    assert!(recorded.lines().any(|l| l == "https://target.example/"));
}

#[tokio::test]
async fn timeout_kills_child() {
    let tool = ContainerTool::new(runtime(), scope(), "nmap").unwrap();
    let start = std::time::Instant::now();
    let out = tool
        .execute(json!({
            "target": "https://target.example/",
            "args": ["fake-sleep"],
            "timeout_secs": 1
        }))
        .await
        .unwrap();
    assert!(
        out.data["timed_out"].as_bool().unwrap_or(false),
        "data {}",
        out.data
    );
    assert!(!out.ok);
    assert!(start.elapsed() < std::time::Duration::from_secs(10));
}

#[tokio::test]
async fn output_is_capped() {
    let mut rt = runtime();
    rt.output_cap = 1024;
    let tool = ContainerTool::new(rt, scope(), "nmap").unwrap();
    let out = tool
        .execute(json!({
            "target": "https://target.example/",
            "args": ["fake-flood"]
        }))
        .await
        .unwrap();
    let stdout = out.data["stdout"].as_str().unwrap();
    assert!(stdout.len() <= 1024, "cap not enforced: {}", stdout.len());
    assert!(out.data["truncated"].as_bool().unwrap_or(false));
}

#[tokio::test]
async fn secrets_redacted_and_control_chars_stripped() {
    let tool = ContainerTool::new(runtime(), scope(), "nmap").unwrap();
    let out = tool
        .execute(json!({
            "target": "https://target.example/",
            "args": ["fake-secret", "fake-ctrl"]
        }))
        .await
        .unwrap();
    let stdout = out.data["stdout"].as_str().unwrap();
    assert!(!stdout.contains("supersecretvalue123"), "{stdout}");
    assert!(stdout.contains("[REDACTED]"), "{stdout}");
    assert!(!stdout.contains('\u{1b}'), "ANSI escape leaked: {stdout:?}");
    assert!(stdout.contains("red"), "{stdout}");
}

#[tokio::test]
async fn non_zero_exit_reported() {
    let tool = ContainerTool::new(runtime(), scope(), "nmap").unwrap();
    let out = tool
        .execute(json!({
            "target": "https://target.example/",
            "args": ["fake-fail"]
        }))
        .await
        .unwrap();
    assert!(!out.ok);
    assert_eq!(out.data["status"], 3);
    assert!(out.data["stderr"].as_str().unwrap().contains("boom"));
}

#[tokio::test]
async fn target_with_whitespace_rejected_before_spawn() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("argv.txt");
    let tool = ContainerTool::new(runtime(), scope(), "nmap").unwrap();
    let err = tool
        .execute(json!({
            "target": "https://target.example/ ok",
            "args": [format!("--fake-record={}", record.display())]
        }))
        .await
        .unwrap_err();
    assert!(matches!(err, ToolError::InvalidArgs { .. }), "got {err:?}");
    assert!(!record.exists());
}

#[test]
fn host_network_and_dangerous_args_rejected() {
    let mut rt = ContainerRuntime::new();
    rt.network = "host".into();
    let tool = ContainerTool::new(rt, scope(), "nmap").unwrap();
    let err = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(tool.execute(json!({"target": "https://target.example/"})))
        .unwrap_err();
    assert!(matches!(err, ToolError::Denied { .. }), "got {err:?}");

    let mut rt2 = ContainerRuntime::new();
    rt2.network = "none".into();
    let tool2 = ContainerTool::new(rt2, scope(), "nmap").unwrap();
    for bad in [
        "--privileged",
        "--cap-add=NET_ADMIN",
        "-v",
        "-v/var/run/docker.sock:/var/run/docker.sock",
        "--mount=type=bind,source=/:/target",
        "--network=host",
    ] {
        let err = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(tool2.execute(json!({"target": "https://target.example/", "args": [bad]})))
            .unwrap_err();
        assert!(
            matches!(err, ToolError::Denied { .. }),
            "{bad}: got {err:?}"
        );
    }
}
