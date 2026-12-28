//! Docker-backed Kali tool runtime for external pentest binaries.
//!
//! Every invocation is an argv array passed to `docker run` (never a shell
//! string), with hardened flags, a pre-exec scope check, a timeout that kills
//! the child, and capped + sanitized output. There is no host-binary fallback:
//! if the container cannot run, the tool fails.

use crate::{check_scope, Tool, ToolError, ToolOutput, ToolSpec};
use async_trait::async_trait;
use deep_eye_core::redact::SecretRedactor;
use deep_eye_core::scope::ScopePolicy;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Image built by `scripts/build-kali-tools.sh` from `docker/kali-tools/Dockerfile`.
pub const DEFAULT_IMAGE: &str = "deep-eye/kali-tools:latest";
/// ToolSpec runtime marker for container-backed external tools.
pub const CONTAINER_RUNTIME: &str = "docker-kali";
/// Per-stream byte cap on captured output.
pub const DEFAULT_OUTPUT_CAP: usize = 256 * 1024;
/// Containers inspected by `deep-eye tools status` and onboarding.
pub const DEFAULT_CONTAINERS: &[&str] = &["deep-eye-kali-tools", "deep-eye-searxng"];

/// Result of probing Docker CLI/daemon and one container.
#[derive(Debug, Clone, Serialize)]
pub struct DockerContainerStatus {
    pub name: String,
    pub running: bool,
    pub status: String,
}

/// Result of probing Docker availability, the Kali image and containers.
#[derive(Debug, Clone, Serialize)]
pub struct DockerStatus {
    pub docker_bin: String,
    pub cli_available: bool,
    pub daemon_running: bool,
    pub server_version: Option<String>,
    pub image: String,
    pub image_present: Option<bool>,
    pub containers: Vec<DockerContainerStatus>,
    pub error: Option<String>,
}

/// Captured output of a Docker CLI command with a timeout.
#[derive(Debug, Clone)]
pub struct DockerCommandOutput {
    pub status: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
}

impl DockerCommandOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status == Some(0)
    }
}

/// From `DEEP_EYE_DOCKER_BIN`, else `docker` on PATH.
pub fn docker_bin() -> PathBuf {
    std::env::var_os("DEEP_EYE_DOCKER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("docker"))
}

/// Run one Docker CLI command (no shell) with a hard timeout and capped output.
pub fn run_docker_command(
    program: &Path,
    args: &[String],
    env: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<DockerCommandOutput, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        cmd.env(key, value);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", program.display()))?;
    let cap = 64 * 1024;
    let stdout_reader = child
        .stdout
        .take()
        .map(|s| std::thread::spawn(move || drain_capped(s, cap)));
    let stderr_reader = child
        .stderr
        .take()
        .map(|s| std::thread::spawn(move || drain_capped(s, cap)));
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if Instant::now() >= deadline => {
                timed_out = true;
                let _ = child.kill();
                break child.wait().ok().and_then(|s| s.code());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait {}: {e}", program.display()));
            }
        }
    };
    let (stdout, _) = stdout_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let (stderr, _) = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok(DockerCommandOutput {
        status,
        timed_out,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

fn parse_container_state(stdout: &str) -> (bool, String) {
    let line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    if let Some((running, state)) = line.split_once('|') {
        (running.eq_ignore_ascii_case("true"), state.to_string())
    } else if !line.is_empty() {
        (false, line.to_string())
    } else {
        (false, "unknown".to_string())
    }
}

fn command_error_text(out: &DockerCommandOutput) -> String {
    if out.timed_out {
        return "timed out".to_string();
    }
    let raw = if !out.stderr.trim().is_empty() {
        &out.stderr
    } else {
        &out.stdout
    };
    let line = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    if line.is_empty() {
        format!("exit status {:?}", out.status)
    } else {
        line.chars().take(200).collect()
    }
}

/// Probe Docker CLI, daemon, the Kali image and named container states.
pub fn docker_status(program: &Path, image: &str, containers: &[String]) -> DockerStatus {
    let empty_env = BTreeMap::new();
    let mut status = DockerStatus {
        docker_bin: program.to_string_lossy().into_owned(),
        cli_available: false,
        daemon_running: false,
        server_version: None,
        image: image.to_string(),
        image_present: None,
        containers: Vec::new(),
        error: None,
    };
    let version_args = vec!["--version".to_string()];
    match run_docker_command(program, &version_args, &empty_env, Duration::from_secs(5)) {
        Ok(out) if out.success() => status.cli_available = true,
        Ok(out) => status.error = Some(command_error_text(&out)),
        Err(e) => status.error = Some(e),
    }
    if status.cli_available {
        let info_args = vec![
            "info".to_string(),
            "--format".to_string(),
            "{{.ServerVersion}}".to_string(),
        ];
        match run_docker_command(program, &info_args, &empty_env, Duration::from_secs(5)) {
            Ok(out) if out.success() => {
                status.daemon_running = true;
                let version = out.stdout.trim();
                if !version.is_empty() {
                    status.server_version = Some(version.chars().take(80).collect());
                }
            }
            Ok(out) => status.error = Some(command_error_text(&out)),
            Err(e) => status.error = Some(e),
        }
    }
    if status.daemon_running && !image.trim().is_empty() {
        let inspect_args = vec![
            "image".to_string(),
            "inspect".to_string(),
            "--format".to_string(),
            "{{.Id}}".to_string(),
            image.to_string(),
        ];
        status.image_present =
            match run_docker_command(program, &inspect_args, &empty_env, Duration::from_secs(5)) {
                Ok(out) if out.success() => Some(true),
                Ok(_) => Some(false),
                Err(_) => None,
            };
    }
    for name in containers {
        let container = if !status.cli_available {
            DockerContainerStatus {
                name: name.clone(),
                running: false,
                status: "docker-unavailable".into(),
            }
        } else if !status.daemon_running {
            DockerContainerStatus {
                name: name.clone(),
                running: false,
                status: "docker-daemon-not-running".into(),
            }
        } else {
            let inspect_args = vec![
                "inspect".to_string(),
                "--format".to_string(),
                "{{.State.Running}}|{{.State.Status}}".to_string(),
                name.clone(),
            ];
            match run_docker_command(program, &inspect_args, &empty_env, Duration::from_secs(5)) {
                Ok(out) if out.success() => {
                    let (running, state) = parse_container_state(&out.stdout);
                    DockerContainerStatus {
                        name: name.clone(),
                        running,
                        status: state,
                    }
                }
                Ok(_) => DockerContainerStatus {
                    name: name.clone(),
                    running: false,
                    status: "not_found".into(),
                },
                Err(_) => DockerContainerStatus {
                    name: name.clone(),
                    running: false,
                    status: "error".into(),
                },
            }
        };
        status.containers.push(container);
    }
    status
}

#[path = "registry/mod.rs"]
pub mod registry;

pub use registry::ToolMetadata;
/// The curated registry (all categories).
pub const TOOL_REGISTRY: &[ToolMetadata] = registry::ALL;

/// Version/help flags for one tool (used by the offline registry smoke test).
pub fn version_args(name: &str) -> Option<&'static [&'static str]> {
    TOOL_REGISTRY
        .iter()
        .find(|m| m.name == name)
        .map(|m| m.version_args)
}

/// Look up a curated tool.
pub fn metadata(name: &str) -> Option<&'static ToolMetadata> {
    TOOL_REGISTRY.iter().find(|m| m.name == name)
}

/// Tool spec for one registry entry.
pub fn tool_spec(meta: &ToolMetadata) -> ToolSpec {
    ToolSpec {
        name: meta.name.to_string(),
        description: meta.description.to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "In-scope URL or host; scope-checked before launch"},
                "args": {"type": "array", "items": {"type": "string"}, "description": "Extra arguments passed as separate argv elements (no shell)"},
                "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 3600}
            },
            "required": ["target"]
        }),
        timeout_secs: meta.timeout_secs,
        runtime: CONTAINER_RUNTIME.into(),
        container_backed: true,
    }
}

/// Specs for every curated tool.
pub fn tool_specs() -> Vec<ToolSpec> {
    TOOL_REGISTRY.iter().map(tool_spec).collect()
}

/// `https://` is assumed for targets without a scheme so `ScopePolicy` can parse them.
pub fn normalize_target(target: &str) -> String {
    if target.contains("://") {
        target.to_string()
    } else {
        format!("https://{target}")
    }
}

/// Captured result of one container invocation.
#[derive(Debug, Clone, Serialize)]
pub struct ContainerOutput {
    /// Exact argv executed (docker binary first).
    pub argv: Vec<String>,
    pub status: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub stdout: String,
    pub stderr: String,
}

impl ContainerOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status == Some(0)
    }
}

/// Docker execution settings. Scope is enforced per call, not stored here.
#[derive(Debug, Clone)]
pub struct ContainerRuntime {
    /// From `DEEP_EYE_DOCKER_BIN`, else `docker` on PATH.
    pub docker_bin: PathBuf,
    pub image: String,
    pub network: String,
    pub memory: String,
    pub cpus: String,
    pub pids_limit: u32,
    pub user: String,
    pub output_cap: usize,
    /// Allowlist of variables passed into the container as `-e KEY=VALUE`.
    /// No host volumes or docker socket are ever mounted.
    pub env: BTreeMap<String, String>,
    pub redactor: SecretRedactor,
}

impl ContainerRuntime {
    pub fn new() -> Self {
        Self {
            docker_bin: docker_bin(),
            image: DEFAULT_IMAGE.to_string(),
            network: "bridge".to_string(),
            memory: "512m".to_string(),
            cpus: "1.0".to_string(),
            pids_limit: 128,
            user: "10001:10001".to_string(),
            output_cap: DEFAULT_OUTPUT_CAP,
            env: BTreeMap::new(),
            redactor: SecretRedactor::new(),
        }
    }

    /// Builds the full argv for `docker run`. Pure: no process spawned.
    pub fn docker_run_argv(
        &self,
        meta: &ToolMetadata,
        target: &str,
        extra: &[String],
    ) -> Vec<String> {
        let mut argv: Vec<String> = Vec::with_capacity(24 + self.env.len() * 2 + extra.len());
        argv.push(self.docker_bin.to_string_lossy().into_owned());
        argv.push("run".into());
        argv.push("--rm".into());
        argv.push("--network".into());
        argv.push(sanitize_network(&self.network));
        argv.push("--cap-drop".into());
        argv.push("ALL".into());
        argv.push("--security-opt".into());
        argv.push("no-new-privileges:true".into());
        argv.push("--pids-limit".into());
        argv.push(self.pids_limit.to_string());
        argv.push("--memory".into());
        argv.push(self.memory.clone());
        argv.push("--cpus".into());
        argv.push(self.cpus.clone());
        argv.push("--user".into());
        argv.push(self.user.clone());
        argv.push("--read-only".into());
        argv.push("--tmpfs".into());
        argv.push("/tmp:rw,noexec,nosuid,nodev,size=64m".into());
        argv.push("--tmpfs".into());
        argv.push(
            "/home/tooluser:rw,noexec,nosuid,nodev,size=32m,mode=1777,uid=10001,gid=10001".into(),
        );
        argv.push("--tmpfs".into());
        argv.push(
            "/home/tooluser/.config:rw,noexec,nosuid,nodev,size=16m,mode=1777,uid=10001,gid=10001"
                .into(),
        );
        for (key, value) in &self.env {
            argv.push("-e".into());
            argv.push(format!("{key}={value}"));
        }
        argv.push(self.image.clone());
        argv.push(meta.binary.into());
        argv.extend(meta.base_args.iter().map(|a| (*a).to_string()));
        match meta.target_flag {
            Some(flag) => {
                argv.push(flag.into());
                argv.push(target.into());
            }
            None => argv.push(target.into()),
        }
        argv.extend(extra.iter().cloned());
        argv
    }

    /// Validate target/args/scope and build the argv without spawning Docker.
    /// The scope check happens before any process is created.
    pub fn prepare(
        &self,
        scope: &ScopePolicy,
        tool: &str,
        target: &str,
        extra: &[String],
    ) -> Result<(&'static ToolMetadata, Vec<String>), ToolError> {
        let meta = metadata(tool).ok_or_else(|| ToolError::UnknownTool(tool.to_string()))?;
        validate_target(tool, target)?;
        validate_network(&self.network)?;
        for arg in extra {
            validate_arg(tool, arg)?;
        }
        if let Some((key, _)) = self
            .env
            .iter()
            .find(|(k, _)| k.is_empty() || k.contains('=') || k.contains('\0'))
        {
            return Err(ToolError::Execution(format!(
                "invalid container env key {key:?}"
            )));
        }
        let url = normalize_target(target);
        check_scope(scope, &json!({ "url": url }))
            .map_err(|reason| ToolError::Denied { reason })?;
        let argv = self.docker_run_argv(meta, target, extra);
        Ok((meta, argv))
    }

    /// Scope-check, spawn, enforce timeout, capture bounded output.
    ///
    /// The scope check happens before any process is created.
    pub fn run(
        &self,
        scope: &ScopePolicy,
        tool: &str,
        target: &str,
        extra: &[String],
        timeout: Option<Duration>,
    ) -> Result<ContainerOutput, ToolError> {
        let (meta, argv) = self.prepare(scope, tool, target, extra)?;
        let timeout = timeout
            .filter(|d| !d.is_zero())
            .unwrap_or_else(|| Duration::from_secs(meta.timeout_secs));
        self.spawn_and_capture(argv, timeout)
    }

    fn spawn_and_capture(
        &self,
        argv: Vec<String>,
        timeout: Duration,
    ) -> Result<ContainerOutput, ToolError> {
        let program = argv
            .first()
            .cloned()
            .ok_or_else(|| ToolError::Execution("empty argv".into()))?;
        let mut child = Command::new(&program)
            .args(&argv[1..])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| ToolError::Execution(format!("spawn {program}: {e}")))?;

        let cap = self.output_cap;
        let stdout_reader = child
            .stdout
            .take()
            .map(|s| std::thread::spawn(move || drain_capped(s, cap)));
        let stderr_reader = child
            .stderr
            .take()
            .map(|s| std::thread::spawn(move || drain_capped(s, cap)));

        let deadline = Instant::now() + timeout;
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() >= deadline => {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ToolError::Execution(format!("wait {program}: {e}")));
                }
            }
        };

        let (stdout_bytes, stdout_trunc) = stdout_reader
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let (stderr_bytes, stderr_trunc) = stderr_reader
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        Ok(ContainerOutput {
            argv,
            status: status.and_then(|s| s.code()),
            timed_out,
            truncated: stdout_trunc || stderr_trunc,
            stdout: self.sanitize_output(&String::from_utf8_lossy(&stdout_bytes)),
            stderr: self.sanitize_output(&String::from_utf8_lossy(&stderr_bytes)),
        })
    }

    /// Strips control characters (ANSI escapes included) and redacts secrets.
    pub fn sanitize_output(&self, raw: &str) -> String {
        let cleaned: String = raw
            .chars()
            .filter(|c| matches!(c, '\n' | '\t') || !c.is_control())
            .collect();
        self.redactor.redact(&cleaned)
    }
}

impl Default for ContainerRuntime {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_target(tool: &str, target: &str) -> Result<(), ToolError> {
    if target.is_empty() || target.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ToolError::InvalidArgs {
            tool: tool.to_string(),
            reason: format!("target must be a non-empty URL/host without whitespace: {target:?}"),
        });
    }
    Ok(())
}

/// Docker network modes allowed by Deep Eye. `host` is never permitted.
pub fn validate_network(mode: &str) -> Result<(), ToolError> {
    match mode {
        "none" | "bridge" => Ok(()),
        "host" => Err(ToolError::Denied {
            reason: "network mode 'host' is forbidden".into(),
        }),
        other => Err(ToolError::InvalidArgs {
            tool: "container".into(),
            reason: format!("unsupported network mode {other:?}; only none|bridge"),
        }),
    }
}

fn sanitize_network(mode: &str) -> String {
    if mode == "none" {
        "none".to_string()
    } else {
        "bridge".to_string()
    }
}

/// Rejects shell-ish/dangerous arguments and host mounts/socket access. The
/// runtime never adds volume mounts itself; this also blocks attempts to slip
/// mount or privilege flags through tool args.
fn validate_arg(tool: &str, arg: &str) -> Result<(), ToolError> {
    if arg.is_empty() || arg.chars().any(|c| matches!(c, '\0' | '\n' | '\r')) {
        return Err(ToolError::InvalidArgs {
            tool: tool.to_string(),
            reason: format!("argument must be non-empty without NUL/newlines: {arg:?}"),
        });
    }
    let lower = arg.trim().to_ascii_lowercase();
    let blocked = [
        "--privileged",
        "--cap-add",
        "--cap-drop",
        "--network",
        "--network=host",
        "-v",
        "--volume",
        "--mount",
        "--device",
        "--pid",
        "--ipc",
        "--uts",
        "--userns",
        "--security-opt",
        "docker.sock",
        "/var/run/docker.sock",
    ];
    if blocked
        .iter()
        .any(|b| lower == *b || lower.starts_with(&format!("{b}=")))
        || arg.starts_with("-v") && arg.contains(':')
    {
        return Err(ToolError::Denied {
            reason: format!("argument rejected by container safety policy: {arg:?}"),
        });
    }
    Ok(())
}

/// Reads `r` fully (so the child never blocks on a full pipe) keeping at most
/// `cap` bytes. Returns the kept bytes and whether anything was dropped.
fn drain_capped<R: Read>(mut r: R, cap: usize) -> (Vec<u8>, bool) {
    let mut kept: Vec<u8> = Vec::new();
    let mut total = 0usize;
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if kept.len() < cap {
                    let room = cap - kept.len();
                    kept.extend_from_slice(&buf[..n.min(room)]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (kept, total > cap)
}

/// One curated external tool as an agent [`Tool`], backed by the container runtime.
#[derive(Debug)]
pub struct ContainerTool {
    runtime: ContainerRuntime,
    scope: ScopePolicy,
    meta: &'static ToolMetadata,
    dry_run: bool,
}

impl ContainerTool {
    pub fn new(
        runtime: ContainerRuntime,
        scope: ScopePolicy,
        name: &str,
    ) -> Result<Self, ToolError> {
        let meta = metadata(name).ok_or_else(|| ToolError::UnknownTool(name.to_string()))?;
        Ok(Self {
            runtime,
            scope,
            meta,
            dry_run: false,
        })
    }

    /// Report the argv that would run instead of invoking Docker.
    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    pub fn metadata(&self) -> &'static ToolMetadata {
        self.meta
    }
}

#[async_trait]
impl Tool for ContainerTool {
    fn spec(&self) -> ToolSpec {
        tool_spec(self.meta)
    }

    async fn execute(&self, arguments: Value) -> Result<ToolOutput, ToolError> {
        let tool = self.meta.name;
        let target = arguments
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::InvalidArgs {
                tool: tool.to_string(),
                reason: "target must be a string".into(),
            })?
            .to_string();
        let extra: Vec<String> = match arguments.get("args") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| ToolError::InvalidArgs {
                            tool: tool.to_string(),
                            reason: "args must be an array of strings".into(),
                        })
                })
                .collect::<Result<_, _>>()?,
            Some(_) => {
                return Err(ToolError::InvalidArgs {
                    tool: tool.to_string(),
                    reason: "args must be an array of strings".into(),
                })
            }
        };
        let timeout = arguments
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .map(|s| Duration::from_secs(s.clamp(1, 3600)));

        if self.dry_run {
            let (_, argv) = self.runtime.prepare(&self.scope, tool, &target, &extra)?;
            return Ok(ToolOutput::success(
                format!("dry-run: would run {tool} on {target}"),
                json!({
                    "tool": tool,
                    "target": target,
                    "dry_run": true,
                    "argv": argv,
                }),
            ));
        }

        let runtime = self.runtime.clone();
        let scope = self.scope.clone();
        let target_for_run = target.clone();
        let out = tokio::task::spawn_blocking(move || {
            runtime.run(&scope, tool, &target_for_run, &extra, timeout)
        })
        .await
        .map_err(|e| ToolError::Execution(format!("container task failed: {e}")))??;

        let summary = if out.timed_out {
            format!("{tool} on {target} timed out")
        } else {
            format!("{tool} on {target} exited {:?}", out.status)
        };
        let mut data = serde_json::to_value(&out).unwrap_or(Value::Null);
        if let Value::Object(map) = &mut data {
            map.insert("tool".into(), json!(tool));
            map.insert("target".into(), json!(target));
        }
        Ok(ToolOutput {
            ok: out.success(),
            summary,
            data,
            findings: Vec::new(),
        })
    }
}

// Every external tool is container-backed: registered statically for skills/agent catalogs.
deep_eye_core::register_module!(
    "container_adb",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: adb",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_affinfo",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: affinfo",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_aide",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: aide",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_aircrack-ng",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: aircrack-ng",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_apktool",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: apktool",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_arp-scan",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: arp-scan",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_binwalk",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: binwalk",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_bully",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: bully",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_cadaver",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: cadaver",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_certipy",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: certipy",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_cewl",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: cewl",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_chkrootkit",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: chkrootkit",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_chntpw",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: chntpw",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_clamscan",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: clamscan",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_cmseek",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: cmseek",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_commix",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: commix",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_crunch",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: crunch",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_curl",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: curl",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_d2j-dex2jar",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: d2j-dex2jar",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dc3dd",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dc3dd",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ddrescue",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ddrescue",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dig",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dig",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dirb",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dirb",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dirsearch",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dirsearch",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dnsenum",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dnsenum",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dnsmap",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dnsmap",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dnsrecon",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dnsrecon",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dnsx",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dnsx",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dsniff",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dsniff",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_enum4linux",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: enum4linux",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_enum4linux-ng",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: enum4linux-ng",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ettercap",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ettercap",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ewfinfo",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ewfinfo",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_exiftool",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: exiftool",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_fastboot",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: fastboot",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_feroxbuster",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: feroxbuster",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ffuf",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ffuf",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_fierce",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: fierce",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_file",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: file",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_fls",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: fls",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_foremost",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: foremost",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_fping",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: fping",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_gitleaks",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: gitleaks",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_gobuster",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: gobuster",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_gospider",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: gospider",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_gpp-decrypt",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: gpp-decrypt",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_grype",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: grype",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_h8mail",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: h8mail",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_hakrawler",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: hakrawler",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_hashcat",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: hashcat",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_hashdeep",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: hashdeep",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_hcxdumptool",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: hcxdumptool",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_hcxpcapngtool",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: hcxpcapngtool",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_hping3",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: hping3",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_httpx",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: httpx",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_hydra",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: hydra",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ideviceinfo",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ideviceinfo",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ifuse",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ifuse",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_impacket-GetNPUsers",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: impacket-GetNPUsers",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_jadx",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: jadx",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_joomscan",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: joomscan",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_jq",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: jq",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_kinit",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: kinit",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_kismet",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: kismet",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_kubectl",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: kubectl",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ldapsearch",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ldapsearch",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_lynis",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: lynis",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_masscan",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: masscan",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_medusa",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: medusa",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_mitm6",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: mitm6",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_mitmproxy",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: mitmproxy",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_naabu",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: naabu",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_nbtscan",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: nbtscan",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ncat",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ncat",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ncrack",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ncrack",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_netdiscover",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: netdiscover",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ngrep",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ngrep",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_nikto",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: nikto",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_nmap",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: nmap",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_nuclei",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: nuclei",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_nxc",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: nxc",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_openssl",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: openssl",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_photorec",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: photorec",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_pixiewps",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: pixiewps",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_plistutil",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: plistutil",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_proxychains4",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: proxychains4",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_qsreplace",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: qsreplace",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_radare2",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: radare2",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_reaver",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: reaver",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_regripper",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: regripper",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_responder",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: responder",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_rizin",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: rizin",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_rkhunter",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: rkhunter",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_rmlint",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: rmlint",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_scalpel",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: scalpel",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_sherlock",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sherlock",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_sigma",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sigma",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_smbclient",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: smbclient",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_smbmap",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: smbmap",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_socat",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: socat",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_sqlmap",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sqlmap",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_sslscan",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sslscan",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_sslsplit",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sslsplit",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_sslstrip",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sslstrip",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_sslyze",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sslyze",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_subfinder",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: subfinder",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_subjack",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: subjack",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_sublist3r",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sublist3r",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_tcpdump",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: tcpdump",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_tcpflow",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: tcpflow",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_testdisk",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: testdisk",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_testssl",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: testssl",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_theharvester",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: theharvester",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_tlssled",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: tlssled",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_traceroute",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: traceroute",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_tshark",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: tshark",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_unzip",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: unzip",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_wafw00f",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: wafw00f",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_wfuzz",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: wfuzz",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_whatweb",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: whatweb",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_whois",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: whois",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_wifite",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: wifite",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_wpscan",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: wpscan",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_xsser",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: xsser",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_xsstrike",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: xsstrike",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_xxd",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: xxd",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_xz",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: xz",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_yara",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: yara",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_zip",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: zip",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_amass",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: amass",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_assetfinder",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: assetfinder",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_httprobe",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: httprobe",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dnsgen",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dnsgen",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_knockpy",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: knockpy",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_recon-ng",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: recon-ng",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_spiderfoot",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: spiderfoot",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_metagoofil",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: metagoofil",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_mtr",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: mtr",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_zmap",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: zmap",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_arping",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: arping",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_bettercap",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: bettercap",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_chisel",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: chisel",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ligolo-ng",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ligolo-ng",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_sshuttle",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sshuttle",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_arjun",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: arjun",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_dalfox",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dalfox",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_katana",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: katana",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_wapiti",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: wapiti",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_crlfuzz",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: crlfuzz",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_trufflehog",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: trufflehog",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_bloodhound-python",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: bloodhound-python",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_sprayhound",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sprayhound",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_evil-winrm",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: evil-winrm",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_gdb",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: gdb",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_plaso",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: plaso",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_chainsaw",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: chainsaw",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_suricata",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: suricata",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_zeek",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: zeek",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_snort",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: snort",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_trivy",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: trivy",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_syft",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: syft",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_cosign",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: cosign",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_cargo-audit",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: cargo-audit",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_bandit",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: bandit",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_searchsploit",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: searchsploit",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_gowitness",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: gowitness",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_zaproxy",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: zaproxy",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_patator",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: patator",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_swaks",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: swaks",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_smtp-user-enum",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: smtp-user-enum",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_ike-scan",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: ike-scan",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_onesixtyone",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: onesixtyone",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_paramspider",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: paramspider",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_findomain",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: findomain",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_skipfish",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: skipfish",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_httpie",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: httpie",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_hashid",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: hashid",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_checksec",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: checksec",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_bloodyad",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: bloodyad",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_coercer",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: coercer",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_krbrelayx",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: krbrelayx",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_kerberoast",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: kerberoast",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_azurehound",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: azurehound",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_cloud-enum",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: cloud-enum",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_pacu",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: pacu",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_s3scanner",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: s3scanner",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_peirates",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: peirates",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_skopeo",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: skopeo",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_massdns",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: massdns",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
deep_eye_core::register_module!(
    "container_freerdp3",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: freerdp3",
    deep_eye_core::ModuleCapability::NEEDS_CONTAINER_KALI
        .union(deep_eye_core::ModuleCapability::NEEDS_NETWORK),
    "deep-eye-tools"
);
