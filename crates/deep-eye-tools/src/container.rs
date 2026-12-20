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
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Image built by `scripts/build-kali-tools.sh` from `docker/kali-tools/Dockerfile`.
pub const DEFAULT_IMAGE: &str = "deep-eye/kali-tools:latest";
/// ToolSpec runtime marker for container-backed external tools.
pub const CONTAINER_RUNTIME: &str = "docker-kali";
/// Per-stream byte cap on captured output.
pub const DEFAULT_OUTPUT_CAP: usize = 256 * 1024;

/// Metadata for one curated external tool.
#[derive(Debug, Clone, Copy)]
pub struct ToolMetadata {
    /// Registry name exposed to the agent.
    pub name: &'static str,
    pub description: &'static str,
    /// Binary inside the image.
    pub binary: &'static str,
    /// Arguments always passed before the target.
    pub base_args: &'static [&'static str],
    /// Flag preceding the target (`-u`, `-h`, ...); `None` puts the target last.
    pub target_flag: Option<&'static str>,
    /// Default timeout.
    pub timeout_secs: u64,
}

/// Explicit allowlist of tools the runtime may launch. No arbitrary binaries.
pub const TOOL_REGISTRY: &[ToolMetadata] = &[
    ToolMetadata {
        name: "nmap",
        description: "Port and service scan with nmap.",
        binary: "nmap",
        base_args: &[],
        target_flag: None,
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "httpx",
        description: "HTTP probe with httpx.",
        binary: "httpx",
        base_args: &[],
        target_flag: None,
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "nuclei",
        description: "Template-based vulnerability scan with nuclei.",
        binary: "nuclei",
        base_args: &[],
        target_flag: Some("-u"),
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "subfinder",
        description: "Passive subdomain enumeration with subfinder.",
        binary: "subfinder",
        base_args: &[],
        target_flag: Some("-d"),
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "naabu",
        description: "Fast port scan with naabu.",
        binary: "naabu",
        base_args: &[],
        target_flag: Some("-host"),
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "ffuf",
        description: "Content discovery with ffuf against a common wordlist.",
        binary: "ffuf",
        base_args: &["-w", "/wordlists/kali/Discovery/Web-Content/common.txt"],
        target_flag: Some("-u"),
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "gobuster",
        description: "Directory brute force with gobuster.",
        binary: "gobuster",
        base_args: &[
            "dir",
            "-w",
            "/wordlists/kali/Discovery/Web-Content/common.txt",
        ],
        target_flag: Some("-u"),
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "nikto",
        description: "Web server misconfiguration scan with nikto.",
        binary: "nikto",
        base_args: &[],
        target_flag: Some("-h"),
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "sqlmap",
        description: "SQL injection checks with sqlmap (batch mode).",
        binary: "sqlmap",
        base_args: &["--batch"],
        target_flag: Some("-u"),
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "whatweb",
        description: "Technology fingerprinting with whatweb.",
        binary: "whatweb",
        base_args: &[],
        target_flag: None,
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "wafw00f",
        description: "WAF detection with wafw00f.",
        binary: "wafw00f",
        base_args: &[],
        target_flag: None,
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "testssl",
        description: "TLS configuration audit with testssl.sh.",
        binary: "testssl.sh",
        base_args: &[],
        target_flag: None,
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "dig",
        description: "DNS lookup with dig.",
        binary: "dig",
        base_args: &[],
        target_flag: None,
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "curl",
        description: "HTTP request with curl (in container).",
        binary: "curl",
        base_args: &["-sS", "--max-time", "20"],
        target_flag: None,
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "jq",
        description: "JSON processor with jq (container).",
        binary: "jq",
        base_args: &["--version"],
        target_flag: None,
        timeout_secs: 15,
    },
    ToolMetadata {
        name: "openssl",
        description: "OpenSSL CLI (container).",
        binary: "openssl",
        base_args: &[],
        target_flag: None,
        timeout_secs: 30,
    },
];

/// Version/help flags for smoke checks inside the container (offline).
pub fn version_args(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "nmap" => Some(&["--version"]),
        "httpx" => Some(&["-version"]),
        "nuclei" => Some(&["-version"]),
        "subfinder" => Some(&["-version"]),
        "naabu" => Some(&["-version"]),
        "ffuf" => Some(&["-V"]),
        "gobuster" => Some(&["version"]),
        "nikto" => Some(&["-Version"]),
        "sqlmap" => Some(&["--version"]),
        "whatweb" => Some(&["--version"]),
        "wafw00f" => Some(&["--version"]),
        "testssl" => Some(&["--version"]),
        "dig" => Some(&["-v"]),
        "curl" => Some(&["--version"]),
        "jq" => Some(&["--version"]),
        "openssl" => Some(&["version"]),
        _ => None,
    }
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
            docker_bin: std::env::var_os("DEEP_EYE_DOCKER_BIN")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("docker")),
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
        })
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
    "container_nmap",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: nmap",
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
    "container_nuclei",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: nuclei",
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
    "container_naabu",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: naabu",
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
    "container_gobuster",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: gobuster",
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
    "container_sqlmap",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: sqlmap",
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
    "container_wafw00f",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: wafw00f",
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
    "container_dig",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: dig",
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
    "container_jq",
    deep_eye_core::ModuleKind::Tool,
    "Kali container tool: jq",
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
