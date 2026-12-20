//! Deep Eye Rust CLI (migration track). Legacy Python CLI remains at repo root.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use deep_eye_agent::{Agent, AgentOptions};
use deep_eye_ai::build_router;
use deep_eye_core::config::McpServerConfig;
use deep_eye_core::config::{
    build_onboarding_config, serialize_without_secrets, AiProviderConfig, AppConfig, ConfigError,
    OnboardingConfig, ORVEX_API_KEY_ENV,
};
use deep_eye_core::memory::{MemoryStore, SqliteMemory};
use deep_eye_core::scope::{ScopeConfig, ScopePolicy};
use deep_eye_mcp::{McpClient, McpPermissions, StdioMcpClient};
use deep_eye_skills::SkillLoader;
use deep_eye_tools::{
    AllowListPolicy, AuditLog, HttpGetTool, ScopeCheckTool, ScopeToolPolicy, ToolPolicy,
    ToolRegistry,
};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "deep-eye", version, about = "Deep Eye (Rust migration CLI)")]
struct Cli {
    #[arg(long, global = true, default_value = "config/config.yaml")]
    config: PathBuf,
    #[arg(long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Create or validate config/config.yaml (interactive TTY wizard or non-interactive)
    Onboard(OnboardArgs),
    /// Run the agentic loop against an in-scope target using configured tools
    Agent(AgentArgs),
    /// Inspect configured MCP servers and their tools
    Mcp(McpArgs),
    /// List or read skills from configured directories
    Skills(SkillsArgs),
    /// Print config summary without exposing resolved secrets
    Config(ConfigArgs),
}

#[derive(clap::Args, Debug)]
struct OnboardArgs {
    /// Never prompt; write config from flags/env/defaults (CI/headless safe)
    #[arg(long)]
    non_interactive: bool,
    /// Overwrite existing config
    #[arg(long)]
    force: bool,
    /// Provider kind: orvex (default)
    #[arg(long, default_value = "orvex")]
    provider: String,
    /// Model ID
    #[arg(long)]
    model: Option<String>,
    /// Base URL (default https://api.orvex.id/v1)
    #[arg(long)]
    base_url: Option<String>,
    /// Comma-separated allowed hosts (empty = scope disabled, deny-by-default when enabled)
    #[arg(long)]
    scope_hosts: Option<String>,
    /// Additional skill directory (repeatable)
    #[arg(long = "skill-dir")]
    skill_dirs: Vec<String>,
}

#[derive(clap::Args, Debug)]
struct AgentArgs {
    /// Goal for the agent
    #[arg(long)]
    goal: String,
    /// Session ID (default: random UUID)
    #[arg(long)]
    session_id: Option<String>,
    /// Max agent steps
    #[arg(long, default_value_t = 6)]
    max_steps: u32,
    /// Override model
    #[arg(long)]
    model: Option<String>,
    /// Print JSON report
    #[arg(long)]
    json: bool,
    /// Allow live HTTP tool calls (overrides safety.dry_run_tools=false; never disables scope)
    #[arg(long)]
    allow_live_tools: bool,
}

#[derive(clap::Args, Debug)]
struct McpArgs {
    #[command(subcommand)]
    action: McpAction,
}

#[derive(Subcommand, Debug)]
enum McpAction {
    /// List configured MCP servers
    Servers,
    /// Start a configured stdio MCP server, initialize, list tools, shut down
    Tools {
        #[arg(long)]
        server: String,
    },
    /// Call a tool on a configured stdio MCP server
    Call {
        #[arg(long)]
        server: String,
        #[arg(long)]
        tool: String,
        #[arg(long, default_value = "{}")]
        args: String,
    },
}

#[derive(clap::Args, Debug)]
struct SkillsArgs {
    #[command(subcommand)]
    action: SkillsAction,
}

#[derive(Subcommand, Debug)]
enum SkillsAction {
    /// List available skills
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show full markdown for a skill
    Show { name: String },
}

#[derive(clap::Args, Debug)]
struct ConfigArgs {
    #[command(subcommand)]
    action: ConfigAction,
}

#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// Validate config and print effective (redacted) summary
    Validate,
    /// Print config summary
    Show,
}

fn env_lookup(key: &str) -> Option<String> {
    std::env::var(key).ok()
}

fn is_non_interactive(flag: bool) -> bool {
    if flag {
        return true;
    }
    if std::env::var("DEEP_EYE_NONINTERACTIVE")
        .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
    {
        return true;
    }
    if std::env::var("CI").is_ok() {
        return true;
    }
    !std::io::stdin().is_terminal()
}

fn main() {
    let cli = Cli::parse();
    let filter = if cli.verbose { "debug" } else { "warn" };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .try_init();

    if let Err(err) = run(cli) {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start tokio runtime")?;
    match cli.command {
        Commands::Onboard(args) => cmd_onboard(&cli.config, args),
        Commands::Agent(args) => rt.block_on(cmd_agent(&cli.config, args)),
        Commands::Mcp(args) => rt.block_on(cmd_mcp(&cli.config, args)),
        Commands::Skills(args) => cmd_skills(&cli.config, args),
        Commands::Config(args) => cmd_config(&cli.config, args),
    }
}

fn load_or_prompt_config(path: &Path) -> Result<AppConfig> {
    if path.exists() {
        let cfg = AppConfig::load_from_path(path, &env_lookup)
            .with_context(|| format!("invalid config: {}", path.display()))?;
        return Ok(cfg);
    }
    // Missing config: run onboarding. Non-TTY/CI uses non-interactive path, never hangs.
    let args = OnboardArgs {
        non_interactive: is_non_interactive(false),
        force: false,
        provider: "orvex".into(),
        model: None,
        base_url: None,
        scope_hosts: None,
        skill_dirs: Vec::new(),
    };
    let cfg = write_onboard_config(path, &args)?;
    Ok(cfg)
}

fn cmd_onboard(path: &Path, args: OnboardArgs) -> Result<()> {
    if path.exists() && !args.force {
        let cfg = AppConfig::load_from_path(path, &env_lookup)
            .with_context(|| format!("existing config {} is invalid", path.display()))?;
        println!("Config already exists and is valid: {}", path.display());
        println!("{}", config_summary(&cfg));
        return Ok(());
    }
    let cfg = write_onboard_config(path, &args)?;
    println!("Config saved: {}", path.display());
    println!("{}", config_summary(&cfg));
    if cfg
        .ai_providers
        .get("orvex")
        .map(|p| p.resolve_api_key(&env_lookup).is_none())
        .unwrap_or(false)
    {
        eprintln!(
            "warning: {} is not set. Export it before running `deep-eye agent`: export {}=<your-key>",
            ORVEX_API_KEY_ENV, ORVEX_API_KEY_ENV
        );
    }
    Ok(())
}

fn write_onboard_config(path: &Path, args: &OnboardArgs) -> Result<AppConfig> {
    if args.provider != "orvex" {
        bail!(
            "only provider 'orvex' is supported by Rust onboarding (got '{}')",
            args.provider
        );
    }
    let non_interactive = is_non_interactive(args.non_interactive);
    let mut model = args.model.clone();
    let mut base_url = args.base_url.clone();
    let scope_hosts_provided = args.scope_hosts.is_some();
    let mut scope_hosts: Vec<String> = args
        .scope_hosts
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    // Env keys are never written to disk; config references the env var.
    let key_from_env = env_lookup(ORVEX_API_KEY_ENV).filter(|v| !v.trim().is_empty());
    let mut key_entered: Option<String> = None;

    if !non_interactive {
        use dialoguer::{Confirm, Input, Password, Select};
        println!("Deep Eye Rust onboarding (first run)");
        let provider_idx = Select::new()
            .with_prompt("AI provider")
            .items(&["Orvex (OpenAI-compatible, default)"])
            .default(0)
            .interact()?;
        if provider_idx != 0 {
            bail!("unsupported provider selection");
        }
        let default_base = base_url
            .clone()
            .unwrap_or_else(deep_eye_core::config::default_orvex_base_url);
        base_url = Some(
            Input::new()
                .with_prompt("Orvex API base URL")
                .default(default_base)
                .interact_text()?,
        );
        model = Some(
            Input::new()
                .with_prompt("Model")
                .default(
                    model
                        .clone()
                        .unwrap_or_else(|| deep_eye_core::config::DEFAULT_ORVEX_MODEL.to_string()),
                )
                .interact_text()?,
        );
        if key_from_env.is_some() {
            println!("{} detected in environment.", ORVEX_API_KEY_ENV);
        } else {
            let key = Password::new()
                .with_prompt(format!(
                    "API key (input hidden; leave blank to use ${{{}}} later)",
                    ORVEX_API_KEY_ENV
                ))
                .allow_empty_password(true)
                .interact()?;
            if !key.trim().is_empty() {
                // Persist only in the local gitignored config file with 0600 perms;
                // never print or log the value.
                key_entered = Some(key.trim().to_string());
            }
        }
        if !scope_hosts_provided {
            let raw = Input::<String>::new()
                .with_prompt("Allowed hosts (comma-separated, blank = scope disabled)")
                .default(String::new())
                .allow_empty(true)
                .interact_text()?;
            scope_hosts = raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        let yes = Confirm::new()
            .with_prompt("Enable safety defaults (tool dry-run, audit log, scope required)?")
            .default(true)
            .interact()?;
        if !yes {
            eprintln!("note: safety defaults kept enabled; edit config to change deliberately");
        }
    }

    let mut cfg = build_onboarding_config(
        model.as_deref().unwrap_or(""),
        base_url.as_deref().unwrap_or(""),
        scope_hosts,
    );
    // Default scope allows common web ports; empty hosts means scope stays disabled.
    cfg.scope = ScopeConfig {
        enabled: !cfg.scope.allowed_hosts.is_empty(),
        allowed_ports: vec![80, 443],
        ..cfg.scope
    };
    for dir in &args.skill_dirs {
        if !cfg.skill_directories.contains(dir) {
            cfg.skill_directories.push(dir.clone());
        }
    }
    cfg.onboarding = OnboardingConfig {
        completed: true,
        version: 1,
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    // Validate structure without requiring env key to be present yet for non-interactive CI.
    let mut yaml = serialize_without_secrets(&cfg)?;
    if let Some(key) = &key_entered {
        // Inject into the locally written file only; skip if placeholder-like.
        if !key.is_empty() {
            let mut local = cfg.clone();
            if let Some(p) = local.ai_providers.get_mut("orvex") {
                p.api_key = Some(key.clone());
            }
            yaml = serde_yaml_ng::to_string(&local).context("serialize config")?;
        }
    }
    // Ensure generated YAML re-parses against the same schema.
    let reparsed: AppConfig =
        serde_yaml_ng::from_str(&yaml).context("generated config failed to parse")?;
    if reparsed.ai_providers.contains_key("orvex") {
        let p = &reparsed.ai_providers["orvex"];
        if p.base_url.trim().is_empty() {
            bail!("generated base_url is empty");
        }
    }
    std::fs::write(path, yaml)?;
    #[cfg(unix)]
    if key_entered.is_some() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(cfg)
}

fn config_summary(cfg: &AppConfig) -> String {
    let mut lines = Vec::new();
    for (name, p) in &cfg.ai_providers {
        lines.push(format!(
            "provider={name} enabled={} base_url={} model={} api_key_env={}",
            p.enabled,
            p.base_url,
            p.model,
            p.api_key_env.as_deref().unwrap_or("<none>")
        ));
    }
    lines.push(format!(
        "scope.enabled={} allowed_hosts={:?} allowed_ports={:?}",
        cfg.scope.enabled, cfg.scope.allowed_hosts, cfg.scope.allowed_ports
    ));
    lines.push(format!(
        "safety.dry_run_tools={} require_scope_allowlist={} audit_log={:?}",
        cfg.safety.dry_run_tools, cfg.safety.require_scope_allowlist, cfg.safety.audit_log_path
    ));
    lines.join("\n")
}

fn cmd_config(path: &Path, args: ConfigArgs) -> Result<()> {
    match args.action {
        ConfigAction::Validate | ConfigAction::Show => {
            let cfg = match args.action {
                ConfigAction::Validate => AppConfig::load_from_path(path, &env_lookup)
                    .with_context(|| format!("invalid config: {}", path.display()))?,
                ConfigAction::Show => load_or_prompt_config(path)?,
            };
            println!("{}", config_summary(&cfg));
            Ok(())
        }
    }
}

fn skills_from_config(cfg: &AppConfig) -> Result<SkillLoader> {
    let mut loader = SkillLoader::from_config_dirs(&cfg.skill_directories);
    let warnings = loader.discover();
    for w in warnings {
        eprintln!("skills warning: {w}");
    }
    Ok(loader)
}

fn cmd_skills(path: &Path, args: SkillsArgs) -> Result<()> {
    let cfg = load_or_prompt_config(path)?;
    let loader = skills_from_config(&cfg)?;
    match args.action {
        SkillsAction::List { json } => {
            let skills = loader.list();
            if json {
                println!("{}", serde_json::to_string_pretty(&skills)?);
            } else {
                for s in skills {
                    println!("{}\t{}\t{}", s.name, s.path.display(), s.description);
                }
            }
        }
        SkillsAction::Show { name } => {
            let body = loader
                .load_body(&name)
                .ok_or_else(|| anyhow::anyhow!("skill not found: {name}"))?;
            let redactor = cfg.redactor(&env_lookup);
            println!("{}", redactor.redact(&body));
        }
    }
    Ok(())
}

async fn cmd_mcp(path: &Path, args: McpArgs) -> Result<()> {
    let cfg = load_or_prompt_config(path)?;
    match args.action {
        McpAction::Servers => {
            for s in &cfg.mcp_servers {
                println!(
                    "{}\tcommand={:?}\turl={:?}\tallowed_tools={:?}",
                    s.name, s.command, s.url, s.allowed_tools
                );
            }
        }
        McpAction::Tools { server } => {
            let mut client = make_mcp_client(&cfg, &server).await?;
            let info = client.initialize().await?;
            println!("initialized: {}", info);
            let tools = client.list_tools().await?;
            println!("{}", serde_json::to_string_pretty(&tools)?);
            client.shutdown().await?;
        }
        McpAction::Call { server, tool, args } => {
            let parsed: serde_json::Value =
                serde_json::from_str(&args).context("--args must be valid JSON")?;
            let mut client = make_mcp_client(&cfg, &server).await?;
            let _ = client.initialize().await?;
            let result = client.call_tool(&tool, parsed).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            client.shutdown().await?;
        }
    }
    Ok(())
}

async fn make_mcp_client(cfg: &AppConfig, name: &str) -> Result<Box<dyn McpClient>> {
    let server = cfg
        .mcp_servers
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| anyhow::anyhow!("unknown MCP server '{name}'"))?;
    build_mcp_client(server).await
}

async fn build_mcp_client(server: &McpServerConfig) -> Result<Box<dyn McpClient>> {
    // Deny by default: an empty allowlist allows nothing; "*" must be explicit.
    let perms = McpPermissions::allowlist(server.allowed_tools.clone());
    let timeout = Duration::from_secs(server.timeout_secs.max(1));
    if let Some(cmd) = &server.command {
        let client = StdioMcpClient::spawn(
            server.name.clone(),
            cmd,
            &server.args,
            &server.env,
            timeout,
            perms,
        )
        .await?;
        Ok(Box::new(client))
    } else if let Some(url) = &server.url {
        let client = deep_eye_mcp::HttpMcpClient::new(url.clone(), timeout, perms, None)?;
        Ok(Box::new(client))
    } else {
        bail!("MCP server '{}' needs command or url", server.name)
    }
}

async fn cmd_agent(path: &Path, args: AgentArgs) -> Result<()> {
    let cfg = load_or_prompt_config(path)?;
    let router = build_router(&cfg, &env_lookup).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let redactor = cfg.redactor(&env_lookup);
    // Use first provider adapter as the agent LLM (router handles failover inside).
    let llm: Arc<dyn deep_eye_ai::LlmProvider> = Arc::new(router);
    let scope = ScopePolicy::from_config(&cfg.scope).map_err(|e| anyhow::anyhow!(e))?;
    let audit = Arc::new(AuditLog::new(
        cfg.safety.audit_log_path.as_ref().map(PathBuf::from),
    ));
    let mut policy: Arc<dyn ToolPolicy> = Arc::new(ScopeToolPolicy::new(scope.clone()));
    if !cfg.mcp_servers.is_empty() {
        tracing::debug!("MCP servers configured: {}", cfg.mcp_servers.len());
    }
    if cfg.safety.require_scope_allowlist && !scope.is_enabled() {
        policy = Arc::new(AllowListPolicy::new(
            vec!["scope_check".to_string()],
            Some(policy),
        ));
    }
    let dry_run = cfg.safety.dry_run_tools && !args.allow_live_tools;
    let mut registry = ToolRegistry::new(policy, audit, redactor.clone());
    if cfg.safety.max_tool_calls_per_run > 0 {
        registry = registry.with_call_budget(cfg.safety.max_tool_calls_per_run as usize);
    }
    registry.register(Arc::new(HttpGetTool::with_scope(
        Some(scope.clone()),
        dry_run,
    )));
    registry.register(Arc::new(ScopeCheckTool::new(scope)));
    let registry = Arc::new(registry);
    let memory: Arc<dyn MemoryStore> = match cfg.memory_path.as_deref() {
        Some(p) if !p.is_empty() => Arc::new(
            SqliteMemory::open(p)
                .map_err(|e| anyhow::anyhow!("failed to open memory store {p}: {e}"))?,
        ),
        _ => Arc::new(SqliteMemory::in_memory().map_err(|e| anyhow::anyhow!(e))?),
    };
    let skills = Arc::new(skills_from_config(&cfg)?);
    let mut agent = Agent::new(llm, registry, memory, Some(skills));
    agent.redactor = redactor;
    let opts = AgentOptions {
        session_id: args.session_id.unwrap_or_else(uuid_simple),
        goal: args.goal,
        max_steps: args.max_steps,
        model: args.model.unwrap_or_else(|| {
            cfg.enabled_provider()
                .map(|(_, p)| p.model.clone())
                .unwrap_or_default()
        }),
    };
    let report = agent
        .run(opts)
        .await
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("session: {}", report.session_id);
        println!("status: {}", report.status);
        println!("summary: {}", report.summary);
        for step in &report.steps {
            println!(
                "step {}: tool={:?} allowed={} observation={}",
                step.step, step.tool, step.allowed, step.observation
            );
        }
    }
    Ok(())
}

fn uuid_simple() -> String {
    // Avoid pulling uuid into CLI deps just for default session IDs.
    format!(
        "sess-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    )
}

// Re-export config error for doc clarity.
#[allow(dead_code)]
fn _config_error_type_used(_: ConfigError) {}

#[allow(dead_code)]
fn _provider_config_used(_: AiProviderConfig) {}
