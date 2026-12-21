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
use deep_eye_engine::ai::{BountyConfig, TriageConfig};
use deep_eye_engine::engine::EngineConfigView;
use deep_eye_engine::{formats, ScanEngine};
use deep_eye_mcp::{McpClient, McpPermissions, StdioMcpClient};
use deep_eye_skills::SkillLoader;
use deep_eye_tools::{
    AllowListPolicy, AuditLog, HttpGetTool, ScopeCheckTool, ScopeToolPolicy, TechDetectTool,
    ToolPolicy, ToolRegistry,
};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "deep-eye", version, about = "Deep Eye (Rust migration CLI)")]
struct Cli {
    /// Target URL to scan (Python CLI parity). When provided without a subcommand, runs a scan.
    #[arg(short = 'u', long = "url", global = true)]
    url: Option<String>,
    #[arg(
        short = 'c',
        long = "config",
        global = true,
        default_value = "config/config.yaml"
    )]
    config: PathBuf,
    #[arg(short = 'v', long = "verbose", global = true)]
    verbose: bool,
    /// Disable ASCII banner (accepted for Python CLI parity)
    #[arg(long = "no-banner", global = true)]
    no_banner: bool,
    /// Comma-separated report formats (html,pdf,json,sarif,junit,csv,xlsx)
    #[arg(long = "formats", global = true)]
    formats: Option<String>,
    /// Diff two scan JSON files instead of scanning
    #[arg(long = "diff", global = true, num_args = 2, value_names = ["BASELINE", "CURRENT"])]
    diff: Option<Vec<String>>,
    #[arg(long = "diff-output", global = true)]
    diff_output: Option<String>,
    #[arg(long = "diff-format", global = true, default_value = "html")]
    diff_format: String,
    /// After scan, only keep findings new vs baseline JSON
    #[arg(long = "retest-new", global = true)]
    retest_new: Option<String>,
    /// Natural-language scope string
    #[arg(long = "scope-nl", global = true)]
    scope_nl: Option<String>,
    /// Run interactive config setup wizard and exit
    #[arg(long = "setup", global = true)]
    setup: bool,
    #[arg(long = "setup-force", global = true)]
    setup_force: bool,
    /// Kept for Python CLI parity: JSON output where supported
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<Commands>,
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
    /// Vuln DB: export/import/sync offline intelligence
    Vulndb(VulndbArgs),
    /// Scan a target (Python CLI parity: -u, --formats, --retest-new, --scope-nl)
    Scan(ScanArgs),
    /// Run offline/container tool wrappers
    Tools(ToolsArgs),
    /// Inspect the auto-registered module/skill catalog available to skills and agents
    Catalog(CatalogArgs),
    /// Inspect or curate the self-improving brain (cross-session lessons)
    Brain(BrainArgs),
}

#[derive(clap::Args, Debug)]
struct BrainArgs {
    #[command(subcommand)]
    action: BrainAction,
}

#[derive(Subcommand, Debug)]
enum BrainAction {
    /// Show lesson totals and the top lessons by score
    Stats {
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Brain SQLite path (default: from config, else the per-user data dir)
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// List lessons, optionally filtered by scope
    List {
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Record an observation by hand (scope, action, hit or miss)
    Record {
        /// Scope label, e.g. nginx/1.25.3
        scope: String,
        /// Action that did or did not work, e.g. nuclei
        action: String,
        /// true if it worked, false if it did not
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        worked: bool,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Drop a lesson from the brain
    Forget {
        /// Lesson id (`deep-eye brain list` prints it)
        id: String,
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[derive(clap::Args, Debug)]
struct CatalogArgs {
    #[command(subcommand)]
    action: CatalogAction,
}

#[derive(Subcommand, Debug)]
enum CatalogAction {
    /// List auto-registered modules (JSON)
    Modules,
    /// Show skills with readiness against the registered catalog
    Skills,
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
    /// Brain scope label for cross-session lessons, e.g. `nginx/1.25.3`.
    /// Omit to run without learning.
    #[arg(long)]
    brain_scope: Option<String>,
}

#[derive(clap::Args, Debug)]
struct McpArgs {
    #[command(subcommand)]
    action: McpAction,
}

#[derive(Subcommand, Debug)]
enum McpAction {
    /// Run as an MCP server over stdio (JSON-RPC 2.0)
    Serve,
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
    /// Print provider compatibility status (all Python providers)
    Providers,
}

#[derive(clap::Args, Debug)]
struct VulndbArgs {
    #[command(subcommand)]
    action: VulndbAction,
}

#[derive(Subcommand, Debug)]
enum VulndbAction {
    /// Show built-in offline CVE seed entries (JSON)
    Seed,
    /// Correlate a technology against the offline schema in memory (smoke)
    Correlate { name: String, version: String },
    /// Export vuln references for a CVE id
    Links { cve_id: String },
    /// Query the offline attack-chain knowledge base (JSON)
    Chains {
        /// Match a technology product/vendor (case-insensitive substring)
        #[arg(long)]
        tech: Option<String>,
        /// Match a CVE id
        #[arg(long)]
        cve: Option<String>,
        /// Match a chain category (e.g. web-framework, cloud)
        #[arg(long)]
        category: Option<String>,
    },
    /// Export detected/external technologies as a CycloneDX 1.5 JSON SBOM
    Inventory {
        /// Path to technologies JSON (array or {"technologies":[...]})
        input: PathBuf,
        /// Output format (json)
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Sync global CVE feeds (NVD 2.0, CISA KEV, FIRST EPSS) into the local catalog
    Sync {
        /// Source to sync (nvd, kev, epss, or all in that order)
        #[arg(long, value_enum)]
        source: VulndbSource,
        /// Lookback window in days (NVD lastModStartDate, clamped to <= 120)
        #[arg(long, default_value_t = 120)]
        days: u32,
        /// Read a recorded payload from PATH instead of the network (offline tests)
        #[arg(long)]
        offline_fixture: Option<PathBuf>,
        /// SQLite catalog path
        #[arg(long, default_value = "data/cve_catalog.db")]
        catalog: PathBuf,
    },
    /// Show per-source catalog status as JSON
    Status {
        /// SQLite catalog path
        #[arg(long, default_value = "data/cve_catalog.db")]
        catalog: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum VulndbSource {
    Nvd,
    Kev,
    Epss,
    All,
}

#[derive(clap::Args, Debug)]
struct ScanArgs {
    /// Target URL
    #[arg(short = 'u', long = "url")]
    url: Option<String>,
    /// Report formats (comma separated)
    #[arg(long = "formats")]
    formats: Option<String>,
    /// Output directory
    #[arg(long = "output-dir", default_value = "reports")]
    output_dir: String,
    /// Keep only findings new vs baseline JSON
    #[arg(long = "retest-new")]
    retest_new: Option<String>,
    /// Natural-language scope
    #[arg(long = "scope-nl")]
    scope_nl: Option<String>,
    /// Print JSON results to stdout instead of writing only reports
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args, Debug)]
struct ToolsArgs {
    #[command(subcommand)]
    action: ToolsAction,
}

#[derive(Subcommand, Debug)]
enum ToolsAction {
    /// List container-backed Kali tools (no host binaries)
    List,
    /// Run a container-backed tool version smoke inside the Kali image
    Version { tool: String },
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
    // Python CLI parity top-level modes first
    if let Some(diff_files) = &cli.diff {
        return cmd_diff(&cli, diff_files);
    }
    if cli.setup || cli.setup_force {
        let args = OnboardArgs {
            non_interactive: !std::io::stdin().is_terminal(),
            force: cli.setup_force,
            provider: "orvex".into(),
            model: None,
            base_url: None,
            scope_hosts: None,
            skill_dirs: Vec::new(),
        };
        return cmd_onboard(&cli.config, args);
    }
    match cli.command {
        Some(Commands::Onboard(args)) => cmd_onboard(&cli.config, args),
        Some(Commands::Agent(args)) => rt.block_on(cmd_agent(&cli.config, args)),
        Some(Commands::Mcp(args)) => rt.block_on(cmd_mcp(&cli.config, args)),
        Some(Commands::Skills(args)) => cmd_skills(&cli.config, args),
        Some(Commands::Config(args)) => cmd_config(&cli.config, args),
        Some(Commands::Vulndb(args)) => cmd_vulndb(args),
        Some(Commands::Scan(args)) => {
            let cli2 = Cli {
                url: None,
                config: cli.config.clone(),
                verbose: cli.verbose,
                no_banner: cli.no_banner,
                formats: cli.formats.clone(),
                diff: None,
                diff_output: None,
                diff_format: cli.diff_format.clone(),
                retest_new: cli.retest_new.clone(),
                scope_nl: cli.scope_nl.clone(),
                setup: false,
                setup_force: false,
                json: cli.json,
                command: None,
            };
            rt.block_on(cmd_scan(&cli2, args))
        }
        Some(Commands::Tools(args)) => cmd_tools(args),
        Some(Commands::Catalog(args)) => cmd_catalog(&cli.config, args),
        Some(Commands::Brain(args)) => cmd_brain(&cli.config, args),
        None => {
            if cli.url.is_some() {
                let args = ScanArgs {
                    url: cli.url.clone(),
                    formats: cli.formats.clone(),
                    output_dir: "reports".into(),
                    retest_new: cli.retest_new.clone(),
                    scope_nl: cli.scope_nl.clone(),
                    json: cli.json,
                };
                rt.block_on(cmd_scan(&cli, args))
            } else {
                bail!("no target provided; use -u <url> or a subcommand (try --help)")
            }
        }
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
            yaml = deep_eye_core::yaml::to_string(&local)
                .map_err(|e| anyhow::anyhow!(e.to_string()))
                .context("serialize config")?;
        }
    }
    // Ensure generated YAML re-parses against the same schema.
    let reparsed: AppConfig = deep_eye_core::yaml::from_str(&yaml)
        .and_then(deep_eye_core::yaml::from_value::<AppConfig>)
        .map_err(|e| anyhow::anyhow!("generated config failed to parse: {e}"))?;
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
                ConfigAction::Providers => unreachable!(),
            };
            println!("{}", config_summary(&cfg));
            Ok(())
        }
        ConfigAction::Providers => {
            let cfg = load_or_prompt_config(path)?;
            let statuses = deep_eye_engine::ai::provider_compat::provider_statuses(&cfg);
            println!("{}", serde_json::to_string_pretty(&statuses)?);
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
        McpAction::Serve => run_mcp_stdio_server(cfg).await?,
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
    registry.register(Arc::new(TechDetectTool));
    let registry = Arc::new(registry);
    let memory: Arc<dyn MemoryStore> = match cfg.memory_path.as_deref() {
        Some(p) if !p.is_empty() => Arc::new(
            SqliteMemory::open(p)
                .map_err(|e| anyhow::anyhow!("failed to open memory store {p}: {e}"))?,
        ),
        _ => Arc::new(SqliteMemory::in_memory().map_err(|e| anyhow::anyhow!(e))?),
    };
    let skills = Arc::new(skills_from_config(&cfg)?);
    // Runtime catalog: registered modules + host/container tools + configured MCP servers.
    let modules = deep_eye_engine::modules::registry();
    let tool_names = ["scope_check", "http_get", "tech_detect"]
        .into_iter()
        .map(String::from)
        .chain(
            deep_eye_tools::container::tool_specs()
                .into_iter()
                .map(|s| s.name),
        );
    let mcp_servers: Vec<String> = cfg.mcp_servers.iter().map(|m| m.name.clone()).collect();
    let catalog = deep_eye_skills::Catalog::new()
        .with_tools(tool_names)
        .with_modules(modules.ids().into_iter().map(|s| s.to_string()))
        .with_mcp(mcp_servers, Vec::<String>::new())
        .with_context(["http", "offline"]);
    // Brain: cross-session lessons keyed by the target's technology label, so
    // nothing target-identifying lands in the store.
    let brain: Arc<dyn deep_eye_core::brain::Brain> = match cfg.brain_path.as_deref() {
        Some(p) if !p.is_empty() => Arc::new(
            deep_eye_core::brain::SqliteBrain::open(p)
                .map_err(|e| anyhow::anyhow!("failed to open brain store {p}: {e}"))?,
        ),
        _ => Arc::new(deep_eye_core::brain::NullBrain),
    };
    let brain_scope = args.brain_scope.clone().unwrap_or_default();
    let mut agent = Agent::new(llm, registry, memory, Some(skills))
        .with_catalog(catalog)
        .with_modules(
            modules
                .ids()
                .into_iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        )
        .with_brain(brain, brain_scope);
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

fn cmd_diff(cli: &Cli, files: &[String]) -> Result<()> {
    if files.len() != 2 {
        bail!("--diff requires BASELINE and CURRENT JSON files");
    }
    let baseline =
        deep_eye_engine::diff::load_scan_json(&files[0]).map_err(|e| anyhow::anyhow!(e))?;
    let current =
        deep_eye_engine::diff::load_scan_json(&files[1]).map_err(|e| anyhow::anyhow!(e))?;
    let diff = deep_eye_engine::diff::diff_scans(&baseline, &current);
    let ext = match cli.diff_format.as_str() {
        "json" => "json",
        "csv" => "csv",
        _ => "html",
    };
    let out_path = cli
        .diff_output
        .clone()
        .unwrap_or_else(|| format!("reports/diff_{}.{}", chrono_stamp(), ext));
    if let Some(parent) = Path::new(&out_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let content = match ext {
        "json" => formats::render_diff_json(&diff),
        "csv" => formats::render_diff_csv(&diff),
        _ => formats::render_diff_html(&diff),
    };
    std::fs::write(&out_path, content)?;
    println!("Scan Diff Summary\n  Baseline: {} ({} vulns)\n  Current:  {} ({} vulns)\n  New: {}\n  Fixed: {}\n  Severity Changed: {}\n  Unchanged: {}\n  Net Delta: {}\nDiff report saved to: {}",
        files[0], diff.baseline.vuln_count, files[1], diff.current.vuln_count,
        diff.summary.new, diff.summary.fixed, diff.summary.severity_changed, diff.summary.unchanged, diff.summary.net_delta, out_path);
    Ok(())
}

fn chrono_stamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

async fn cmd_scan(cli: &Cli, args: ScanArgs) -> Result<()> {
    let cfg = load_or_prompt_config(&cli.config)?;
    let target = args
        .url
        .clone()
        .or_else(|| cfg.scanner.target_url.clone())
        .ok_or_else(|| anyhow::anyhow!("Target URL is required. Use -u <url>"))?;
    if !(target.starts_with("http://") || target.starts_with("https://")) {
        bail!("URL must start with http:// or https://");
    }
    let mut app = cfg.clone();
    if let Some(nl) = args.scope_nl.as_ref().or(cli.scope_nl.as_ref()) {
        deep_eye_engine::scope_nl::apply_nl_scope(&mut app.scope, nl);
    }
    let llm: Option<Arc<dyn deep_eye_ai::LlmProvider>> = {
        let router = build_router(&app, &env_lookup).map_err(|e| anyhow::anyhow!(e.to_string()))?;
        if router.provider_names().is_empty() {
            None
        } else {
            Some(Arc::new(router))
        }
    };
    let mut engine =
        ScanEngine::from_app_config(&target, &app, llm).map_err(|e| anyhow::anyhow!(e))?;
    // Apply engine config from YAML (full Python parity fields) when present.
    if let Ok(yaml) = std::fs::read_to_string(&cli.config) {
        if let Ok(value) = deep_eye_core::yaml::from_str(&yaml) {
            apply_engine_view_from_yaml(&mut engine.config, &value);
        }
    }
    let results = engine
        .scan(deep_eye_engine::ScanOptions {
            enable_recon: false,
            full_scan: false,
            quick_scan: false,
            scan_subdomains: false,
            scope_nl: args.scope_nl.clone().or(cli.scope_nl.clone()),
        })
        .await;
    let mut results = results;
    if let Some(baseline_path) = args.retest_new.as_ref().or(cli.retest_new.as_ref()) {
        let baseline =
            deep_eye_engine::diff::load_scan_json(baseline_path).map_err(|e| anyhow::anyhow!(e))?;
        let before = results.vulnerabilities.len();
        results = deep_eye_engine::engine::apply_retest_new(results, &baseline);
        eprintln!(
            "Retest-new: kept {}/{} new findings vs {}",
            results.vulnerabilities.len(),
            before,
            baseline_path
        );
    }
    let value = serde_json::to_value(&results)?;
    let formats_list: Vec<String> = args
        .formats
        .clone()
        .or(cli.formats.clone())
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_else(|| vec!["html".to_string(), "json".to_string()]);
    let stem = format!("deep_eye_{}", chrono_stamp());
    for (path, res) in engine
        .export(&value, &formats_list, &args.output_dir, &stem)
        .await
    {
        match res {
            Ok(()) => println!("report saved: {path}"),
            Err(e) => eprintln!("report failed {path}: {e}"),
        }
    }
    if args.json || cli.json {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!(
            "Target: {}\nVulnerabilities: {}\nURLs crawled: {}",
            results.target,
            results.vulnerabilities.len(),
            results.urls_crawled
        );
    }
    Ok(())
}

fn apply_engine_view_from_yaml(view: &mut EngineConfigView, value: &deep_eye_core::yaml::Value) {
    if let Some(vs) = value.get("vulnerability_scanner") {
        if let Some(checks) = vs.get("enabled_checks").and_then(|v| v.as_sequence()) {
            view.enabled_checks = checks
                .iter()
                .filter_map(|c| c.as_str().map(String::from))
                .collect();
        }
        if let Some(pg) = vs.get("payload_generation") {
            if let Some(b) = pg.get("use_ai").and_then(|v| v.as_bool()) {
                view.payload_generation.use_ai = b;
            }
            if let Some(b) = pg.get("use_payload_obfuscation").and_then(|v| v.as_bool()) {
                view.payload_generation.use_payload_obfuscation = b;
            }
            if let Some(b) = pg.get("context_aware").and_then(|v| v.as_bool()) {
                view.payload_generation.context_aware = b;
            }
            if let Some(b) = pg.get("cve_database").and_then(|v| v.as_bool()) {
                view.payload_generation.cve_database = b;
            }
        }
    }
    if let Some(r) = value.get("reporting") {
        if let Some(b) = r.get("dedupe").and_then(|v| v.as_bool()) {
            view.reporting_dedupe = b;
        }
    }
    if let Some(c) = value.get("compliance") {
        if let Some(b) = c.get("enabled").and_then(|v| v.as_bool()) {
            view.compliance_enabled = b;
        }
        if let Some(fw) = c.get("frameworks").and_then(|v| v.as_sequence()) {
            view.compliance_frameworks = fw
                .iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect();
        }
    }
    if let Some(s) = value.get("secrets_scanner") {
        if let Some(b) = s.get("enabled").and_then(|v| v.as_bool()) {
            view.secrets_enabled = b;
        }
        if let Some(e) = s.get("min_entropy").and_then(|v| v.as_f64()) {
            view.secrets_min_entropy = e;
        }
    }
    if let Some(o) = value.get("openapi") {
        if let Some(b) = o.get("enabled").and_then(|v| v.as_bool()) {
            view.openapi_enabled = b;
        }
        if let Some(src) = o.get("source").and_then(|v| v.as_str()) {
            view.openapi_source = src.to_string();
        }
    }
    if let Some(t) = value.get("templates") {
        if let Some(b) = t.get("enabled").and_then(|v| v.as_bool()) {
            view.templates_enabled = b;
        }
        if let Some(d) = t.get("template_directories").and_then(|v| v.as_sequence()) {
            view.template_directories = d
                .iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect();
        }
    }
    if let Some(p) = value.get("plugin_manager") {
        if let Some(b) = p.get("enabled").and_then(|v| v.as_bool()) {
            view.plugin_manager_enabled = b;
        }
        if let Some(d) = p.get("plugin_directory").and_then(|v| v.as_str()) {
            view.plugin_directory = d.to_string();
        }
    }
    if let Some(c) = value.get("captcha") {
        if let Some(b) = c.get("enabled").and_then(|v| v.as_bool()) {
            view.captcha_enabled = b;
        }
        if let Some(b) = c.get("skip_protected").and_then(|v| v.as_bool()) {
            view.captcha_skip_protected = b;
        }
    }
    if let Some(o) = value.get("oast") {
        if let Some(b) = o.get("enabled").and_then(|v| v.as_bool()) {
            view.oast_enabled = b;
        }
        if let Some(h) = o.get("host").and_then(|v| v.as_str()) {
            view.oast_host = h.to_string();
        }
        if let Some(p) = o.get("port").and_then(|v| v.as_u64()) {
            view.oast_port = p as u16;
        }
    }
    if let Some(sc) = value.get("scanner") {
        if let Some(u) = sc.get("oast_callback_url").and_then(|v| v.as_str()) {
            view.oast_callback_url = u.to_string();
        }
    }
    if let Some(t) = value.get("ai_triage") {
        if let Some(b) = t.get("enabled").and_then(|v| v.as_bool()) {
            view.ai_triage.enabled = b;
        }
        if let Some(b) = t.get("drop_false_positives").and_then(|v| v.as_bool()) {
            view.ai_triage.drop_false_positives = b;
        }
        if let Some(m) = t.get("min_severity").and_then(|v| v.as_str()) {
            view.ai_triage.min_severity = m.to_string();
        }
    }
    if let Some(b) = value.get("bug_bounty") {
        if let Some(e) = b.get("enabled").and_then(|v| v.as_bool()) {
            view.bug_bounty.enabled = e;
        }
        if let Some(f) = b.get("format").and_then(|v| v.as_str()) {
            view.bug_bounty.format = f.to_string();
        }
        if let Some(m) = b.get("min_severity").and_then(|v| v.as_str()) {
            view.bug_bounty.min_severity = m.to_string();
        }
        if let Some(d) = b.get("output_directory").and_then(|v| v.as_str()) {
            view.bug_bounty.output_directory = d.to_string();
        }
    }
    if let Some(e) = value.get("evidence_summary") {
        if let Some(b) = e.get("enabled").and_then(|v| v.as_bool()) {
            view.evidence_summary_enabled = b;
        }
        if let Some(m) = e.get("min_severity").and_then(|v| v.as_str()) {
            view.evidence_summary_min_severity = m.to_string();
        }
        if let Some(n) = e.get("max_findings").and_then(|v| v.as_u64()) {
            view.evidence_summary_max_findings = n as usize;
        }
    }
    if let Some(f) = value.get("fp_replay") {
        if let Some(b) = f.get("enabled").and_then(|v| v.as_bool()) {
            view.fp_replay_enabled = b;
        }
    }
    if let Some(p) = value.get("ai_planner") {
        if let Some(b) = p.get("enabled").and_then(|v| v.as_bool()) {
            view.ai_planner_enabled = b;
        }
    }
    if let Some(id) = value.get("idor") {
        if let Some(n) = id.get("max_swaps").and_then(|v| v.as_u64()) {
            view.idor_max_swaps = n as usize;
        }
    }
    if let Some(j) = value.get("jwt_deep") {
        if let Some(w) = j.get("weak_secrets").and_then(|v| v.as_sequence()) {
            view.jwt_deep_weak_secrets = w
                .iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect();
        }
    }
    if let Some(s) = value.get("stored_xss") {
        if let Some(m) = s.get("marker").and_then(|v| v.as_str()) {
            view.stored_xss_marker = m.to_string();
        }
    }
    if let Some(r) = value.get("rate_limiting") {
        if let Some(rps) = r.get("requests_per_second").and_then(|v| v.as_f64()) {
            view.rate_limit_rps = rps;
        }
    }
    if let Some(p) = value.get("passive_mode") {
        if let Some(b) = p.get("enabled").and_then(|v| v.as_bool()) {
            view.passive_mode = b;
        }
    }
    if let Some(e) = value.get("experimental") {
        if let Some(b) = e.get("enabled").and_then(|v| v.as_bool()) {
            view.experimental_enabled = b;
        }
    }
    if let Some(n) = value.get("notifications") {
        if let Ok(cfg) = serde_json::from_value::<deep_eye_engine::notify::NotificationsConfig>(
            serde_json::to_value(n).unwrap_or(serde_json::Value::Null),
        ) {
            view.notifications = cfg;
        }
    }
    if let Some(m) = value.get("mobile") {
        if let Some(b) = m.get("enabled").and_then(|v| v.as_bool()) {
            view.mobile_enabled = b;
        }
        if let Some(pl) = m.get("platform").and_then(|v| v.as_str()) {
            view.mobile_platform = pl.to_string();
        }
        if let Some(pkg) = m
            .get("package_name")
            .or_else(|| m.get("package"))
            .and_then(|v| v.as_str())
        {
            view.mobile_package = pkg.to_string();
        }
        if let Some(a) = m
            .get("artifact_path")
            .or_else(|| m.get("artifact"))
            .and_then(|v| v.as_str())
        {
            view.mobile_artifact = a.to_string();
        }
    }
    if let Some(r) = value.get("reconnaissance") {
        if let Some(m) = r.get("enabled_modules").and_then(|v| v.as_sequence()) {
            view.recon.enabled_modules = m
                .iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect();
        }
    }
    let _ = (BountyConfig::default(), TriageConfig::default());
}

fn cmd_vulndb(args: VulndbArgs) -> Result<()> {
    match args.action {
        VulndbAction::Seed => {
            let entries = deep_eye_engine::cve::builtin_seed_entries();
            println!("{}", serde_json::to_string_pretty(&entries)?);
        }
        VulndbAction::Correlate { name, version } => {
            let tech = deep_eye_core::normalize_technology(
                &name,
                Some(&version),
                deep_eye_core::tech::EvidenceMethod::Banner,
            );
            let conn = deep_eye_core::vuln::open_in_memory()
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let results = deep_eye_core::vuln::correlate(&conn, &tech)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({"technology": tech, "correlations": results})
                )?
            );
        }
        VulndbAction::Links { cve_id } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&deep_eye_engine::cve::attach_reference_links(
                    &cve_id
                ))?
            );
        }
        VulndbAction::Chains {
            tech,
            cve,
            category,
        } => {
            let category = category
                .map(|c| c.parse::<deep_eye_engine::attack_chains::Category>())
                .transpose()
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let kb = deep_eye_engine::attack_chains::AttackChainKb::load_default();
            let chains = kb.filter(tech.as_deref(), cve.as_deref(), category);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "count": chains.len(),
                    "errors": kb.errors(),
                    "chains": chains,
                }))?
            );
        }
        VulndbAction::Inventory { input, format } => {
            if !format.eq_ignore_ascii_case("json") {
                bail!("unsupported inventory format `{format}` (supported: json)");
            }
            let raw = std::fs::read_to_string(&input)
                .with_context(|| format!("failed to read inventory input {}", input.display()))?;
            let technologies = formats::cyclonedx::parse_inventory_json(&raw)
                .with_context(|| format!("invalid inventory JSON in {}", input.display()))?;
            println!("{}", formats::cyclonedx::build_cyclonedx(&technologies));
        }
        VulndbAction::Sync {
            source,
            days,
            offline_fixture,
            catalog,
        } => cmd_vulndb_sync(source, days, offline_fixture.as_deref(), &catalog)?,
        VulndbAction::Status { catalog } => cmd_vulndb_status(&catalog)?,
    }
    Ok(())
}

fn cmd_vulndb_sync(
    source: VulndbSource,
    days: u32,
    offline_fixture: Option<&Path>,
    catalog: &Path,
) -> Result<()> {
    use deep_eye_cve::source::{
        self, Fetcher, FileFetcher, HttpFetcher, Source, SyncOptions, SystemClock, Throttle,
    };
    if let Some(parent) = catalog.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create catalog dir {}", parent.display()))?;
        }
    }
    let conn = deep_eye_cve::open(catalog)
        .map_err(|e| anyhow::anyhow!("failed to open catalog {}: {e}", catalog.display()))?;
    let has_key = std::env::var("NVD_API_KEY")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let file_fetcher;
    let http_fetcher;
    let fetcher: &dyn Fetcher = if let Some(path) = offline_fixture {
        file_fetcher = FileFetcher::new(path);
        &file_fetcher
    } else {
        http_fetcher = HttpFetcher::new(std::env::var("NVD_API_KEY").ok())
            .map_err(|e| anyhow::anyhow!("failed to build HTTP fetcher: {e}"))?;
        &http_fetcher
    };
    let clock = SystemClock;
    let mut throttle = Throttle::nvd(has_key);
    let selected: Vec<&dyn Source> = source::ALL
        .iter()
        .copied()
        .filter(|src| match source {
            VulndbSource::All => true,
            VulndbSource::Nvd => src.id() == "nvd",
            VulndbSource::Kev => src.id() == "kev",
            VulndbSource::Epss => src.id() == "epss",
        })
        .collect();
    let mut out = Vec::new();
    let mut failed = Vec::new();
    for src in &selected {
        let mut opts = SyncOptions {
            fetcher,
            clock: &clock,
            throttle: &mut throttle,
            days,
        };
        match src.sync(&conn, &mut opts) {
            Ok(summary) => {
                let mut v = serde_json::to_value(&summary)?;
                v["attribution"] = serde_json::json!(src.attribution());
                out.push(v);
            }
            Err(err) => {
                eprintln!("{}: sync failed: {err}", src.id());
                failed.push(format!("{}: {err}", src.id()));
            }
        }
    }
    println!("{}", serde_json::to_string_pretty(&out)?);
    for src in &selected {
        eprintln!("{}", src.attribution());
    }
    if !failed.is_empty() {
        bail!("vulndb sync failed: {}", failed.join("; "));
    }
    Ok(())
}

fn cmd_vulndb_status(catalog: &Path) -> Result<()> {
    use deep_eye_cve::source::{self, Clock, SystemClock};
    if let Some(parent) = catalog.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create catalog dir {}", parent.display()))?;
        }
    }
    let conn = deep_eye_cve::open(catalog)
        .map_err(|e| anyhow::anyhow!("failed to open catalog {}: {e}", catalog.display()))?;
    let rows = source::status(&conn, SystemClock.now_ms())
        .map_err(|e| anyhow::anyhow!("failed to read catalog status: {e}"))?;
    println!("{}", serde_json::to_string_pretty(&rows)?);
    for row in &rows {
        if let Some(attr) = &row.attribution {
            eprintln!("{attr}");
        }
    }
    Ok(())
}

fn cmd_tools(args: ToolsArgs) -> Result<()> {
    match args.action {
        ToolsAction::List => {
            let specs = deep_eye_tools::container::tool_specs();
            println!("{}", serde_json::to_string_pretty(&specs)?);
        }
        ToolsAction::Version { tool } => {
            if deep_eye_tools::container::metadata(&tool).is_none() {
                bail!("unknown container tool: {tool}");
            }
            let mut rt = deep_eye_tools::container::ContainerRuntime::new();
            rt.network = "none".into();
            let scope = ScopePolicy::from_config(&deep_eye_core::scope::ScopeConfig {
                enabled: false,
                allow_private_networks: true,
                ..Default::default()
            })
            .map_err(|e| anyhow::anyhow!(e))?;
            let vargs: Vec<String> = deep_eye_tools::container::version_args(&tool)
                .unwrap_or(&[])
                .iter()
                .map(|s| s.to_string())
                .collect();
            let out = rt
                .run(
                    &scope,
                    &tool,
                    "localhost",
                    &vargs,
                    Some(Duration::from_secs(30)),
                )
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            println!(
                "stdout:\n{}\nstderr:\n{}\nstatus: {:?}",
                out.stdout, out.stderr, out.status
            );
        }
    }
    Ok(())
}

// ---------------- MCP server mode (stdio JSON-RPC) ----------------

struct EngineMcpServer {
    scope: Option<ScopePolicy>,
    config: AppConfig,
    engine: Option<ScanEngine>,
}

#[async_trait::async_trait]
impl deep_eye_mcp::McpServer for EngineMcpServer {
    async fn list_tools(&self) -> Result<Vec<deep_eye_mcp::McpToolInfo>, deep_eye_mcp::McpError> {
        let mut tools = vec![
            deep_eye_mcp::McpToolInfo {
                name: "scope_check".into(),
                description: "Check URL against configured scope policy".into(),
                input_schema: serde_json::json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}),
            },
            deep_eye_mcp::McpToolInfo {
                name: "http_get".into(),
                description: "Fetch in-scope URL with HTTP GET".into(),
                input_schema: serde_json::json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}),
            },
            deep_eye_mcp::McpToolInfo {
                name: "scan_url_checks".into(),
                description: "Run configured Rust engine checks on a single in-scope URL".into(),
                input_schema: serde_json::json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}),
            },
            deep_eye_mcp::McpToolInfo {
                name: "dedupe_findings".into(),
                description: "Deduplicate findings by fingerprint".into(),
                input_schema: serde_json::json!({"type":"object","properties":{"vulnerabilities":{"type":"array"}},"required":["vulnerabilities"]}),
            },
            deep_eye_mcp::McpToolInfo {
                name: "compliance_map".into(),
                description: "Map finding type to compliance controls".into(),
                input_schema: serde_json::json!({"type":"object","properties":{"vuln_type":{"type":"string"}},"required":["vuln_type"]}),
            },
            deep_eye_mcp::McpToolInfo {
                name: "payload_generate".into(),
                description: "Generate default payloads for a category (authorized testing)".into(),
                input_schema: serde_json::json!({"type":"object","properties":{"attack":{"type":"string"}},"required":["attack"]}),
            },
            deep_eye_mcp::McpToolInfo {
                name: "skills_list".into(),
                description: "List available skills metadata".into(),
                input_schema: serde_json::json!({"type":"object"}),
            },
            deep_eye_mcp::McpToolInfo {
                name: "cve_links".into(),
                description: "Return NVD/Exploit-DB/GitHub links for CVE id".into(),
                input_schema: serde_json::json!({"type":"object","properties":{"cve_id":{"type":"string"}},"required":["cve_id"]}),
            },
        ];
        for s in deep_eye_tools::container::tool_specs() {
            tools.push(deep_eye_mcp::McpToolInfo {
                name: s.name,
                description: format!("{} [container-backed {}]", s.description, s.runtime),
                input_schema: s.input_schema,
            });
        }
        let _ = &self.config;
        Ok(tools)
    }

    async fn call_tool(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<serde_json::Value, deep_eye_mcp::McpError> {
        match name {
            "scope_check" => {
                let url = arguments
                    .get("url")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| deep_eye_mcp::McpError::Protocol("url required".into()))?;
                match &self.scope {
                    Some(s) => match s.check(url) {
                        Ok(_) => Ok(serde_json::json!({"url": url, "allowed": true})),
                        Err(reason) => {
                            Ok(serde_json::json!({"url": url, "allowed": false, "reason": reason}))
                        }
                    },
                    None => Ok(
                        serde_json::json!({"url": url, "allowed": false, "reason": "no scope configured (fail closed)"}),
                    ),
                }
            }
            "http_get" => {
                let url = arguments
                    .get("url")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| deep_eye_mcp::McpError::Protocol("url required".into()))?;
                let Some(scope) = &self.scope else {
                    return Err(deep_eye_mcp::McpError::Denied(
                        "no scope configured (fail closed)".into(),
                    ));
                };
                scope.check(url).map_err(deep_eye_mcp::McpError::Denied)?;
                let engine = self.engine.as_ref().ok_or_else(|| {
                    deep_eye_mcp::McpError::Transport("engine unavailable".into())
                })?;
                let resp = engine
                    .http
                    .get(url, None)
                    .await
                    .map_err(|e| deep_eye_mcp::McpError::Transport(e.to_string()))?;
                Ok(
                    serde_json::json!({"url": url, "status": resp.status, "headers": resp.headers, "body_preview": resp.body.chars().take(2048).collect::<String>()}),
                )
            }
            "scan_url_checks" => {
                let url = arguments
                    .get("url")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| deep_eye_mcp::McpError::Protocol("url required".into()))?;
                let engine = self.engine.as_ref().ok_or_else(|| {
                    deep_eye_mcp::McpError::Transport("engine unavailable".into())
                })?;
                let r = engine
                    .scan(deep_eye_engine::ScanOptions {
                        quick_scan: true,
                        ..Default::default()
                    })
                    .await;
                let _ = url;
                Ok(
                    serde_json::json!({"target": r.target, "vulnerabilities": r.vulnerabilities, "severity_summary": r.severity_summary}),
                )
            }
            "dedupe_findings" => {
                let vulns: Vec<deep_eye_engine::Vuln> = arguments
                    .get("vulnerabilities")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                let out = deep_eye_engine::diff::dedupe_findings(vulns, true);
                Ok(serde_json::json!({"vulnerabilities": out}))
            }
            "compliance_map" => {
                let vt = arguments
                    .get("vuln_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                Ok(
                    serde_json::json!({"vuln_type": vt, "controls": deep_eye_engine::compliance::map_vuln(vt, "", &[])}),
                )
            }
            "payload_generate" => {
                let attack = arguments
                    .get("attack")
                    .and_then(|v| v.as_str())
                    .unwrap_or("xss");
                let bundle = deep_eye_engine::ai::default_payloads(&Default::default());
                Ok(serde_json::json!({"attack": attack, "payloads": bundle.get(attack)}))
            }
            "skills_list" => {
                let mut loader = SkillLoader::from_config_dirs(&self.config.skill_directories);
                let _ = loader.discover();
                Ok(serde_json::json!({"skills": loader.list()}))
            }
            "cve_links" => {
                let id = arguments
                    .get("cve_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                Ok(serde_json::json!(
                    deep_eye_engine::cve::attach_reference_links(id)
                ))
            }
            other => {
                if deep_eye_tools::container::metadata(other).is_some() {
                    let target = arguments
                        .get("target")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            deep_eye_mcp::McpError::Protocol("target required".into())
                        })?;
                    let Some(scope) = &self.scope else {
                        return Err(deep_eye_mcp::McpError::Denied(
                            "no scope configured (fail closed)".into(),
                        ));
                    };
                    let extra: Vec<String> = arguments
                        .get("args")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    let rt = deep_eye_tools::container::ContainerRuntime::new();
                    let out = rt
                        .run(scope, other, target, &extra, None)
                        .map_err(|e| deep_eye_mcp::McpError::Denied(e.to_string()))?;
                    Ok(
                        serde_json::json!({"tool": other, "status": out.status, "stdout": out.stdout, "stderr": out.stderr, "timed_out": out.timed_out}),
                    )
                } else {
                    Err(deep_eye_mcp::McpError::Denied(format!(
                        "unknown MCP tool: {name}"
                    )))
                }
            }
        }
    }
}

async fn run_mcp_stdio_server(cfg: AppConfig) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let scope = ScopePolicy::from_config(&cfg.scope).map_err(|e| anyhow::anyhow!(e))?;
    let mut engine = ScanEngine::from_app_config(
        cfg.scanner
            .target_url
            .clone()
            .unwrap_or_else(|| "https://example.invalid".into()),
        &cfg,
        None,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    engine.config.enabled_checks = deep_eye_engine::engine::default_enabled_checks();
    let server = EngineMcpServer {
        scope: Some(scope),
        config: cfg,
        engine: Some(engine),
    };
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = reader.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<deep_eye_mcp::JsonRpcRequest>(trimmed) else {
            continue;
        };
        let resp = deep_eye_mcp::handle_server_request(&server, &req).await;
        let frame =
            deep_eye_mcp::encode_message(&resp).map_err(|e| anyhow::anyhow!(e.to_string()))?;
        stdout.write_all(frame.as_bytes()).await?;
        stdout.flush().await?;
        if req.method == "shutdown" || req.method == "exit" {
            break;
        }
    }
    Ok(())
}

/// Resolve the brain SQLite path: explicit flag, then config, then the default.
fn brain_path_for(config_path: &Path, explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    // Missing or invalid config falls back to the documented default rather than
    // failing: `brain stats` should work on a fresh checkout.
    deep_eye_core::config::AppConfig::load_from_path(config_path, &env_lookup)
        .ok()
        .and_then(|cfg| cfg.brain_path)
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data/brain.db"))
}

fn cmd_brain(config_path: &Path, args: BrainArgs) -> Result<()> {
    use deep_eye_core::brain::{Brain, LessonKind, SqliteBrain};
    match args.action {
        BrainAction::Stats { limit, path } => {
            let path = brain_path_for(config_path, path);
            let brain = SqliteBrain::open(&path)
                .map_err(|e| anyhow::anyhow!("open brain {}: {e}", path.display()))?;
            let stats = brain.stats().map_err(|e| anyhow::anyhow!(e.to_string()))?;
            println!("brain: {}", path.display());
            println!("lessons: {}", stats.lessons);
            println!("hits: {}", stats.hits);
            println!("misses: {}", stats.misses);
            for (kind, n) in &stats.by_kind {
                println!("  {kind}: {n}");
            }
            let top = brain
                .top(limit)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            if !top.is_empty() {
                println!("\ntop {limit}:");
                let now = deep_eye_core::timeutil::Timestamp::now();
                for l in &top {
                    println!(
                        "  {:.3}  [{}] {} -> {}  ({}/{})",
                        l.score(&now),
                        l.kind.as_str(),
                        l.scope,
                        l.action,
                        l.hits,
                        l.hits + l.misses
                    );
                }
            }
        }
        BrainAction::List { scope, limit, path } => {
            let path = brain_path_for(config_path, path);
            let brain = SqliteBrain::open(&path)
                .map_err(|e| anyhow::anyhow!("open brain {}: {e}", path.display()))?;
            let lessons = match scope.as_deref() {
                Some(s) => brain
                    .recall(s, limit)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?,
                None => brain
                    .top(limit)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?,
            };
            println!("{}", serde_json::to_string_pretty(&lessons)?);
        }
        BrainAction::Record {
            scope,
            action,
            worked,
            note,
            path,
        } => {
            let path = brain_path_for(config_path, path);
            let brain = SqliteBrain::open(&path)
                .map_err(|e| anyhow::anyhow!("open brain {}: {e}", path.display()))?;
            let lesson = brain
                .record(LessonKind::ToolEfficacy, &scope, &action, worked, &note)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            println!(
                "recorded {} -> {} (hits {}, misses {})",
                lesson.scope, lesson.action, lesson.hits, lesson.misses
            );
        }
        BrainAction::Forget { id, path } => {
            let path = brain_path_for(config_path, path);
            let brain = SqliteBrain::open(&path)
                .map_err(|e| anyhow::anyhow!("open brain {}: {e}", path.display()))?;
            if brain
                .forget(&id)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?
            {
                println!("forgot {id}");
            } else {
                println!("no lesson with id {id}");
            }
        }
    }
    Ok(())
}

fn cmd_catalog(config_path: &Path, args: CatalogArgs) -> Result<()> {
    let modules = deep_eye_engine::modules::registry();
    match args.action {
        CatalogAction::Modules => {
            println!("{}", serde_json::to_string_pretty(&modules.list())?);
        }
        CatalogAction::Skills => {
            let cfg = load_or_prompt_config(config_path)?;
            let mut loader = skills_from_config(&cfg)?;
            // Build the runtime catalog from the module registry + container tools + MCP config.
            let tool_names = ["scope_check", "http_get", "tech_detect"]
                .into_iter()
                .map(String::from)
                .chain(
                    deep_eye_tools::container::tool_specs()
                        .into_iter()
                        .map(|s| s.name),
                );
            let mut catalog = deep_eye_skills::Catalog::new()
                .with_tools(tool_names)
                .with_modules(modules.ids().into_iter().map(|s| s.to_string()))
                .with_context(["http", "offline"]);
            // Knowledge available to skills: repo docs plus attack-chain corpus refs.
            let chain_kb = deep_eye_engine::attack_chains::AttackChainKb::load_default();
            let chain_refs: Vec<String> = chain_kb
                .chains()
                .iter()
                .flat_map(|c| {
                    c.tech_stack.iter().map(|t| {
                        format!(
                            "attack_chains:{}",
                            t.product.to_ascii_lowercase().replace(' ', "-")
                        )
                    })
                })
                .collect();
            catalog = catalog.with_knowledge(chain_refs);
            let mcp_servers: Vec<String> = cfg.mcp_servers.iter().map(|m| m.name.clone()).collect();
            catalog = catalog.with_mcp(mcp_servers, Vec::<String>::new());
            let warnings = loader.validate(&catalog);
            for w in warnings {
                eprintln!("warning: {w}");
            }
            let report = loader.readiness_report();
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}
