//! Interactive Ratatui console for Deep Eye (codename Kagura).
//!
//! The renderer is pure over [`App`] so it can be tested with Ratatui's
//! `TestBackend`. All command execution happens on the Tokio runtime and sends
//! progress back over a channel; secrets are redacted before they reach UI state.

use crate::{AgentArgs, AppConfig, Cli, ScanArgs};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use deep_eye_agent::{AgentEvent, AgentReport};
use deep_eye_core::config::ORVEX_API_KEY_ENV;
use deep_eye_core::redact::SecretRedactor;
use deep_eye_engine::ScanResults;
use deep_eye_tools::container::{docker_bin, docker_status, DockerStatus, DEFAULT_CONTAINERS};
use ratatui::{
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Clear, Gauge, List, ListItem, ListState, Paragraph, Scrollbar,
        ScrollbarOrientation, ScrollbarState, Tabs, Wrap,
    },
    Frame,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{self, UnboundedSender};
use unicode_segmentation::UnicodeSegmentation;

const ACCENT: Color = Color::Cyan;
const CODENAME: Color = Color::Magenta;

/// FIGlet-style block banner for `DEEP-EYE`.
const FIGLET: [&str; 5] = [
    r" ____  _____ _____ ____      _____ __   __ _____ ",
    r"|  _ \| ____| ____|  _ \    | ____|\ \ / /| ____|",
    r"| | | |  _| |  _| | |_) |   |  _|   \ V / |  _|  ",
    r"| |_| | |___| |___|  __/    | |___   | |  | |___ ",
    r"|____/|_____|_____|_|       |____/   |_|  |_____|",
];

const COMMANDS: &[(&str, &str)] = &[
    ("/help", "Commands and keybindings"),
    ("/status", "Config, Docker, and usage"),
    ("/model", "Configured model"),
    ("/agent ", "Run ReAct agent loop (dry-run, 6 steps)"),
    ("/agents", "Open agent/sub-agent ReAct detail"),
    ("/scan ", "Run a scan against an allowed URL"),
    ("/docker", "Refresh Docker status"),
    ("/clear", "Clear output"),
    ("/exit", "Quit"),
];

const HELP: &str = "/agent <goal>  run agent (dry-run, 6 steps)\n\
/agents [id]   open agent/sub-agent ReAct detail\n\
/scan <url>    run scan\n\
/status        config, Docker, and usage status\n\
/model         configured model\n\
/docker        refresh Docker status\n\
/clear         clear output\n\
/help          this help\n\
/exit, /quit   quit\n\
Keys: Enter send · Tab complete · Up/Down palette/history · PgUp/PgDn scroll · F1 output · F2 agents · Ctrl+C quit";

#[derive(Default)]
struct Editor {
    text: String,
    cursor: usize,
}

impl Editor {
    fn set_text(&mut self, text: impl Into<String>) {
        self.text = text.into();
        self.cursor = self.text.len();
    }
    fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
    }
    fn insert(&mut self, c: char) {
        self.text.insert(self.cursor, c);
        self.cursor += c.len_utf8();
    }
    fn prev_boundary(&self) -> Option<usize> {
        self.text[..self.cursor]
            .grapheme_indices(true)
            .next_back()
            .map(|(i, _)| i)
    }
    fn next_boundary(&self) -> usize {
        self.text[self.cursor..]
            .graphemes(true)
            .next()
            .map(|g| self.cursor + g.len())
            .unwrap_or(self.text.len())
    }
    fn backspace(&mut self) {
        if let Some(prev) = self.prev_boundary() {
            self.text.drain(prev..self.cursor);
            self.cursor = prev;
        }
    }
    fn delete(&mut self) {
        if self.cursor < self.text.len() {
            let next = self.next_boundary();
            self.text.drain(self.cursor..next);
        }
    }
    fn left(&mut self) {
        if let Some(prev) = self.prev_boundary() {
            self.cursor = prev;
        }
    }
    fn right(&mut self) {
        if self.cursor < self.text.len() {
            self.cursor = self.next_boundary();
        }
    }
    fn home(&mut self) {
        self.cursor = 0;
    }
    fn end(&mut self) {
        self.cursor = self.text.len();
    }
    fn kill_before_cursor(&mut self) {
        self.text.drain(..self.cursor);
        self.cursor = 0;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Output,
    Agents,
}

struct ReactStepView {
    step: u32,
    reason: String,
    action: String,
    is_tool: bool,
    observation: String,
    allowed: bool,
    done: bool,
    started: Instant,
    finished: Option<Instant>,
    tool_idx: Option<usize>,
}

struct AgentNode {
    id: String,
    parent: Option<String>,
    goal: String,
    depth: u8,
    max_steps: u32,
    current_step: u32,
    status: String,
    started: Instant,
    finished: Option<Instant>,
    summary: String,
    steps: Vec<ReactStepView>,
}

impl AgentNode {
    fn running(&self) -> bool {
        self.status == "running"
    }
}

struct ToolView {
    session_id: String,
    name: String,
    status: ToolStatus,
    started: Instant,
    elapsed_ms: Option<u64>,
    summary: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ToolStatus {
    Running,
    Allowed,
    Denied,
    Error,
}

#[derive(Default)]
struct LlmUsage {
    calls: u64,
    prompt_tokens: u64,
    completion_tokens: u64,
    total_tokens: u64,
    missing_usage_calls: u64,
    model: String,
}

struct ScanGraph {
    target: String,
    findings: Vec<(String, String, String)>,
}

enum UiMsg {
    Agent(AgentEvent),
    AgentDone {
        session_id: String,
        result: Result<AgentReport, String>,
    },
    ScanNotice {
        text: String,
        warning: bool,
    },
    ScanDone {
        target: String,
        result: Result<ScanResults, String>,
    },
    Docker(DockerStatus),
    Notice(String),
}

struct App {
    cfg: AppConfig,
    config_path: PathBuf,
    model: String,
    key_set: bool,
    cli_formats: Option<String>,
    cli_scope_nl: Option<String>,
    cli_retest_new: Option<String>,
    redactor: SecretRedactor,
    editor: Editor,
    palette_idx: usize,
    history: Vec<String>,
    hist_pos: Option<usize>,
    draft: String,
    output: Vec<String>,
    scroll: u16,
    follow: bool,
    view: View,
    agents: Vec<AgentNode>,
    selected_agent: Option<usize>,
    detail_scroll: u16,
    tools: Vec<ToolView>,
    usage: LlmUsage,
    docker: Option<DockerStatus>,
    docker_checking: bool,
    scan: Option<ScanGraph>,
    scan_running: bool,
    started: Instant,
    tick: u64,
    quit: bool,
}

impl App {
    #[allow(clippy::too_many_arguments)]
    fn new(
        cfg: AppConfig,
        config_path: PathBuf,
        model: String,
        key_set: bool,
        cli_formats: Option<String>,
        cli_scope_nl: Option<String>,
        cli_retest_new: Option<String>,
    ) -> Self {
        let mut app = Self {
            redactor: cfg.redactor(&crate::env_lookup),
            cfg,
            config_path,
            model,
            key_set,
            cli_formats,
            cli_scope_nl,
            cli_retest_new,
            editor: Editor::default(),
            palette_idx: 0,
            history: Vec::new(),
            hist_pos: None,
            draft: String::new(),
            output: vec![
                "Deep Eye interactive shell ready.".into(),
                "Use /agent <goal> for the ReAct loop or /scan <url> for a scoped scan. /help lists commands.".into(),
            ],
            scroll: 0,
            follow: true,
            view: View::Output,
            agents: Vec::new(),
            selected_agent: None,
            detail_scroll: 0,
            tools: Vec::new(),
            usage: LlmUsage::default(),
            docker: None,
            docker_checking: true,
            scan: None,
            scan_running: false,
            started: Instant::now(),
            tick: 0,
            quit: false,
        };
        app.usage.model = app.model.clone();
        app
    }

    fn push_line(&mut self, text: impl AsRef<str>) {
        let redacted = self.redactor.redact(text.as_ref());
        if redacted.is_empty() {
            self.output.push(String::new());
        } else {
            for line in redacted.lines() {
                self.output.push(line.to_string());
            }
        }
        if self.output.len() > 2000 {
            let drain = self.output.len() - 2000;
            self.output.drain(0..drain);
        }
        self.follow = true;
    }

    fn suggestions(&self) -> Vec<(&'static str, &'static str)> {
        let query = self.editor.text.as_str();
        if !query.starts_with('/') || query.contains(' ') {
            return Vec::new();
        }
        COMMANDS
            .iter()
            .copied()
            .filter(|(cmd, _)| cmd.trim_end().starts_with(query))
            .collect()
    }

    fn busy_count(&self) -> usize {
        self.agents.iter().filter(|a| a.running()).count() + usize::from(self.scan_running)
    }

    fn activity(&self) -> String {
        let running_agents = self.agents.iter().filter(|a| a.running()).count();
        if running_agents > 0 && self.scan_running {
            format!("{running_agents} agent(s) + scan running")
        } else if running_agents > 0 {
            format!("{running_agents} agent(s) running")
        } else if self.scan_running {
            "scanning".into()
        } else {
            "idle".into()
        }
    }

    fn spinner(&self) -> &'static str {
        const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        if self.busy_count() > 0 {
            FRAMES[(self.tick as usize) % FRAMES.len()]
        } else {
            "●"
        }
    }

    fn apply_agent_event(&mut self, event: AgentEvent) {
        match event {
            AgentEvent::Started {
                session_id,
                parent_id,
                goal,
                max_steps,
                depth,
            } => {
                if !self.agents.iter().any(|a| a.id == session_id) {
                    let now = Instant::now();
                    self.agents.push(AgentNode {
                        id: session_id,
                        parent: parent_id,
                        goal: self.redactor.redact(&goal),
                        depth,
                        max_steps,
                        current_step: 0,
                        status: "running".into(),
                        started: now,
                        finished: None,
                        summary: String::new(),
                        steps: Vec::new(),
                    });
                    if self.selected_agent.is_none() {
                        self.selected_agent = Some(self.agents.len() - 1);
                    }
                }
            }
            AgentEvent::Step { session_id, step } => {
                if let Some(agent) = self.agents.iter_mut().find(|a| a.id == session_id) {
                    agent.current_step = step;
                    agent.status = "running".into();
                    agent.steps.push(ReactStepView {
                        step,
                        reason: String::new(),
                        action: "(thinking)".into(),
                        is_tool: false,
                        observation: String::new(),
                        allowed: true,
                        done: false,
                        started: Instant::now(),
                        finished: None,
                        tool_idx: None,
                    });
                }
            }
            AgentEvent::Decision {
                session_id,
                action,
                reason,
                tool,
            } => {
                let action = self.redactor.redact(&action);
                let reason = self.redactor.redact(&reason);
                let now = Instant::now();
                let mut new_tool: Option<ToolView> = None;
                if let Some(agent) = self.agents.iter_mut().find(|a| a.id == session_id) {
                    if let Some(step) = agent.steps.last_mut().filter(|s| !s.done) {
                        step.action = action.clone();
                        step.reason = reason;
                        step.is_tool = tool;
                        if tool {
                            new_tool = Some(ToolView {
                                session_id: session_id.clone(),
                                name: action,
                                status: ToolStatus::Running,
                                started: now,
                                elapsed_ms: None,
                                summary: String::new(),
                            });
                        }
                    }
                }
                if let Some(tool_view) = new_tool {
                    let idx = self.tools.len();
                    self.tools.push(tool_view);
                    if let Some(agent) = self.agents.iter_mut().find(|a| a.id == session_id) {
                        if let Some(step) = agent.steps.last_mut() {
                            step.tool_idx = Some(idx);
                        }
                    }
                    if self.tools.len() > 200 {
                        let drain = self.tools.len() - 200;
                        self.tools.drain(0..drain);
                        // Adjust stored indices after trimming old entries.
                        for agent in &mut self.agents {
                            for step in &mut agent.steps {
                                step.tool_idx = step.tool_idx.and_then(|i| i.checked_sub(drain));
                            }
                        }
                    }
                }
            }
            AgentEvent::Observation {
                session_id,
                result,
                allowed,
            } => {
                let result = clean_observation(&self.redactor.redact(&result));
                let now = Instant::now();
                if let Some(agent) = self.agents.iter_mut().find(|a| a.id == session_id) {
                    if let Some(step) = agent.steps.last_mut() {
                        step.observation = result.clone();
                        step.allowed = allowed;
                        step.done = true;
                        step.finished = Some(now);
                        if let Some(idx) = step.tool_idx {
                            if let Some(tool) = self.tools.get_mut(idx) {
                                tool.status = if !allowed {
                                    ToolStatus::Denied
                                } else if result.starts_with("error:") {
                                    ToolStatus::Error
                                } else {
                                    ToolStatus::Allowed
                                };
                                tool.elapsed_ms =
                                    Some(now.duration_since(tool.started).as_millis() as u64);
                                tool.summary = truncate_chars(&result.replace('\n', " "), 120);
                            }
                        }
                    }
                }
            }
            AgentEvent::Usage {
                session_id: _,
                model,
                tokens,
            } => {
                self.usage.calls += 1;
                if let Some(model) = model.filter(|m| !m.trim().is_empty()) {
                    self.usage.model = self.redactor.redact(&model);
                }
                if let Some(tokens) = tokens {
                    self.usage.prompt_tokens += tokens.prompt_tokens;
                    self.usage.completion_tokens += tokens.completion_tokens;
                    self.usage.total_tokens += tokens.total_tokens;
                } else {
                    self.usage.missing_usage_calls += 1;
                }
            }
            AgentEvent::Finished {
                session_id,
                status,
                summary,
            } => {
                let summary = self.redactor.redact(&summary);
                let now = Instant::now();
                let mut root = false;
                if let Some(agent) = self.agents.iter_mut().find(|a| a.id == session_id) {
                    root = agent.parent.is_none();
                    agent.status = status.clone();
                    agent.summary = summary.clone();
                    agent.finished = Some(now);
                    if !agent.running() {
                        for step in &mut agent.steps {
                            if !step.done {
                                step.done = true;
                                step.finished = Some(now);
                            }
                        }
                    }
                }
                if root {
                    let short = short_id(&session_id);
                    self.push_line(format!("[{short}] {status}: {summary}"));
                }
            }
        }
    }

    fn apply(&mut self, msg: UiMsg) {
        match msg {
            UiMsg::Agent(event) => self.apply_agent_event(event),
            UiMsg::AgentDone { session_id, result } => {
                if let Err(err) = result {
                    let err = self.redactor.redact(&err);
                    if let Some(agent) = self.agents.iter_mut().find(|a| a.id == session_id) {
                        if agent.running() {
                            agent.status = "failed".into();
                            agent.summary = err;
                            agent.finished = Some(Instant::now());
                        }
                    } else {
                        self.push_line(format!("error: {err}"));
                    }
                }
            }
            UiMsg::ScanNotice { text, warning } => {
                let text = self.redactor.redact(&text);
                self.push_line(if warning {
                    format!("warning: {text}")
                } else {
                    text
                });
            }
            UiMsg::ScanDone { target, result } => {
                self.scan_running = false;
                match result {
                    Ok(results) => {
                        let target = self.redactor.redact(&results.target);
                        let count = results.vulnerabilities.len();
                        self.push_line(format!(
                            "scan complete: {target} | {count} findings | {} URLs crawled",
                            results.urls_crawled
                        ));
                        let mut findings = Vec::new();
                        for v in results.vulnerabilities.iter().take(20) {
                            let item = (
                                self.redactor.redact(&v.severity),
                                self.redactor.redact(&v.kind),
                                self.redactor.redact(&v.url),
                            );
                            self.push_line(format!("[{}] {} {}", item.0, item.1, item.2));
                            findings.push(item);
                        }
                        if count > findings.len() {
                            self.push_line(format!(
                                "... {} more findings (see reports/)",
                                count - findings.len()
                            ));
                        }
                        self.scan = Some(ScanGraph { target, findings });
                    }
                    Err(err) => {
                        let err = self.redactor.redact(&err);
                        self.push_line(format!("error: scan {target} failed: {err}"));
                    }
                }
            }
            UiMsg::Docker(status) => {
                self.docker = Some(status);
                self.docker_checking = false;
            }
            UiMsg::Notice(text) => {
                let text = self.redactor.redact(&text);
                self.push_line(format!("warning: {text}"));
            }
        }
    }

    fn start_agent(
        &mut self,
        goal: String,
        rt: &tokio::runtime::Runtime,
        tx: &UnboundedSender<UiMsg>,
    ) {
        let session_id = crate::uuid_simple();
        let args = AgentArgs {
            session_id: Some(session_id.clone()),
            goal: goal.clone(),
            max_steps: 6,
            model: None,
            json: false,
            allow_live_tools: false,
            brain_scope: None,
        };
        let cfg = self.cfg.clone();
        let tx = tx.clone();
        rt.spawn(async move {
            let tx_events = tx.clone();
            let progress = move |event: AgentEvent| {
                let _ = tx_events.send(UiMsg::Agent(event));
            };
            let tx_warn = tx.clone();
            let warn = move |warning: String| {
                let _ = tx_warn.send(UiMsg::Notice(format!("skills warning: {warning}")));
            };
            let result = crate::run_agent(&cfg, args, &progress, warn)
                .await
                .map_err(|err| err.to_string());
            let _ = tx.send(UiMsg::AgentDone { session_id, result });
        });
    }

    fn start_scan(
        &mut self,
        target: String,
        rt: &tokio::runtime::Runtime,
        tx: &UnboundedSender<UiMsg>,
    ) {
        self.scan_running = true;
        let args = ScanArgs {
            url: Some(target.clone()),
            formats: self.cli_formats.clone(),
            output_dir: "reports".into(),
            retest_new: self.cli_retest_new.clone(),
            scope_nl: self.cli_scope_nl.clone(),
            json: false,
        };
        let cfg = self.cfg.clone();
        let config_path = self.config_path.clone();
        let tx = tx.clone();
        rt.spawn(async move {
            let tx_notify = tx.clone();
            let notify = move |text: String, warning: bool| {
                let _ = tx_notify.send(UiMsg::ScanNotice { text, warning });
            };
            let result = crate::run_scan(&config_path, &cfg, args, notify)
                .await
                .map_err(|err| err.to_string());
            let _ = tx.send(UiMsg::ScanDone { target, result });
        });
    }

    fn refresh_docker(&mut self, rt: &tokio::runtime::Runtime, tx: &UnboundedSender<UiMsg>) {
        self.docker_checking = true;
        let bin = docker_bin();
        let image = self.cfg.tools.container.image.clone();
        let names: Vec<String> = DEFAULT_CONTAINERS.iter().map(|s| s.to_string()).collect();
        let tx = tx.clone();
        rt.spawn_blocking(move || {
            let status = docker_status(&bin, &image, &names);
            let _ = tx.send(UiMsg::Docker(status));
        });
    }

    fn select_agent(&mut self, delta: isize) {
        if self.agents.is_empty() {
            return;
        }
        let current = self.selected_agent.unwrap_or(0).min(self.agents.len() - 1) as isize;
        let next = (current + delta).rem_euclid(self.agents.len() as isize) as usize;
        self.selected_agent = Some(next);
        self.detail_scroll = 0;
    }

    fn submit(&mut self, rt: &tokio::runtime::Runtime, tx: &UnboundedSender<UiMsg>) {
        let raw = self.editor.text.trim().to_string();
        if raw.is_empty() {
            return;
        }
        if !self.suggestions().is_empty() {
            let sugg = self.suggestions();
            let selected = sugg[self.palette_idx % sugg.len()].0.trim_end().to_string();
            let exact = sugg.iter().any(|(c, _)| c.trim_end() == raw);
            if !exact {
                let needs_space = sugg[self.palette_idx % sugg.len()].0.ends_with(' ');
                self.editor.set_text(if needs_space {
                    format!("{selected} ")
                } else {
                    selected
                });
                self.palette_idx = 0;
                return;
            }
        }
        let redacted_cmd = self.redactor.redact(&raw);
        self.push_line(format!("> {redacted_cmd}"));
        if self.history.last().map(String::as_str) != Some(redacted_cmd.as_str()) {
            self.history.push(redacted_cmd);
            if self.history.len() > 100 {
                self.history.remove(0);
            }
        }
        self.hist_pos = None;
        self.draft.clear();
        self.editor.clear();
        self.palette_idx = 0;

        if raw.starts_with('/') {
            let (cmd, arg) = match raw.split_once(char::is_whitespace) {
                Some((c, a)) => (c, a.trim()),
                None => (raw.as_str(), ""),
            };
            match cmd {
                "/exit" | "/quit" => self.quit = true,
                "/help" => self.push_line(HELP),
                "/status" => self.push_status(),
                "/model" => self.push_line(format!("Orvex: {}", self.model)),
                "/docker" => {
                    self.push_line("Checking Docker status...");
                    self.refresh_docker(rt, tx);
                }
                "/clear" => {
                    self.output.clear();
                    self.scroll = 0;
                    self.follow = true;
                }
                "/agents" => {
                    self.view = View::Agents;
                    if !arg.is_empty() {
                        if let Some(idx) = self
                            .agents
                            .iter()
                            .position(|a| a.id.starts_with(arg) || a.id.contains(arg))
                        {
                            self.selected_agent = Some(idx);
                            self.detail_scroll = 0;
                        } else {
                            self.push_line(format!("agent not found: {arg}"));
                        }
                    }
                }
                "/agent" => {
                    if arg.is_empty() {
                        self.push_line("Usage: /agent <goal>");
                    } else {
                        self.start_agent(arg.to_string(), rt, tx);
                    }
                }
                "/scan" => {
                    if arg.is_empty() {
                        self.push_line("Usage: /scan <url>");
                    } else {
                        self.start_scan(arg.to_string(), rt, tx);
                    }
                }
                other => self.push_line(format!("Unknown command: {other}. Type /help.")),
            }
        } else {
            self.push_line("Local settings only. Type /help.");
        }
    }

    fn push_status(&mut self) {
        let key = if self.key_set { "set" } else { "missing" };
        let docker = self.docker_summary();
        let usage = self.usage_summary();
        self.push_line(format!(
            "config: {} | {ORVEX_API_KEY_ENV}: {key} | model: {}",
            self.config_path.display(),
            self.model
        ));
        self.push_line(format!("docker: {docker}"));
        self.push_line(format!("llm: {usage}"));
        self.push_line(format!(
            "agents: {} ({} running) | tools: {} | activity: {}",
            self.agents.len(),
            self.agents.iter().filter(|a| a.running()).count(),
            self.tools.len(),
            self.activity()
        ));
    }

    fn docker_summary(&self) -> String {
        if self.docker_checking && self.docker.is_none() {
            return "checking...".into();
        }
        match &self.docker {
            None => "unknown".into(),
            Some(s) => {
                let mut parts = Vec::new();
                if !s.cli_available {
                    parts.push("CLI unavailable".to_string());
                } else if !s.daemon_running {
                    parts.push("daemon not running".to_string());
                } else {
                    parts.push(
                        format!("online {}", s.server_version.as_deref().unwrap_or(""))
                            .trim()
                            .to_string(),
                    );
                    match s.image_present {
                        Some(true) => parts.push(format!("image {} present", s.image)),
                        Some(false) => parts.push(format!("image {} missing", s.image)),
                        None => {}
                    }
                }
                for c in &s.containers {
                    parts.push(format!("{}={}", c.name, c.status));
                }
                if let Some(err) = &s.error {
                    parts.push(self.redactor.redact(err));
                }
                parts.join(" | ")
            }
        }
    }

    fn usage_summary(&self) -> String {
        if self.usage.calls == 0 {
            return "0 calls | no tokens yet".into();
        }
        let tokens = if self.usage.missing_usage_calls == self.usage.calls {
            "tokens n/a".into()
        } else {
            format!(
                "tokens {} (in {} / out {})",
                self.usage.total_tokens, self.usage.prompt_tokens, self.usage.completion_tokens
            )
        };
        let missing = if self.usage.missing_usage_calls > 0
            && self.usage.missing_usage_calls < self.usage.calls
        {
            format!(", {} call(s) n/a", self.usage.missing_usage_calls)
        } else {
            String::new()
        };
        format!(
            "{} call(s) | {tokens}{missing} | model {}",
            self.usage.calls, self.usage.model
        )
    }

    fn on_key(&mut self, key: KeyEvent, rt: &tokio::runtime::Runtime, tx: &UnboundedSender<UiMsg>) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('c') => self.quit = true,
                KeyCode::Char('d') => {
                    if self.editor.text.is_empty() {
                        self.quit = true;
                    } else {
                        self.editor.delete();
                    }
                }
                KeyCode::Char('l') => {
                    self.output.clear();
                    self.scroll = 0;
                    self.follow = true;
                }
                KeyCode::Char('u') => self.editor.kill_before_cursor(),
                KeyCode::Char('a') => self.editor.home(),
                KeyCode::Char('e') => self.editor.end(),
                _ => {}
            }
            return;
        }
        match key.code {
            KeyCode::F(1) => self.view = View::Output,
            KeyCode::F(2) => {
                self.view = if self.view == View::Agents {
                    View::Output
                } else {
                    View::Agents
                };
            }
            KeyCode::F(5) => self.refresh_docker(rt, tx),
            KeyCode::Esc => {
                if self.view == View::Agents {
                    self.view = View::Output;
                } else if !self.editor.text.is_empty() {
                    self.editor.clear();
                    self.palette_idx = 0;
                }
            }
            KeyCode::Enter => self.submit(rt, tx),
            KeyCode::Tab => {
                if self.view == View::Agents {
                    self.select_agent(1);
                } else {
                    let sugg = self.suggestions();
                    if !sugg.is_empty() {
                        let (cmd, _) = sugg[self.palette_idx % sugg.len()];
                        self.editor.set_text(cmd);
                        self.palette_idx = 0;
                    }
                }
            }
            KeyCode::BackTab => {
                if self.view == View::Agents {
                    self.select_agent(-1);
                }
            }
            KeyCode::Up => {
                if self.view == View::Agents {
                    self.detail_scroll = self.detail_scroll.saturating_sub(1);
                } else {
                    let sugg_len = self.suggestions().len();
                    if sugg_len > 0 {
                        self.palette_idx = (self.palette_idx + sugg_len - 1) % sugg_len;
                    } else {
                        self.history_prev();
                    }
                }
            }
            KeyCode::Down => {
                if self.view == View::Agents {
                    self.detail_scroll = self.detail_scroll.saturating_add(1);
                } else {
                    let sugg_len = self.suggestions().len();
                    if sugg_len > 0 {
                        self.palette_idx = (self.palette_idx + 1) % sugg_len;
                    } else {
                        self.history_next();
                    }
                }
            }
            KeyCode::PageUp => {
                if self.view == View::Agents {
                    self.detail_scroll = self.detail_scroll.saturating_sub(8);
                } else {
                    self.scroll = self.scroll.saturating_sub(8);
                    self.follow = false;
                }
            }
            KeyCode::PageDown => {
                if self.view == View::Agents {
                    self.detail_scroll = self.detail_scroll.saturating_add(8);
                } else {
                    self.scroll = self.scroll.saturating_add(8);
                    self.follow = false;
                }
            }
            KeyCode::Left => self.editor.left(),
            KeyCode::Right => self.editor.right(),
            KeyCode::Home => self.editor.home(),
            KeyCode::End => self.editor.end(),
            KeyCode::Backspace => {
                self.editor.backspace();
                self.palette_idx = 0;
            }
            KeyCode::Delete => {
                self.editor.delete();
                self.palette_idx = 0;
            }
            KeyCode::Char(c) => {
                self.editor.insert(c);
                self.palette_idx = 0;
            }
            _ => {}
        }
    }

    fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let pos = match self.hist_pos {
            None => {
                self.draft = self.editor.text.clone();
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(pos) => pos - 1,
        };
        self.hist_pos = Some(pos);
        self.editor.set_text(self.history[pos].clone());
    }

    fn history_next(&mut self) {
        let Some(pos) = self.hist_pos else {
            return;
        };
        if pos + 1 < self.history.len() {
            self.hist_pos = Some(pos + 1);
            self.editor.set_text(self.history[pos + 1].clone());
        } else {
            self.hist_pos = None;
            self.editor.set_text(std::mem::take(&mut self.draft));
        }
    }

    fn graph_body_lines(&self, max_lines: usize) -> Vec<Line<'static>> {
        if max_lines == 0 {
            return Vec::new();
        }
        let mut lines = Vec::new();
        let mut overflow = 0usize;
        let roots: Vec<&AgentNode> = self.agents.iter().filter(|a| a.parent.is_none()).collect();
        for root in roots {
            if lines.len() >= max_lines {
                overflow += 1;
                continue;
            }
            lines.push(agent_line(root, ""));
            let children: Vec<&AgentNode> = self
                .agents
                .iter()
                .filter(|a| a.parent.as_deref() == Some(root.id.as_str()))
                .collect();
            for (i, child) in children.iter().enumerate() {
                if lines.len() >= max_lines {
                    overflow += 1;
                    continue;
                }
                let connector = if i + 1 == children.len() {
                    "└─ "
                } else {
                    "├─ "
                };
                lines.push(agent_line(child, connector));
                if let Some(tool) = self.tools.iter().rev().find(|t| t.session_id == child.id) {
                    if lines.len() < max_lines {
                        lines.push(tool_graph_line(tool, "   └─▶ "));
                    }
                }
            }
            if let Some(tool) = self.tools.iter().rev().find(|t| t.session_id == root.id) {
                if lines.len() < max_lines {
                    lines.push(tool_graph_line(tool, "  └─▶ "));
                }
            }
        }
        if let Some(scan) = &self.scan {
            if lines.len() < max_lines {
                lines.push(Line::from(vec![
                    Span::styled("◆ scan ", Style::default().fg(Color::Green)),
                    Span::styled(
                        truncate_chars(&scan.target, 28),
                        Style::default().fg(Color::White),
                    ),
                    Span::styled(
                        format!(" ({} findings)", scan.findings.len()),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]));
                for (i, (sev, kind, _)) in scan.findings.iter().take(4).enumerate() {
                    if lines.len() >= max_lines {
                        overflow += 1;
                        continue;
                    }
                    let connector = if i + 1 == scan.findings.len().min(4) {
                        "└─ "
                    } else {
                        "├─ "
                    };
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("  {connector}"),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::styled(format!("[{sev}] "), severity_style(sev)),
                        Span::styled(truncate_chars(kind, 18), Style::default().fg(Color::Gray)),
                    ]));
                }
            }
        }
        if lines.is_empty() {
            lines.push(Line::from(Span::styled(
                "No execution graph yet",
                Style::default().fg(Color::DarkGray),
            )));
            if max_lines > 1 {
                lines.push(Line::from(Span::styled(
                    "/agent <goal> or /scan <url>",
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
        if overflow > 0 && lines.len() < max_lines {
            lines.push(Line::from(Span::styled(
                format!("… +{overflow} more"),
                Style::default().fg(Color::DarkGray),
            )));
        }
        lines
    }

    fn selected_agent(&self) -> Option<(usize, &AgentNode)> {
        if self.agents.is_empty() {
            return None;
        }
        let idx = self.selected_agent.unwrap_or(0).min(self.agents.len() - 1);
        Some((idx, &self.agents[idx]))
    }
}

fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}

fn clean_observation(text: &str) -> String {
    text.replace("<untrusted_tool_output>", "")
        .replace("</untrusted_tool_output>", "")
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn fmt_elapsed(duration: Duration) -> String {
    let secs = duration.as_secs();
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

fn fmt_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
}

fn status_style(status: &str) -> Style {
    match status {
        "running" => Style::default().fg(Color::Yellow),
        "completed" => Style::default().fg(Color::Green),
        "failed" => Style::default().fg(Color::Red),
        _ => Style::default().fg(Color::Yellow),
    }
}

fn status_color(status: &str) -> Color {
    match status {
        "running" => Color::Yellow,
        "completed" => Color::Green,
        "failed" => Color::Red,
        _ => Color::Yellow,
    }
}

fn severity_style(sev: &str) -> Style {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        "high" => Style::default().fg(Color::LightRed),
        "medium" => Style::default().fg(Color::Yellow),
        "low" => Style::default().fg(Color::Cyan),
        _ => Style::default().fg(Color::DarkGray),
    }
}

fn agent_line(agent: &AgentNode, prefix: &str) -> Line<'static> {
    let status_color = status_color(&agent.status);
    let elapsed = agent
        .finished
        .unwrap_or_else(Instant::now)
        .duration_since(agent.started);
    let goal = truncate_chars(&agent.goal.replace('\n', " "), 22);
    Line::from(vec![
        Span::styled(prefix.to_string(), Style::default().fg(Color::DarkGray)),
        Span::styled("● ", Style::default().fg(status_color)),
        Span::styled(short_id(&agent.id), Style::default().fg(Color::White)),
        Span::styled(
            format!(" {} ", agent.status),
            Style::default().fg(status_color),
        ),
        Span::styled(
            format!("{}/{} ", agent.current_step, agent.max_steps),
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(fmt_elapsed(elapsed), Style::default().fg(Color::DarkGray)),
        Span::styled(format!(" {goal}"), Style::default().fg(Color::Gray)),
    ])
}

fn tool_graph_line(tool: &ToolView, prefix: &str) -> Line<'static> {
    let (mark, color) = match tool.status {
        ToolStatus::Running => ("◌ ", Color::Yellow),
        ToolStatus::Allowed => ("✓ ", Color::Green),
        ToolStatus::Denied => ("⊘ ", Color::Red),
        ToolStatus::Error => ("✗ ", Color::Red),
    };
    let time = tool
        .elapsed_ms
        .map(fmt_ms)
        .unwrap_or_else(|| fmt_ms(tool.started.elapsed().as_millis() as u64));
    Line::from(vec![
        Span::styled(prefix.to_string(), Style::default().fg(Color::DarkGray)),
        Span::styled(mark.to_string(), Style::default().fg(color)),
        Span::styled(
            truncate_chars(&tool.name, 16),
            Style::default().fg(Color::Gray),
        ),
        Span::styled(format!(" {time}"), Style::default().fg(Color::DarkGray)),
    ])
}

fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    if area.width < 40 || area.height < 12 {
        f.render_widget(
            Paragraph::new("Resize: 40x12 min\nCtrl+C quit")
                .wrap(Wrap { trim: true })
                .style(Style::default().fg(Color::Yellow)),
            area,
        );
        return;
    }

    let show_sidebar = area.width >= 100 && area.height >= 22;
    let show_figlet = area.width >= 58
        && if show_sidebar {
            area.height >= 27
        } else {
            area.height >= 24
        };
    let header_h = if show_figlet {
        if show_sidebar {
            6
        } else {
            7
        }
    } else {
        2
    };
    let [header, body, input, footer] = Layout::vertical([
        Constraint::Length(header_h),
        Constraint::Min(4),
        Constraint::Length(3),
        Constraint::Length(1),
    ])
    .areas(area);

    draw_header(f, app, header, show_figlet);

    if show_sidebar {
        let [main, side] =
            Layout::horizontal([Constraint::Min(58), Constraint::Length(40)]).areas(body);
        draw_main(f, app, main);
        draw_sidebar(f, app, side);
    } else {
        draw_main(f, app, body);
    }

    draw_input(f, app, input);
    draw_footer(f, app, footer);

    let suggestions = app.suggestions();
    if !suggestions.is_empty() && body.height > 2 {
        let max_h = input
            .y
            .saturating_sub(body.y)
            .min(suggestions.len() as u16 + 2);
        if max_h >= 3 {
            let width = input.width.min(62).min(area.width);
            let rect = Rect::new(input.x, input.y.saturating_sub(max_h), width, max_h);
            draw_palette(f, app, rect, &suggestions);
        }
    }
}

fn draw_header(f: &mut Frame, app: &App, area: Rect, show_figlet: bool) {
    if show_figlet {
        for (i, line) in FIGLET.iter().enumerate() {
            let y = area.y + i as u16;
            if y < area.y + area.height {
                f.render_widget(
                    Paragraph::new(*line)
                        .style(Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)),
                    Rect::new(area.x + 1, y, area.width.saturating_sub(1), 1),
                );
            }
        }
        let info_y = area.y + FIGLET.len() as u16;
        if info_y < area.y + area.height {
            let info = header_info_line(app);
            f.render_widget(
                Paragraph::new(info),
                Rect::new(area.x + 1, info_y, area.width.saturating_sub(1), 1),
            );
        }
        if area.height >= 7 {
            f.render_widget(
                Paragraph::new(status_strip_line(app)),
                Rect::new(area.x + 1, area.y + 6, area.width.saturating_sub(1), 1),
            );
        }
    } else {
        let line1 = Line::from(vec![
            Span::styled(
                " DEEP-EYE ",
                Style::default()
                    .bg(ACCENT)
                    .fg(Color::Black)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                "KAGURA",
                Style::default().fg(CODENAME).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "  │  {}  │  KEY {}  │  {} {}",
                    app.model,
                    if app.key_set { "SET" } else { "MISSING" },
                    app.spinner(),
                    app.activity()
                ),
                Style::default().fg(Color::Gray),
            ),
        ]);
        f.render_widget(
            Paragraph::new(line1),
            Rect::new(area.x + 1, area.y, area.width.saturating_sub(1), 1),
        );
        f.render_widget(
            Paragraph::new(status_strip_line(app)),
            Rect::new(area.x + 1, area.y + 1, area.width.saturating_sub(1), 1),
        );
    }
}

fn status_strip_line(app: &App) -> Line<'static> {
    Line::from(vec![
        Span::styled(" Docker ", Style::default().fg(Color::DarkGray)),
        Span::styled(truncate_chars(&app.docker_summary(), 34), docker_style(app)),
        Span::styled("  │  LLM ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            truncate_chars(&app.usage_summary(), 36),
            Style::default().fg(Color::Gray),
        ),
        Span::styled(
            format!(
                "  │  agents {}  │  tools {}  │  {}",
                app.agents.len(),
                app.tools.len(),
                fmt_elapsed(app.started.elapsed())
            ),
            Style::default().fg(Color::DarkGray),
        ),
    ])
}

fn header_info_line(app: &App) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            "DEEP-EYE",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  //  codename: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            "KAGURA",
            Style::default().fg(CODENAME).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "  │  model: {}  │  key: {}  │  {} {}  │  {}",
                app.model,
                if app.key_set { "set" } else { "missing" },
                app.spinner(),
                app.activity(),
                fmt_elapsed(app.started.elapsed())
            ),
            Style::default().fg(Color::Gray),
        ),
    ])
}

fn docker_style(app: &App) -> Style {
    match &app.docker {
        None if app.docker_checking => Style::default().fg(Color::DarkGray),
        Some(s) if s.daemon_running => Style::default().fg(Color::Green),
        Some(_) => Style::default().fg(Color::Yellow),
        None => Style::default().fg(Color::DarkGray),
    }
}

fn draw_main(f: &mut Frame, app: &mut App, area: Rect) {
    match app.view {
        View::Output => draw_output(f, app, area),
        View::Agents => draw_agents(f, app, area),
    }
}

fn draw_output(f: &mut Frame, app: &mut App, area: Rect) {
    let title = format!(
        " Output  ·  {}  ·  {} lines ",
        app.activity(),
        app.output.len()
    );
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(
            title,
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(area);
    let lines: Vec<Line<'static>> = app
        .output
        .iter()
        .map(|text| {
            let style = if text.starts_with("error") {
                Style::default().fg(Color::Red)
            } else if text.starts_with("warning") || text.starts_with("skills warning") {
                Style::default().fg(Color::Yellow)
            } else if text.starts_with("scan complete") {
                Style::default().fg(Color::Green)
            } else if text.starts_with('>') {
                Style::default().fg(ACCENT)
            } else {
                Style::default().fg(Color::Gray)
            };
            Line::styled(text.clone(), style)
        })
        .collect();
    let paragraph = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(block);
    let total = paragraph.line_count(inner.width) as u16;
    let max_scroll = total.saturating_sub(inner.height);
    let scroll = if app.follow {
        app.scroll = max_scroll;
        max_scroll
    } else {
        app.scroll = app.scroll.min(max_scroll);
        app.scroll
    };
    f.render_widget(paragraph.scroll((scroll, 0)), area);
    if max_scroll > 0 {
        let mut state = ScrollbarState::new(total.saturating_sub(inner.height) as usize)
            .position(scroll as usize);
        f.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .style(Style::default().fg(Color::DarkGray)),
            area,
            &mut state,
        );
    }
}

fn draw_agents(f: &mut Frame, app: &mut App, area: Rect) {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(Span::styled(
            " Agent Detail  ·  ReAct Loop  (F2/Esc back) ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some((idx, agent)) = app.selected_agent() else {
        f.render_widget(
            Paragraph::new("No agent sessions yet.\nRun /agent <goal> to start a ReAct loop.\nSub-agents appear here as parent → child branches in the graph.")
                .wrap(Wrap { trim: false })
                .style(Style::default().fg(Color::Gray)),
            inner,
        );
        return;
    };

    let [tabs_area, meta_area, gauge_area, body_area] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(3),
    ])
    .areas(inner);

    let titles: Vec<Line<'static>> = app
        .agents
        .iter()
        .map(|a| {
            Line::styled(
                format!(
                    " {} {} ",
                    short_id(&a.id),
                    a.running().then_some("●").unwrap_or("○")
                ),
                status_style(&a.status),
            )
        })
        .collect();
    let tabs = Tabs::new(titles)
        .select(idx)
        .divider("│")
        .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::BOLD));
    f.render_widget(tabs, tabs_area);

    let parent = agent
        .parent
        .as_deref()
        .map(|p| short_id(p))
        .unwrap_or_else(|| "root".into());
    let elapsed = agent
        .finished
        .unwrap_or_else(Instant::now)
        .duration_since(agent.started);
    let meta = Line::from(vec![
        Span::styled("● ", status_style(&agent.status)),
        Span::styled(agent.status.clone(), status_style(&agent.status)),
        Span::styled(
            format!(
                "  │ depth {}  │ parent {}  │ loop {}/{}  │ {}  │ goal: {}",
                agent.depth,
                parent,
                agent.current_step,
                agent.max_steps,
                fmt_elapsed(elapsed),
                truncate_chars(&agent.goal.replace('\n', " "), 40)
            ),
            Style::default().fg(Color::Gray),
        ),
    ]);
    f.render_widget(Paragraph::new(meta), meta_area);

    let ratio = if agent.max_steps == 0 {
        0.0
    } else {
        (agent.current_step as f64 / agent.max_steps as f64).clamp(0.0, 1.0)
    };
    let gauge = Gauge::default()
        .ratio(ratio)
        .label(format!(
            "ReAct loop {}/{}",
            agent.current_step, agent.max_steps
        ))
        .gauge_style(Style::default().fg(if agent.running() {
            Color::Yellow
        } else {
            Color::Green
        }))
        .use_unicode(true);
    f.render_widget(gauge, gauge_area);

    let lines = react_lines(agent, &app.tools);
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let total = paragraph.line_count(body_area.width) as u16;
    let max_scroll = total.saturating_sub(body_area.height);
    app.detail_scroll = app.detail_scroll.min(max_scroll);
    let scroll = app.detail_scroll;
    f.render_widget(paragraph.scroll((scroll, 0)), body_area);
    if max_scroll > 0 {
        let mut state = ScrollbarState::new(max_scroll as usize).position(scroll as usize);
        f.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .style(Style::default().fg(Color::DarkGray)),
            body_area,
            &mut state,
        );
    }
}

fn react_lines(agent: &AgentNode, tools: &[ToolView]) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if agent.steps.is_empty() {
        lines.push(Line::styled(
            "waiting for first model decision...",
            Style::default().fg(Color::DarkGray),
        ));
    }
    for step in &agent.steps {
        let status = if !step.done {
            "…"
        } else if step.allowed {
            "✓"
        } else {
            "⊘"
        };
        let status_color = if !step.done {
            Color::Yellow
        } else if step.allowed {
            Color::Green
        } else {
            Color::Red
        };
        let elapsed = step
            .finished
            .unwrap_or_else(Instant::now)
            .duration_since(step.started);
        lines.push(Line::from(vec![
            Span::styled(
                format!(" Loop {}/{} ", step.step, agent.max_steps),
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{status} "), Style::default().fg(status_color)),
            Span::styled(
                format!("{}  ", fmt_elapsed(elapsed)),
                Style::default().fg(Color::DarkGray),
            ),
            Span::styled(
                if step.is_tool {
                    "ACTION: tool"
                } else {
                    "ACTION"
                },
                Style::default().fg(Color::DarkGray),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("  Reason  ", Style::default().fg(ACCENT)),
            Span::styled(
                if step.reason.trim().is_empty() {
                    "(none provided)".to_string()
                } else {
                    step.reason.clone()
                },
                Style::default().fg(Color::Gray),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("  Action  ", Style::default().fg(ACCENT)),
            Span::styled(step.action.clone(), Style::default().fg(Color::White)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("  Observe ", Style::default().fg(ACCENT)),
            Span::styled(
                if step.observation.is_empty() {
                    "pending...".to_string()
                } else {
                    step.observation.replace('\n', " ")
                },
                Style::default().fg(if step.done && !step.allowed {
                    Color::Red
                } else {
                    Color::Gray
                }),
            ),
        ]));
        lines.push(Line::raw(""));
    }

    let own_tools: Vec<&ToolView> = tools.iter().filter(|t| t.session_id == agent.id).collect();
    if !own_tools.is_empty() {
        lines.push(Line::styled(
            " TOOLS IN THIS SESSION ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ));
        for tool in own_tools {
            let (mark, color, label) = match tool.status {
                ToolStatus::Running => ("◌", Color::Yellow, "running"),
                ToolStatus::Allowed => ("✓", Color::Green, "allowed"),
                ToolStatus::Denied => ("⊘", Color::Red, "denied"),
                ToolStatus::Error => ("✗", Color::Red, "error"),
            };
            let time = tool
                .elapsed_ms
                .map(fmt_ms)
                .unwrap_or_else(|| fmt_ms(tool.started.elapsed().as_millis() as u64));
            lines.push(Line::from(vec![
                Span::styled(format!("  {mark} "), Style::default().fg(color)),
                Span::styled(tool.name.clone(), Style::default().fg(Color::White)),
                Span::styled(format!("  {label}  {time}  "), Style::default().fg(color)),
                Span::styled(tool.summary.clone(), Style::default().fg(Color::DarkGray)),
            ]));
        }
        lines.push(Line::raw(""));
    }

    if !agent.summary.is_empty() {
        lines.push(Line::styled(
            " SUMMARY ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ));
        for line in agent.summary.lines() {
            lines.push(Line::styled(
                line.to_string(),
                Style::default().fg(Color::Gray),
            ));
        }
    }
    lines
}

fn draw_sidebar(f: &mut Frame, app: &App, area: Rect) {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(
            " Mission Control ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let sections = Layout::vertical([
        Constraint::Min(3),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(3),
    ])
    .split(inner);
    let graph_area = sections[0];
    let tools_area = sections[1];
    let docker_area = sections[2];
    let usage_area = sections[3];

    let graph_lines = app.graph_body_lines(graph_area.height.saturating_sub(1) as usize);
    draw_titled_lines(f, graph_area, "ATTACK GRAPH", ACCENT, graph_lines);

    let mut tool_lines = Vec::new();
    if app.tools.is_empty() {
        tool_lines.push(Line::styled(
            "No tool calls yet",
            Style::default().fg(Color::DarkGray),
        ));
    } else {
        for tool in app.tools.iter().rev().take(2) {
            let (mark, color, label) = match tool.status {
                ToolStatus::Running => ("◌", Color::Yellow, "running"),
                ToolStatus::Allowed => ("✓", Color::Green, "ok"),
                ToolStatus::Denied => ("⊘", Color::Red, "denied"),
                ToolStatus::Error => ("✗", Color::Red, "error"),
            };
            let time = tool
                .elapsed_ms
                .map(fmt_ms)
                .unwrap_or_else(|| fmt_ms(tool.started.elapsed().as_millis() as u64));
            tool_lines.push(Line::from(vec![
                Span::styled(format!("{mark} "), Style::default().fg(color)),
                Span::styled(
                    truncate_chars(&tool.name, 18),
                    Style::default().fg(Color::White),
                ),
                Span::styled(format!(" {label} {time} "), Style::default().fg(color)),
                Span::styled(
                    truncate_chars(&tool.summary, 10),
                    Style::default().fg(Color::DarkGray),
                ),
            ]));
        }
    }
    draw_titled_lines(f, tools_area, "TOOLS", ACCENT, tool_lines);

    let mut docker_lines = Vec::new();
    let docker_text = app.docker_summary();
    docker_lines.push(Line::styled(
        truncate_chars(&docker_text, inner.width.saturating_sub(1) as usize),
        docker_style(app),
    ));
    if let Some(s) = &app.docker {
        if !s.containers.is_empty() {
            let containers: Vec<String> = s
                .containers
                .iter()
                .map(|c| format!("{}:{}", c.name, c.status))
                .collect();
            docker_lines.push(Line::styled(
                truncate_chars(
                    &containers.join("  "),
                    inner.width.saturating_sub(1) as usize,
                ),
                Style::default().fg(Color::Gray),
            ));
        }
    }
    if docker_lines.len() < 2 {
        docker_lines.push(Line::styled(
            if app.docker_checking {
                "probing docker..."
            } else {
                "F5 or /docker to refresh"
            },
            Style::default().fg(Color::DarkGray),
        ));
    }
    draw_titled_lines(f, docker_area, "DOCKER", ACCENT, docker_lines);

    let usage_lines = vec![Line::styled(
        truncate_chars(&app.usage_summary(), inner.width.saturating_sub(1) as usize),
        Style::default().fg(Color::Gray),
    )];
    draw_titled_lines(f, usage_area, "LLM USAGE", ACCENT, usage_lines);
}

fn draw_titled_lines(
    f: &mut Frame,
    area: Rect,
    title: &str,
    color: Color,
    lines: Vec<Line<'static>>,
) {
    if area.height == 0 || area.width == 0 {
        return;
    }
    let mut all = Vec::with_capacity(lines.len() + 1);
    all.push(Line::styled(
        format!(" {title} "),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    ));
    all.extend(lines);
    f.render_widget(Paragraph::new(all).wrap(Wrap { trim: false }), area);
}

#[allow(clippy::too_many_arguments)]
fn draw_palette(
    f: &mut Frame,
    app: &App,
    area: Rect,
    suggestions: &[(&'static str, &'static str)],
) {
    let items: Vec<ListItem> = suggestions
        .iter()
        .map(|(cmd, desc)| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:<10}", cmd.trim_end()),
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::styled(*desc, Style::default().fg(Color::Gray)),
            ]))
        })
        .collect();
    let mut state = ListState::default();
    state.select(Some(app.palette_idx % suggestions.len()));
    let list = List::new(items)
        .block(
            Block::bordered()
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(Span::styled(" Commands ", Style::default().fg(ACCENT))),
        )
        .highlight_style(Style::default().bg(Color::DarkGray).fg(Color::White))
        .highlight_symbol("› ");
    f.render_widget(Clear, area);
    f.render_stateful_widget(list, area, &mut state);
}

fn visible_input(text: &str, cursor: usize, max_width: usize) -> (String, usize) {
    let max_width = max_width.max(1);
    let total = text.graphemes(true).count();
    let before = text[..cursor].graphemes(true).count();
    let start = if total > max_width && before > max_width.saturating_sub(1) {
        before + 1 - max_width
    } else {
        0
    };
    let visible: String = text.graphemes(true).skip(start).take(max_width).collect();
    let cursor_col = before.saturating_sub(start);
    (visible, cursor_col)
}

fn draw_input(f: &mut Frame, app: &mut App, area: Rect) {
    let border_color = if app.busy_count() > 0 {
        Color::Yellow
    } else {
        ACCENT
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .title(Span::styled(
            format!(" Prompt  ·  {} ", app.activity()),
            Style::default()
                .fg(border_color)
                .add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.width < 4 || inner.height == 0 {
        return;
    }
    let prompt = "❯ ";
    let prompt_width = 2u16;
    let max_text = inner.width.saturating_sub(prompt_width) as usize;
    let (visible, cursor_col) = visible_input(&app.editor.text, app.editor.cursor, max_text);
    let line = if app.editor.text.is_empty() {
        Line::from(vec![
            Span::styled(
                prompt,
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "Type / for commands or /agent <goal>",
                Style::default().fg(Color::DarkGray),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                prompt,
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(visible, Style::default().fg(Color::White)),
        ])
    };
    f.render_widget(Paragraph::new(line), inner);
    let x = inner.x + prompt_width + cursor_col as u16;
    let y = inner.y + inner.height.saturating_sub(1) / 2;
    if x < inner.x + inner.width {
        f.set_cursor_position((x, y));
    }
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let full = " Enter send · Tab complete · F2 agents · PgUp/PgDn scroll · Ctrl+C quit";
    let compact = " Enter · Tab · F2 agents · Ctrl+C";
    let text = if area.width < 72 {
        compact
    } else if app.view == View::Agents {
        " Tab/Shift+Tab agent · ↑↓/PgUp/PgDn scroll · Esc output · Ctrl+C quit"
    } else {
        full
    };
    f.render_widget(
        Paragraph::new(Line::styled(
            truncate_chars(text, area.width as usize),
            Style::default().fg(Color::DarkGray),
        )),
        area,
    );
}

/// Run the interactive console. Restores the terminal on both normal exit and error.
pub fn open(rt: &tokio::runtime::Runtime, cli: Cli, cfg: AppConfig) -> anyhow::Result<()> {
    let model = cfg
        .ai_providers
        .get("orvex")
        .map_or_else(|| "not configured".to_string(), |p| p.model.clone());
    let key_set = std::env::var(ORVEX_API_KEY_ENV)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let mut app = App::new(
        cfg,
        cli.config.clone(),
        model,
        key_set,
        cli.formats.clone(),
        cli.scope_nl.clone(),
        cli.retest_new.clone(),
    );
    let (tx, mut rx) = mpsc::unbounded_channel::<UiMsg>();
    app.refresh_docker(rt, &tx);
    let mut terminal = ratatui::try_init().inspect_err(|_| ratatui::restore())?;
    let result = (|| -> anyhow::Result<()> {
        loop {
            while let Ok(msg) = rx.try_recv() {
                app.apply(msg);
            }
            terminal.draw(|f| draw(f, &mut app))?;
            if app.quit {
                break;
            }
            if event::poll(Duration::from_millis(100))? {
                match event::read()? {
                    Event::Key(key) => app.on_key(key, rt, &tx),
                    Event::Resize(_, _) => {}
                    _ => {}
                }
            } else {
                app.tick = app.tick.wrapping_add(1);
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    fn app() -> App {
        App::new(
            AppConfig::default(),
            PathBuf::from("config/config.yaml"),
            "m1".into(),
            false,
            None,
            None,
            None,
        )
    }

    fn render(app: &mut App, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| draw(f, app)).unwrap();
        let b = term.backend().buffer();
        (0..b.area.height)
            .map(|y| {
                (0..b.area.width)
                    .map(|x| b[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn wide_view_has_figlet_kagura_and_panels() {
        let mut app = app();
        let s = render(&mut app, 120, 34);
        assert!(s.contains("DEEP-EYE"), "missing brand:\n{s}");
        assert!(s.contains("KAGURA"), "missing codename:\n{s}");
        assert!(s.contains("ATTACK GRAPH"), "missing graph:\n{s}");
        assert!(s.contains("DOCKER"), "missing docker:\n{s}");
        assert!(s.contains("LLM USAGE"), "missing usage:\n{s}");
        assert!(s.contains("Prompt"), "missing prompt:\n{s}");
        assert!(s.contains("____"), "missing figlet art:\n{s}");
    }

    #[test]
    fn compact_view_still_shows_status() {
        let mut app = app();
        let s = render(&mut app, 80, 24);
        assert!(s.contains("DEEP-EYE"));
        assert!(s.contains("KAGURA"));
        assert!(s.contains("Docker"));
        assert!(s.contains("LLM"));
        assert!(s.contains("Prompt"));
        assert!(s.contains("____"), "expected figlet at 80x24:\n{s}");
    }

    #[test]
    fn narrow_view_asks_to_resize() {
        let mut app = app();
        let s = render(&mut app, 20, 6);
        assert!(s.contains("Resize: 40x12 min"));
    }

    #[test]
    fn editor_is_grapheme_safe_and_history_works() {
        let mut e = Editor::default();
        for c in "aé🎉".chars() {
            e.insert(c);
        }
        assert_eq!(e.text, "aé🎉");
        e.left();
        e.backspace();
        assert_eq!(e.text, "a🎉");
        e.insert('x');
        assert_eq!(e.text, "ax🎉");
        assert_eq!(e.cursor, 2);
        e.delete();
        assert_eq!(e.text, "ax");
    }

    #[test]
    fn palette_filters_and_tab_completes() {
        let mut app = app();
        for c in "/ag".chars() {
            app.editor.insert(c);
        }
        let sugg = app.suggestions();
        assert!(sugg.iter().any(|(c, _)| c.starts_with("/agent")));
        let (cmd, _) = sugg[0];
        app.editor.set_text(cmd);
        assert!(app.editor.text.starts_with("/agent"));
    }

    #[test]
    fn agent_event_builds_graph_react_tools_usage_and_redaction() {
        let mut app = app();
        app.redactor.register("supersecret123");
        let root = "sess-root-0001".to_string();
        let child = "sess-child-0002".to_string();
        app.apply_agent_event(AgentEvent::Started {
            session_id: root.clone(),
            parent_id: None,
            goal: "assess target with supersecret123".into(),
            max_steps: 6,
            depth: 0,
        });
        app.apply_agent_event(AgentEvent::Step {
            session_id: root.clone(),
            step: 1,
        });
        app.apply_agent_event(AgentEvent::Usage {
            session_id: root.clone(),
            model: Some("m1".into()),
            tokens: Some(deep_eye_ai::TokenUsage {
                prompt_tokens: 100,
                completion_tokens: 20,
                total_tokens: 120,
            }),
        });
        app.apply_agent_event(AgentEvent::Decision {
            session_id: root.clone(),
            action: "http_get".into(),
            reason: "check API with supersecret123".into(),
            tool: true,
        });
        app.apply_agent_event(AgentEvent::Observation {
            session_id: root.clone(),
            result: "ok supersecret123".into(),
            allowed: true,
        });
        app.apply_agent_event(AgentEvent::Started {
            session_id: child.clone(),
            parent_id: Some(root.clone()),
            goal: "focus enumeration".into(),
            max_steps: 4,
            depth: 1,
        });
        app.apply_agent_event(AgentEvent::Finished {
            session_id: child.clone(),
            status: "completed".into(),
            summary: "done".into(),
        });
        app.apply_agent_event(AgentEvent::Finished {
            session_id: root.clone(),
            status: "completed".into(),
            summary: "root done".into(),
        });
        assert_eq!(app.agents.len(), 2);
        assert_eq!(app.usage.calls, 1);
        assert_eq!(app.usage.total_tokens, 120);
        assert!(!app.output.join("\n").contains("supersecret123"));
        let lines = app
            .graph_body_lines(10)
            .iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(lines.contains("sess-roo"));
        assert!(lines.contains("sess-chi"));
        assert!(lines.contains("http_get"));
        app.view = View::Agents;
        app.selected_agent = Some(0);
        let s = render(&mut app, 120, 34);
        assert!(s.contains("Agent Detail"));
        assert!(s.contains("ReAct Loop"));
        assert!(s.contains("Reason"));
        assert!(s.contains("check API"));
        assert!(s.contains("Action"));
        assert!(s.contains("http_get"));
        assert!(s.contains("Observe"));
        assert!(s.contains("ok [REDACTED]"));
        assert!(!s.contains("supersecret123"));
        assert!(s.contains("DOCKER"));
        assert!(s.contains("120"));
    }

    #[test]
    fn slash_commands_and_quit_key() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut app = app();
        app.editor.set_text("/help");
        app.on_key(press(KeyCode::Enter), &rt, &tx);
        assert!(app.output.iter().any(|l| l.contains("/agent <goal>")));
        app.on_key(
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            &rt,
            &tx,
        );
        assert!(app.quit);
    }

    #[test]
    fn history_navigation_restores_draft() {
        let mut app = app();
        app.history.push("/help".into());
        app.history.push("/status".into());
        app.editor.set_text("draft");
        app.history_prev();
        assert_eq!(app.editor.text, "/status");
        app.history_prev();
        assert_eq!(app.editor.text, "/help");
        app.history_next();
        assert_eq!(app.editor.text, "/status");
        app.history_next();
        assert_eq!(app.editor.text, "draft");
    }
}
