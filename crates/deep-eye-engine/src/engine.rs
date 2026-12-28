//! ScanEngine lifecycle parity with Python `ScannerEngine.scan()`.
//! Post-scan order matches Python: dedupe -> fp_replay -> evidence -> RAG/CVE ->
//! compliance -> CVSS/CWE -> triage -> bounty -> export.

use crate::ai::{self, BountyConfig, PayloadConfig, TriageConfig};
use crate::checks::{builtin, classic, exposure, feature};
use crate::crawl::{self, CrawlConfig};
use crate::diff::{dedupe_findings, filter_retest_new};
use crate::findings::{ScanResultBundle, Severity, Vuln, VulnVec};
use crate::formats::{self, ExportOptions};
use crate::http::{HttpClient, HttpConfig};
use crate::pipeline;
use crate::plugins;
use crate::recon::{self, ReconConfig};
use crate::secrets::{self, SecretsConfig};
use crate::templates::{self, Template};
use deep_eye_ai::LlmProvider;
use deep_eye_core::scope::{ScopeConfig, ScopePolicy};
use deep_eye_core::AppConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

pub type ScanResults = ScanResultBundle;

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub enable_recon: bool,
    pub full_scan: bool,
    pub quick_scan: bool,
    pub scan_subdomains: bool,
    pub scope_nl: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineConfigView {
    pub enabled_checks: Vec<String>,
    pub payload_generation: PayloadConfigView,
    pub reporting_dedupe: bool,
    pub compliance_enabled: bool,
    pub compliance_frameworks: Vec<String>,
    pub secrets_enabled: bool,
    pub secrets_min_entropy: f64,
    pub secret_whitelist_emails: Vec<String>,
    pub secret_whitelist_domains: Vec<String>,
    pub ai_triage: TriageConfigView,
    pub bug_bounty: BountyConfigView,
    pub evidence_summary_enabled: bool,
    pub evidence_summary_min_severity: String,
    pub evidence_summary_max_findings: usize,
    pub fp_replay_enabled: bool,
    pub openapi_enabled: bool,
    pub openapi_source: String,
    pub templates_enabled: bool,
    pub template_directories: Vec<String>,
    pub plugin_manager_enabled: bool,
    pub plugin_directory: String,
    pub recon: ReconConfigView,
    pub auth_session: AuthSessionConfigView,
    pub captcha_enabled: bool,
    pub captcha_skip_protected: bool,
    pub captcha_vendors: Vec<String>,
    pub oast_enabled: bool,
    pub oast_host: String,
    pub oast_port: u16,
    pub oast_callback_url: String,
    pub ai_planner_enabled: bool,
    pub idor_max_swaps: usize,
    pub jwt_deep_weak_secrets: Vec<String>,
    pub stored_xss_marker: String,
    pub directory_bruteforce_enabled: bool,
    pub directory_wordlist: Vec<String>,
    pub port_scanner_enabled: bool,
    pub port_scanner_ports: Vec<u16>,
    pub mobile_enabled: bool,
    pub passive_mode: bool,
    pub experimental_enabled: bool,
    pub notifications: crate::notify::NotificationsConfig,
    pub rate_limit_rps: f64,
    pub proxy: Option<String>,
    pub custom_headers: BTreeMap<String, String>,
    pub cookies: BTreeMap<String, String>,
    pub mobile_platform: String,
    pub mobile_package: String,
    pub mobile_artifact: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadConfigView {
    pub use_ai: bool,
    pub context_aware: bool,
    pub cve_database: bool,
    pub use_payload_obfuscation: bool,
}
impl Default for PayloadConfigView {
    fn default() -> Self {
        Self {
            use_ai: true,
            context_aware: true,
            cve_database: true,
            use_payload_obfuscation: false,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageConfigView {
    pub enabled: bool,
    pub drop_false_positives: bool,
    pub drop_threshold: f32,
    pub min_severity: String,
}
impl Default for TriageConfigView {
    fn default() -> Self {
        Self {
            enabled: false,
            drop_false_positives: false,
            drop_threshold: 0.8,
            min_severity: "high".into(),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BountyConfigView {
    pub enabled: bool,
    pub format: String,
    pub min_severity: String,
    pub output_directory: String,
    pub one_file_per_vuln: bool,
}
impl Default for BountyConfigView {
    fn default() -> Self {
        Self {
            enabled: false,
            format: "hackerone".into(),
            min_severity: "high".into(),
            output_directory: "reports/bounty".into(),
            one_file_per_vuln: true,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReconConfigView {
    pub enabled_modules: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthSessionConfigView {
    pub enabled: bool,
    pub default_role: String,
    pub store_path: String,
}

/// Parse `AppConfig` from core into engine config view with safe defaults.
pub fn config_view_from_app(cfg: &AppConfig) -> EngineConfigView {
    let mut v = EngineConfigView {
        proxy: cfg.scanner.proxy.clone(),
        custom_headers: cfg.scanner.custom_headers.clone(),
        cookies: cfg.scanner.cookies.clone(),
        ..Default::default()
    };
    v.enabled_checks = default_enabled_checks();
    v.reporting_dedupe = true;
    v.secrets_enabled = true;
    v.secrets_min_entropy = 4.5;
    v.templates_enabled = false;
    v.template_directories = vec!["templates".into()];
    v.plugin_manager_enabled = false;
    v.plugin_directory = "plugins".into();
    v.captcha_enabled = false;
    v.captcha_skip_protected = true;
    v.oast_host = "127.0.0.1".into();
    v.oast_port = 9999;
    v.idor_max_swaps = 5;
    v.jwt_deep_weak_secrets = vec![
        "secret".into(),
        "password".into(),
        "123456".into(),
        "changeme".into(),
    ];
    v.stored_xss_marker = "deepeye_sxss_".into();
    v.directory_bruteforce_enabled = false;
    v.port_scanner_enabled = false;
    v.port_scanner_ports = vec![80, 443, 8080, 8443];
    v.mobile_platform = "android".into();
    v.openapi_source = String::new();
    v.reporting_dedupe = true;
    v.compliance_frameworks = vec!["pci_dss".into(), "soc2".into(), "iso_27001".into()];
    v.evidence_summary_min_severity = "high".into();
    v.evidence_summary_max_findings = 15;
    v.oast_enabled = false;
    v.openapi_enabled = false;
    v.ai_planner_enabled = false;
    v.passive_mode = false;
    v.experimental_enabled = false;
    v.rate_limit_rps = 10.0;
    v
}

pub fn default_enabled_checks() -> Vec<String> {
    [
        "sql_injection",
        "xss",
        "command_injection",
        "ssrf",
        "xxe",
        "path_traversal",
        "csrf",
        "open_redirect",
        "cors_misconfiguration",
        "security_misconfiguration",
        "lfi",
        "rfi",
        "ssti",
        "crlf_injection",
        "host_header_injection",
        "ldap_injection",
        "xml_injection",
        "insecure_deserialization",
        "authentication_bypass",
        "information_disclosure",
        "sensitive_data_exposure",
        "jwt_vulnerabilities",
        "broken_authentication",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

pub struct ScanEngine {
    pub target_url: String,
    pub http: HttpClient,
    pub config: EngineConfigView,
    pub llm: Option<Arc<dyn LlmProvider>>,
    pub scope: Option<ScopePolicy>,
    pub export_opts: ExportOptions,
}

impl ScanEngine {
    pub fn new(target_url: impl Into<String>, http: HttpClient) -> Self {
        Self {
            target_url: target_url.into(),
            http,
            config: EngineConfigView {
                enabled_checks: default_enabled_checks(),
                ..Default::default()
            },
            llm: None,
            scope: None,
            export_opts: ExportOptions::default(),
        }
    }

    pub fn from_app_config(
        target_url: impl Into<String>,
        app: &AppConfig,
        llm: Option<Arc<dyn LlmProvider>>,
    ) -> Result<Self, String> {
        let scope = ScopePolicy::from_config(&app.scope)?;
        let hc = HttpConfig {
            timeout: std::time::Duration::from_secs(app.scanner.timeout_secs.max(1)),
            verify_ssl: app.scanner.verify_ssl,
            max_response_size: app.scanner.max_urls.max(1) as usize * 1024 * 1024,
            proxy: app.scanner.proxy.clone(),
            custom_headers: app.scanner.custom_headers.clone(),
            cookies: app.scanner.cookies.clone(),
            ..Default::default()
        };
        let http = HttpClient::new(hc, Some(scope.clone())).map_err(|e| e.to_string())?;
        let mut engine = Self::new(target_url, http);
        engine.scope = Some(scope);
        engine.llm = llm;
        let view = config_view_from_app(app);
        engine.config = view;
        Ok(engine)
    }

    pub fn vulnerabilities(&self) -> Vec<Vuln> {
        Vec::new()
    }

    fn default_payload_config(&self) -> PayloadConfig {
        let p = &self.config.payload_generation;
        PayloadConfig {
            use_ai: p.use_ai,
            context_aware: p.context_aware,
            cve_database: p.cve_database,
            use_payload_obfuscation: p.use_payload_obfuscation,
            oast_callback_url: self.config.oast_callback_url.clone(),
        }
    }

    pub async fn scan(&self, opts: ScanOptions) -> ScanResultBundle {
        let start = deep_eye_core::timeutil::Timestamp::now();
        let mut bundle = ScanResultBundle {
            target: self.target_url.clone(),
            start_time: Some(start.to_rfc3339()),
            ..Default::default()
        };

        let mut scope_cfg: ScopeConfig = self
            .scope
            .as_ref()
            .map(|_| ScopeConfig::default())
            .unwrap_or_default();
        if let Some(scope) = &self.scope {
            // Reconstruct basic scope enabled state from policy for NL merge if needed.
            scope_cfg.enabled = scope.is_enabled();
        }
        if let Some(nl) = &opts.scope_nl {
            crate::scope_nl::apply_nl_scope(&mut scope_cfg, nl);
        }
        let scope = ScopePolicy::from_config(&scope_cfg)
            .ok()
            .or_else(|| self.scope.clone());

        // Optional OAST callback server for the scan lifetime.
        let mut oast: Option<pipeline::OastServer> = None;
        if self.config.oast_enabled {
            let mut srv = pipeline::OastServer::new(pipeline::OastConfig {
                enabled: true,
                host: self.config.oast_host.clone(),
                port: self.config.oast_port,
            });
            if srv.start().is_ok() {
                oast = Some(srv);
            }
        }

        // Optional auth-session role application (cookies/headers for authenticated scans).
        if self.config.auth_session.enabled && !self.config.auth_session.store_path.is_empty() {
            let mut store =
                pipeline::AuthSessionStore::load_from_file(&self.config.auth_session.store_path);
            let role_name = if self.config.auth_session.default_role.is_empty() {
                "default"
            } else {
                &self.config.auth_session.default_role
            };
            let applied = store.apply_role(role_name).cloned();
            if let Ok(auth) = applied {
                for (k, val) in &auth.cookies {
                    self.http.set_header("Cookie", &format!("{k}={val}"));
                }
                for (k, val) in &auth.headers {
                    self.http.set_header(k, val);
                }
            }
        }

        // Phase 1: recon (optional)
        let mut recon_summary = String::new();
        if opts.enable_recon || !self.config.recon.enabled_modules.is_empty() {
            let r = recon::run_recon(
                &self.http,
                &self.target_url,
                &ReconConfig {
                    enabled_modules: self.config.recon.enabled_modules.clone(),
                    base_url: self.target_url.clone(),
                },
            )
            .await;
            let mut subdomains = r.subdomains.clone();
            if opts.scan_subdomains && subdomains.is_empty() {
                let domain = crate::recon::extract_domain(&self.target_url);
                subdomains =
                    pipeline::discover_subdomains_by_dns(&domain, crate::recon::COMMON_SUBDOMAINS)
                        .await;
            }
            recon_summary = format!(
                "tech={} subdomains={}",
                r.technologies.join(","),
                subdomains.len()
            );
            bundle.reconnaissance = Some(serde_json::to_value(&r).unwrap_or(Value::Null));
        }

        // Phase 2: crawl + openapi seed
        let crawl_cfg = CrawlConfig::default();
        let crawl_res = if opts.quick_scan {
            crawl::CrawlResult {
                urls: vec![self.target_url.clone()],
                pages: vec![],
                errors: vec![],
            }
        } else {
            crawl::crawl(
                &self.http,
                &self.target_url,
                &crawl_cfg,
                scope.as_ref(),
                |_| {},
            )
            .await
        };
        let mut urls = crawl_res.urls.clone();
        if self.config.openapi_enabled && !self.config.openapi_source.is_empty() {
            if let Ok(spec) = crate::pipeline::openapi::load_openapi_source(
                &self.config.openapi_source,
                &self.http,
            )
            .await
            {
                let eps = crate::pipeline::openapi::expand_endpoints(&spec, &self.target_url);
                bundle.openapi_endpoints = Some(eps.len());
                for e in eps {
                    if !urls.contains(&e) {
                        urls.push(e);
                    }
                }
            }
        }
        // AI planner can adjust URL cap/threads (no-op without LLM).
        if self.config.ai_planner_enabled {
            if let Some(provider) = &self.llm {
                let plan = ai::plan_with_ai(
                    provider,
                    &self.config.enabled_checks,
                    urls.len().max(50),
                    5,
                    600,
                    &recon_summary,
                )
                .await;
                bundle.attack_plan = Some(serde_json::to_value(&plan).unwrap_or(Value::Null));
                if plan.max_urls < urls.len() {
                    urls.truncate(plan.max_urls);
                }
            } else {
                let plan = ai::plan_without_ai(
                    &self.config.enabled_checks,
                    urls.len().max(50),
                    5,
                    600,
                    &[],
                );
                bundle.attack_plan = Some(serde_json::to_value(&plan).unwrap_or(Value::Null));
            }
        }
        bundle.urls_crawled = crawl_res.urls.len();
        bundle.discovered_urls = urls.clone();

        // Phase 3: per-URL scanning
        let mut findings: Vec<Vuln> = Vec::new();
        if self.config.mobile_enabled && !self.config.mobile_artifact.is_empty() {
            if let Ok(text) = std::fs::read_to_string(&self.config.mobile_artifact) {
                findings.extend(classic::mobile::scan_mobile_text(
                    &text,
                    &self.config.mobile_platform,
                    &self.config.mobile_package,
                ));
            }
        }
        let mut anomaly = classic::infra::AnomalyDetector::default();
        let templates: Vec<Template> = if self.config.templates_enabled {
            templates::load_templates(&self.config.template_directories, None, None)
        } else {
            Vec::new()
        };
        let (plugins_list, _plugin_report) = if self.config.plugin_manager_enabled {
            plugins::load_plugin_manifests(
                std::path::Path::new(&self.config.plugin_directory),
                true,
            )
        } else {
            (Vec::new(), Default::default())
        };
        let secrets_cfg = SecretsConfig {
            enabled: self.config.secrets_enabled,
            min_entropy: self.config.secrets_min_entropy,
            check_entropy: true,
            whitelist_emails: self.config.secret_whitelist_emails.clone(),
            whitelist_domains: self.config.secret_whitelist_domains.clone(),
        };
        let payload_cfg = self.default_payload_config();

        for url in &urls {
            if let Some(sc) = &scope {
                if !sc.is_allowed(url).is_allow() {
                    continue;
                }
            }
            let initial = match self.http.get(url, None).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let headers = initial.headers.clone();
            let body = initial.body.clone();
            if self.config.captcha_enabled
                && self.config.captcha_skip_protected
                && pipeline::detect_captcha(&body, &self.config.captcha_vendors).is_some()
            {
                continue;
            }
            anomaly.record(initial.duration_ms as f64, initial.body_bytes);
            if let Some(mut finding) =
                anomaly.detect_finding(url, initial.duration_ms as f64, initial.body_bytes, 1.5)
            {
                finding
                    .extra
                    .insert("module".into(), serde_json::json!("ml_detection"));
                findings.push(finding);
            }
            let forms = extract_forms(&body);
            let ctx = builtin::ScanContext {
                url: url.clone(),
                response: Some(initial.clone()),
                forms,
                cookies: initial
                    .header("cookie")
                    .map(parse_cookies)
                    .unwrap_or_default(),
                headers: headers.clone(),
                html_content: body.clone(),
            };
            let payloads = ai::generate_payloads(
                &payload_cfg,
                self.llm.as_ref(),
                url,
                &recon::detect_technologies(&headers, &body),
                false,
            )
            .await;
            findings.extend(
                self.scan_url(
                    url,
                    &ctx,
                    &payloads,
                    &templates,
                    &plugins_list,
                    &secrets_cfg,
                    self.config.passive_mode,
                )
                .await,
            );
        }

        // Phase 4: post-scan pipeline
        if self.config.reporting_dedupe {
            findings = dedupe_findings(findings, true);
        }
        // AI triage MUST run before fp_replay (parity bug fix documented in research).
        if self.config.ai_triage.enabled {
            if let Some(provider) = &self.llm {
                let mut tri_cfg = TriageConfig {
                    enabled: self.config.ai_triage.enabled,
                    drop_false_positives: self.config.ai_triage.drop_false_positives,
                    drop_threshold: self.config.ai_triage.drop_threshold,
                    min_severity: self.config.ai_triage.min_severity.clone(),
                };
                let mut triaged = findings.clone();
                ai::triage_vulnerabilities(provider, &mut triaged, &tri_cfg).await;
                tri_cfg.enabled = true;
                findings = triaged;
            }
        }
        if self.config.fp_replay_enabled {
            findings = ai::fp_replay(&self.http, findings).await;
        }
        if self.config.evidence_summary_enabled {
            if let Some(provider) = &self.llm {
                let min_sev = Severity::parse(&self.config.evidence_summary_min_severity)
                    .unwrap_or(Severity::High);
                ai::summarize_evidence(
                    provider,
                    &mut findings,
                    min_sev,
                    self.config.evidence_summary_max_findings,
                )
                .await;
            }
        }
        if self.config.reporting_dedupe {
            findings = dedupe_findings(findings, true);
        }
        if self.config.bug_bounty.enabled {
            if let Some(provider) = &self.llm {
                let bounty_cfg = make_bounty_config(&self.config.bug_bounty);
                ai::generate_bounty_reports(provider, &mut findings, &bounty_cfg).await;
            }
        }
        if self.config.notifications.enabled {
            let note = crate::notify::ScanNotification::from_findings(&self.target_url, &findings);
            let _ = crate::notify::send_notifications(&self.config.notifications, &note).await;
        }
        if let Some(srv) = &oast {
            let callbacks = srv.callbacks();
            for cb in callbacks {
                findings.push(Vuln::new(
                    "OAST Callback Received",
                    "high",
                    self.target_url.clone(),
                    format!("{} {} from {}", cb.method, cb.path, cb.source_ip),
                    "Out-of-band interaction confirms server-side request/execution; triage the originating injection.",
                ));
            }
        }
        bundle.vulnerabilities = findings;
        bundle.severity_summary = bundle.severity_summary();
        bundle.end_time = Some(deep_eye_core::timeutil::Timestamp::now().to_rfc3339());
        bundle.duration = bundle
            .start_time
            .as_ref()
            .and_then(|s| deep_eye_core::timeutil::Timestamp::parse_rfc3339(s))
            .map(|s| {
                format!(
                    "{}s",
                    deep_eye_core::timeutil::Timestamp::now()
                        .duration_since(s)
                        .as_secs()
                )
            });
        bundle.config = Some(
            serde_json::json!({"threads": 5, "scan_mode": if opts.full_scan {"full"} else if opts.quick_scan {"quick"} else {"standard"}}),
        );
        bundle
    }

    #[allow(clippy::too_many_arguments)]
    async fn scan_url(
        &self,
        url: &str,
        ctx: &builtin::ScanContext,
        payloads: &ai::PayloadBundle,
        templates: &[Template],
        plugins_list: &[plugins::DeclarativePlugin],
        secrets_cfg: &SecretsConfig,
        passive: bool,
    ) -> VulnVec {
        let mut out = Vec::new();
        let checks: std::collections::HashSet<&str> = self
            .config
            .enabled_checks
            .iter()
            .map(|s| s.as_str())
            .collect();
        let passive_ok = [
            "security_misconfiguration",
            "information_disclosure",
            "sensitive_data_exposure",
            "secret_scanning",
            "waf_fingerprint",
            "cloud_misconfig",
            "supply_chain_js",
            "cors_csp",
            "cors_misconfiguration",
            "broken_authentication",
            "jwt_vulnerabilities",
            "jwt_deep",
            "graphql_deep",
            "directory_bruteforce",
            "subdomain_takeover",
            "saml_attacks",
            "cache_poisoning",
            "openapi",
            "api_security",
            "authentication",
        ];
        let has = |k: &str| checks.contains(k) && (!passive || passive_ok.contains(&k));

        // Built-in checks
        if has("sql_injection") {
            out.extend(
                builtin::check_sql_injection(&self.http, url, ctx, &payloads.sql_injection).await,
            );
        }
        if has("xss") {
            out.extend(builtin::check_xss(&self.http, url, ctx, &payloads.xss).await);
        }
        if has("command_injection") {
            out.extend(
                builtin::check_command_injection(&self.http, url, ctx, &payloads.command_injection)
                    .await,
            );
        }
        if has("ssrf") {
            out.extend(builtin::check_ssrf(&self.http, url, ctx, &payloads.ssrf).await);
        }
        if let Some(resp) = &ctx.response {
            if has("xxe") {
                out.extend(builtin::check_xxe(&self.http, url, &payloads.xxe).await);
            }
            if has("xml_injection") {
                out.extend(builtin::check_xml_injection(&self.http, url, &[]).await);
            }
            if has("csrf") {
                out.extend(builtin::check_csrf(&self.http, url, ctx).await);
            }
            if has("cors_misconfiguration") {
                out.extend(builtin::check_cors(&self.http, url).await);
            }
            if has("security_misconfiguration") {
                out.extend(builtin::check_security_headers(&self.http, url).await);
            }
            if has("host_header_injection") {
                out.extend(builtin::check_host_header_injection(&self.http, url).await);
            }
            if has("insecure_deserialization") {
                out.extend(builtin::check_insecure_deserialization(&self.http, url).await);
            }
            if has("authentication_bypass") {
                out.extend(builtin::check_authentication_bypass(&self.http, url).await);
            }
            if has("information_disclosure") {
                out.extend(builtin::check_information_disclosure(&self.http, url).await);
            }
            if has("sensitive_data_exposure") {
                out.extend(builtin::check_sensitive_data_exposure(&self.http, url).await);
            }
            if has("jwt_vulnerabilities") {
                out.extend(builtin::check_jwt_vulnerabilities(&self.http, url).await);
            }
            if has("broken_authentication") {
                out.extend(builtin::check_broken_authentication(&self.http, url).await);
            }
            let _ = resp;
        }
        if has("path_traversal") {
            out.extend(
                builtin::check_path_traversal(&self.http, url, ctx, &payloads.path_traversal).await,
            );
        }
        if has("lfi") {
            out.extend(builtin::check_lfi(&self.http, url, ctx, &payloads.lfi).await);
        }
        if has("rfi") {
            out.extend(
                builtin::check_rfi(
                    &self.http,
                    url,
                    ctx,
                    &payloads.rfi,
                    &self.config.oast_callback_url,
                )
                .await,
            );
        }
        if has("ssti") {
            out.extend(builtin::check_ssti(&self.http, url, ctx, &payloads.ssti).await);
        }
        if has("ldap_injection") {
            out.extend(
                builtin::check_ldap_injection(&self.http, url, ctx, &payloads.ldap_injection).await,
            );
        }
        if has("crlf_injection") {
            out.extend(
                builtin::check_crlf_injection(&self.http, url, ctx, &payloads.crlf_injection).await,
            );
        }
        if has("open_redirect") {
            out.extend(
                builtin::check_open_redirect(&self.http, url, ctx, &payloads.open_redirect).await,
            );
        }

        // Classic modules
        if has("api_security") || has("api_vulnerabilities") {
            out.extend(classic::web::check_api_security(&self.http, url, ctx).await);
        }
        if has("graphql_vulnerabilities") || has("graphql_security") {
            out.extend(classic::web::check_graphql_basic(&self.http, url).await);
        }
        if has("business_logic") {
            out.extend(classic::web::check_business_logic(&self.http, url, ctx).await);
        }
        if has("authentication") {
            out.extend(classic::web::check_authentication(&self.http, url, ctx).await);
        }
        if has("file_upload") {
            out.extend(classic::web::check_file_upload(&self.http, url, ctx).await);
        }
        if has("websocket") {
            out.extend(classic::web::check_websocket(&self.http, url).await);
        }
        if has("nosql_injection") {
            out.extend(classic::web::check_nosql_injection(&self.http, url, ctx).await);
        }
        if has("http_smuggling") {
            out.extend(classic::web::check_http_smuggling(&self.http, url).await);
        }
        if has("race_condition") {
            out.extend(classic::web::check_race_condition(&self.http, url, ctx).await);
        }
        if has("log4shell") {
            out.extend(classic::web::check_log4shell(&self.http, url, ctx).await);
        }
        if has("oauth_testing") {
            out.extend(classic::web::check_oauth_testing(&self.http, url, ctx).await);
        }
        if has("mass_assignment") {
            out.extend(classic::web::check_mass_assignment(&self.http, url, ctx).await);
        }
        if has("prototype_pollution") {
            out.extend(classic::web::check_prototype_pollution(&self.http, url, ctx).await);
        }
        // Defensive / blue-team modules (offline analysis of the response).
        if let Some(resp) = &ctx.response {
            let header_pairs: Vec<(String, String)> = resp
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if has("defense_headers") {
                out.extend(crate::defense::headers::analyze(&header_pairs));
            }
            if has("defense_misconfig") {
                let response = crate::defense::misconfig::Response {
                    url,
                    status: resp.status,
                    headers: &header_pairs,
                    body: resp.body.as_bytes(),
                };
                out.extend(crate::defense::misconfig::analyze(&response));
            }
            if has("defense_tls") && url.starts_with("https://") {
                if let Some(info) = crate::defense::tls::inspect_pem(&resp.body) {
                    out.extend(crate::defense::tls::analyze_info(
                        &info,
                        url::Url::parse(url)
                            .ok()
                            .and_then(|u| u.host_str().map(String::from))
                            .as_deref(),
                        crate::defense::tls::now(),
                    ));
                }
            }
            if has("defense_forensics") {
                out.extend(crate::defense::forensics::analyze_access(&resp.body));
                out.extend(crate::defense::forensics::analyze_auth(&resp.body));
            }
            if has("defense_threat_intel") {
                let feed = crate::defense::threat_intel::parse_any(include_str!(
                    "defense/fixtures/feed.yaml"
                ));
                out.extend(crate::defense::threat_intel::analyze(
                    &feed, &resp.body, url,
                ));
            }
            if has("defense_hardening") {
                let report =
                    crate::defense::hardening::web(&crate::defense::fixtures::hardening_snapshot());
                out.extend(report.findings());
            }
        }
        if has("secret_scanning") {
            if let Some(resp) = &ctx.response {
                out.extend(secrets::scan_content(
                    url,
                    &resp.body,
                    "response_body",
                    secrets_cfg,
                ));
            }
        }

        // Feature testers
        if has("cors_csp") {
            out.extend(feature::web::check_cors_csp(&self.http, url).await);
        }
        if has("jwt_deep") {
            out.extend(
                feature::web::check_jwt_deep(&self.http, url, &self.config.jwt_deep_weak_secrets)
                    .await,
            );
        }
        if has("graphql_deep") {
            out.extend(feature::web::check_graphql_deep(&self.http, url).await);
        }
        if has("idor") {
            out.extend(feature::web::check_idor(&self.http, url, self.config.idor_max_swaps).await);
        }
        if has("stored_xss") {
            out.extend(
                feature::web::check_stored_xss(
                    &self.http,
                    url,
                    ctx,
                    &self.config.stored_xss_marker,
                )
                .await,
            );
        }
        if has("email_injection") {
            out.extend(feature::web::check_email_injection(&self.http, url, ctx).await);
        }
        if has("cache_deception") {
            out.extend(feature::web::check_cache_deception(&self.http, url).await);
        }
        if has("h2_smuggle") {
            out.extend(feature::web::check_h2_smuggle(&self.http, url).await);
        }
        if has("supply_chain_js") {
            out.extend(feature::web::check_supply_chain_js(&self.http, url).await);
        }
        if has("waf_fingerprint") {
            out.extend(feature::web::check_waf_fingerprint(&self.http, url).await);
        }
        if has("ssrf_cloud") {
            out.extend(feature::web::check_ssrf_cloud(&self.http, url, ctx).await);
        }
        if has("open_redirect_deep") {
            out.extend(feature::web::check_open_redirect_deep(&self.http, url, ctx).await);
        }
        if has("hpp_pollution") {
            out.extend(feature::web::check_hpp_pollution(&self.http, url, ctx).await);
        }
        if has("http_method_override") {
            out.extend(feature::web::check_http_method_override(&self.http, url).await);
        }
        if has("host_header_deep") {
            out.extend(feature::web::check_host_header_deep(&self.http, url).await);
        }
        if has("crlf_header_inject_deep") {
            out.extend(feature::web::check_crlf_header_inject_deep(&self.http, url, ctx).await);
        }
        if has("ssti_engines") {
            out.extend(feature::web::check_ssti_engines(&self.http, url, ctx).await);
        }
        if has("api_bola_deep") {
            out.extend(feature::web::check_api_bola_deep(&self.http, url).await);
        }
        if has("websocket_deep") {
            out.extend(feature::web::check_websocket_deep(&self.http, url).await);
        }
        if has("sse_injection") {
            out.extend(feature::web::check_sse_injection(&self.http, url).await);
        }
        if has("cloud_misconfig") {
            out.extend(feature::web::check_cloud_misconfig(&self.http, url).await);
        }
        if has("php_webshell") {
            out.extend(feature::web::check_php_webshell(&self.http, url).await);
        }

        // Extra engine modules
        if has("directory_bruteforce") {
            let wl = if self.config.directory_wordlist.is_empty() {
                None
            } else {
                Some(self.config.directory_wordlist.as_slice())
            };
            out.extend(classic::infra::check_directory_bruteforce(&self.http, url, wl).await);
        }
        if has("port_scanner") {
            let host = url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(String::from))
                .unwrap_or_default();
            if !host.is_empty() && self.config.port_scanner_enabled {
                let cfg = classic::infra::PortScanConfig {
                    ports: self.config.port_scanner_ports.clone(),
                    ..Default::default()
                };
                out.extend(classic::infra::check_port_scanner(&host, &cfg).await);
            }
        }
        if has("subdomain_takeover") {
            out.extend(classic::infra::check_subdomain_takeover(&self.http, url).await);
        }
        if has("cache_poisoning") {
            out.extend(classic::infra::check_cache_poisoning(&self.http, url).await);
        }
        if has("saml_attacks") {
            out.extend(classic::infra::check_saml_attacks(&self.http, url).await);
        }
        // Passive accidental-disclosure probes (fixed path lists, no payloads).
        if has("exposed_vcs") {
            out.extend(exposure::check_exposed_vcs(&self.http, url).await);
        }
        if has("backup_files") {
            out.extend(exposure::check_backup_files(&self.http, url).await);
        }
        if has("source_map_leak") {
            out.extend(exposure::check_source_map_leak(&self.http, url).await);
        }
        if has("directory_listing") {
            out.extend(exposure::check_directory_listing(&self.http, url).await);
        }
        if has("api_schema_exposure") {
            out.extend(exposure::check_api_schema_exposure(&self.http, url).await);
        }

        // Secrets scanner
        if let Some(resp) = &ctx.response {
            out.extend(secrets::scan_response(
                url,
                &resp.body,
                &resp.headers,
                secrets_cfg,
            ));
            if let Some(p) = &ctx.response {
                if let Some(gh) = p.header("content-type") {
                    let _ = gh;
                }
            }
            let _ = plugins::run_plugins(plugins_list, url, resp.status, &resp.headers, &resp.body);
            out.extend(plugins::run_plugins(
                plugins_list,
                url,
                resp.status,
                &resp.headers,
                &resp.body,
            ));
        }
        for t in templates {
            out.extend(templates::run_template(&self.http, t, url).await);
        }
        // CVE enrichment (builtin seed)
        let entries = crate::cve::builtin_seed_entries();
        for v in out.iter_mut() {
            crate::cve::enrich_vulnerability(v, &entries);
        }
        // Compliance enrichment per finding
        if self.config.compliance_enabled {
            crate::compliance::enrich_vulnerabilities(&mut out, &self.config.compliance_frameworks);
        }
        crate::compliance::enrich_cvss_cwe(&mut out);
        if has("defense_mappings") {
            for v in out.iter_mut() {
                let m = crate::defense::mappings::map(v);
                v.extra.insert(
                    "attack_techniques".into(),
                    serde_json::to_value(&m.attack).unwrap_or(Value::Null),
                );
                v.extra.insert("d3fend".into(), serde_json::json!(m.d3fend));
                v.extra
                    .insert("sigma".into(), serde_json::json!(m.sigma.to_yaml()));
            }
        }
        out
    }

    pub async fn export(
        &self,
        results: &Value,
        formats: &[String],
        output_dir: &str,
        stem: &str,
    ) -> Vec<(String, Result<(), String>)> {
        let mut out = Vec::new();
        for fmt in formats {
            let ext = match fmt.as_str() {
                "junit" => "junit.xml",
                "sarif" => "sarif.json",
                other => other,
            };
            let path = std::path::Path::new(output_dir).join(format!("{stem}.{ext}"));
            out.push((
                path.to_string_lossy().to_string(),
                formats::generate(results, fmt, &path, &self.export_opts),
            ));
        }
        out
    }
}

fn extract_forms(html: &str) -> Vec<String> {
    let re = regex::Regex::new(r"(?is)<form[\s\S]*?</form>").unwrap();
    re.find_iter(html).map(|m| m.as_str().to_string()).collect()
}

fn parse_cookies(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            out.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

/// Run post-scan standalone helpers used by CLI/tests.
pub fn apply_retest_new(mut bundle: ScanResultBundle, baseline: &Value) -> ScanResultBundle {
    bundle.vulnerabilities = filter_retest_new(bundle.vulnerabilities, baseline);
    bundle.severity_summary = bundle.severity_summary();
    bundle
}

pub fn make_bounty_config(view: &BountyConfigView) -> BountyConfig {
    BountyConfig {
        enabled: view.enabled,
        format: view.format.clone(),
        min_severity: view.min_severity.clone(),
        output_directory: view.output_directory.clone(),
        one_file_per_vuln: view.one_file_per_vuln,
    }
}
