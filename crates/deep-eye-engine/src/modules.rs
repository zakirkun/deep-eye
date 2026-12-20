//! Auto-registration of every engine module into the core module registry.
//!
//! Each entry is link-time collected (`inventory`); nothing here is a runtime
//! list to keep in sync by hand. `tests/modules_registry.rs` validates the ids
//! against `engine.rs` dispatch names and the container tool registry.

use deep_eye_core::{register_module, ModuleCapability, ModuleKind};

/// Check that sends attack payloads.
const ACTIVE_CHECK: ModuleCapability =
    ModuleCapability::NEEDS_NETWORK.union(ModuleCapability::READS_UNTRUSTED_INPUT);
/// Check that sends no payloads (allowed in passive mode).
const PASSIVE_CHECK: ModuleCapability = ACTIVE_CHECK.union(ModuleCapability::PASSIVE_ONLY);
/// External binary run inside the Kali container.
const KALI_TOOL: ModuleCapability =
    ModuleCapability::NEEDS_CONTAINER_KALI.union(ModuleCapability::NEEDS_NETWORK);

macro_rules! check {
    ($id:literal) => {
        register_module!(
            $id,
            ModuleKind::Check,
            concat!("check: ", $id),
            ACTIVE_CHECK,
            "deep-eye-engine"
        );
    };
}
macro_rules! passive_check {
    ($id:literal) => {
        register_module!(
            $id,
            ModuleKind::Check,
            concat!("passive check: ", $id),
            PASSIVE_CHECK,
            "deep-eye-engine"
        );
    };
}
macro_rules! kali_tool {
    ($name:literal) => {
        register_module!(
            concat!("container_", $name),
            ModuleKind::Tool,
            concat!("Kali container tool: ", $name),
            Some("tools.container_enabled"),
            KALI_TOOL,
            "deep-eye-tools"
        );
    };
}
macro_rules! service {
    ($id:literal, $desc:literal, $caps:expr) => {
        register_module!($id, ModuleKind::Pipeline, $desc, $caps, "deep-eye-engine");
    };
}

/// Force the module registrations to be linked in.
///
/// Descriptors are static; referencing anything in this module keeps the
/// registration object file when the engine links. Prefer [`registry`], which
/// does this for you.
pub fn register_modules() {}

/// Registry over every module linked into this binary.
///
/// Use this instead of `ModuleRegistry::new()` from consumers that link the
/// engine: it pins the registration object file so link-time collection is not
/// dropped by the linker.
pub fn registry() -> deep_eye_core::ModuleRegistry {
    register_modules();
    deep_eye_core::ModuleRegistry::new()
}

// --- Checks: engine dispatch names (engine.rs `has("...")`) ---
check!("api_bola_deep");
passive_check!("api_security");
check!("api_vulnerabilities");
passive_check!("authentication");
check!("authentication_bypass");
passive_check!("broken_authentication");
check!("business_logic");
check!("cache_deception");
passive_check!("cache_poisoning");
passive_check!("cloud_misconfig");
check!("command_injection");
passive_check!("cors_csp");
passive_check!("cors_misconfiguration");
check!("crlf_header_inject_deep");
check!("crlf_injection");
check!("csrf");
passive_check!("directory_bruteforce");
check!("email_injection");
check!("file_upload");
passive_check!("graphql_deep");
check!("graphql_security");
check!("graphql_vulnerabilities");
check!("h2_smuggle");
check!("host_header_deep");
check!("host_header_injection");
check!("hpp_pollution");
check!("http_method_override");
check!("http_smuggling");
check!("idor");
passive_check!("information_disclosure");
check!("insecure_deserialization");
passive_check!("jwt_deep");
passive_check!("jwt_vulnerabilities");
check!("ldap_injection");
check!("lfi");
check!("log4shell");
check!("mass_assignment");
check!("nosql_injection");
check!("oauth_testing");
check!("open_redirect");
check!("open_redirect_deep");
check!("path_traversal");
check!("php_webshell");
check!("port_scanner");
check!("prototype_pollution");
check!("race_condition");
check!("rfi");
passive_check!("saml_attacks");
passive_check!("secret_scanning");
passive_check!("security_misconfiguration");
passive_check!("sensitive_data_exposure");
check!("sql_injection");
check!("sse_injection");
check!("ssrf");
check!("ssrf_cloud");
check!("ssti");
check!("ssti_engines");
check!("stored_xss");
passive_check!("subdomain_takeover");
passive_check!("supply_chain_js");
passive_check!("waf_fingerprint");
check!("websocket");
check!("websocket_deep");
check!("xml_injection");
check!("xss");
check!("xxe");

// --- Container tools (deep-eye-tools TOOL_REGISTRY) ---
kali_tool!("curl");
kali_tool!("dig");
kali_tool!("ffuf");
kali_tool!("gobuster");
kali_tool!("httpx");
kali_tool!("jq");
kali_tool!("naabu");
kali_tool!("nikto");
kali_tool!("nmap");
kali_tool!("nuclei");
kali_tool!("openssl");
kali_tool!("sqlmap");
kali_tool!("subfinder");
kali_tool!("testssl");
kali_tool!("wafw00f");
kali_tool!("whatweb");

// --- Defensive / blue-team modules (`defense/`) ---
passive_check!("defense_headers");
passive_check!("defense_misconfig");
passive_check!("defense_tls");
passive_check!("defense_forensics");
passive_check!("defense_threat_intel");
passive_check!("defense_hardening");
passive_check!("defense_mappings");

// --- Pipeline services ---
service!(
    "http_client",
    "rate-limited HTTP client with retry",
    ModuleCapability::NEEDS_NETWORK
);
service!(
    "crawl",
    "target crawl and filtering",
    ModuleCapability::NEEDS_NETWORK.union(ModuleCapability::READS_UNTRUSTED_INPUT)
);
service!(
    "recon",
    "technology and subdomain recon",
    ModuleCapability::NEEDS_NETWORK.union(ModuleCapability::READS_UNTRUSTED_INPUT)
);
service!(
    "subdomain_dns_discovery",
    "subdomain discovery over DNS",
    ModuleCapability::NEEDS_NETWORK
);
service!(
    "openapi_ingest",
    "OpenAPI/Swagger endpoint seeding",
    ModuleCapability::OFFLINE.union(ModuleCapability::READS_UNTRUSTED_INPUT)
);
service!(
    "oast_server",
    "out-of-band interaction server",
    ModuleCapability::NEEDS_NETWORK
);
service!(
    "auth_session_store",
    "authenticated session store",
    ModuleCapability::NEEDS_NETWORK.union(ModuleCapability::READS_UNTRUSTED_INPUT)
);
service!(
    "login_macro",
    "multi-step login macro runner",
    ModuleCapability::NEEDS_NETWORK.union(ModuleCapability::READS_UNTRUSTED_INPUT)
);
service!(
    "captcha_detection",
    "captcha/challenge detection",
    ModuleCapability::OFFLINE.union(ModuleCapability::READS_UNTRUSTED_INPUT)
);
service!(
    "template_engine",
    "Nuclei-style YAML template runner",
    ModuleCapability::NEEDS_NETWORK.union(ModuleCapability::READS_UNTRUSTED_INPUT)
);
service!(
    "plugins",
    "custom plugin runner",
    ModuleCapability::NEEDS_NETWORK
);
service!(
    "secrets_scanning",
    "secret pattern scanning",
    ModuleCapability::OFFLINE.union(ModuleCapability::READS_UNTRUSTED_INPUT)
);
service!(
    "compliance_mapping",
    "compliance framework mapping",
    ModuleCapability::OFFLINE
);
service!(
    "cve_enrichment",
    "CVE/CVSS/CWE enrichment",
    ModuleCapability::OFFLINE
);
service!(
    "ai_payloads",
    "AI payload generation",
    ModuleCapability::NEEDS_LLM
);
service!(
    "ai_triage",
    "AI finding triage",
    ModuleCapability::NEEDS_LLM
);
service!(
    "formats_export",
    "html/pdf/json/sarif/junit/csv/xlsx export",
    ModuleCapability::OFFLINE
);
service!(
    "diff_scans",
    "scan diff and retest filtering",
    ModuleCapability::OFFLINE
);
service!(
    "notify_webhooks",
    "webhook/SMTP notifications",
    ModuleCapability::NEEDS_NETWORK
);
service!(
    "scope_nl",
    "natural-language scope parsing",
    ModuleCapability::OFFLINE
);
service!(
    "mobile_analysis",
    "mobile artifact analysis",
    ModuleCapability::OFFLINE.union(ModuleCapability::READS_UNTRUSTED_INPUT)
);
