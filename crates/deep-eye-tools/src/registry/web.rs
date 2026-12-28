//! web tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const WEB: &[ToolMetadata] = &[
    ToolMetadata {
        name: "httpx",
        binary: "httpx",
        category: "web",
        description: "HTTP probe with httpx (httpx-toolkit binary).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "nuclei",
        binary: "nuclei",
        category: "web",
        description: "Template-based vulnerability checks.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["-version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "nikto",
        binary: "nikto",
        category: "web",
        description: "Web server misconfiguration and file checks.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-h"),
        version_args: &["-Version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "whatweb",
        binary: "whatweb",
        category: "web",
        description: "Web technology fingerprinting.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "wafw00f",
        binary: "wafw00f",
        category: "web",
        description: "WAF detection and fingerprinting.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-a"),
        version_args: &["--version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "ffuf",
        binary: "ffuf",
        category: "web",
        description: "Fast web fuzzer (content discovery).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["-V"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "wfuzz",
        binary: "wfuzz",
        category: "web",
        description: "Web fuzzer with filters and payloads.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "gobuster",
        binary: "gobuster",
        category: "web",
        description: "Directory, DNS and vhost brute force.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("dir -u"),
        version_args: &["version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "feroxbuster",
        binary: "feroxbuster",
        category: "web",
        description: "Recursive content discovery.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["--version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "dirb",
        binary: "dirb",
        category: "web",
        description: "Classic directory brute force with wordlists.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "dirsearch",
        binary: "dirsearch",
        category: "web",
        description: "Web path discovery.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["--help"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "wpscan",
        binary: "wpscan",
        category: "web",
        description: "WordPress vulnerability enumeration (authorized only).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("--url"),
        version_args: &["--version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "joomscan",
        binary: "joomscan",
        category: "web",
        description: "Joomla vulnerability enumeration.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "commix",
        binary: "commix",
        category: "web",
        description: "Command injection validation (behavioral, authorized).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "xsstrike",
        binary: "xsstrike",
        category: "web",
        description: "XSS validation probes.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "xsser",
        binary: "xsser",
        category: "web",
        description: "XSS validation probes (authorized).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "sqlmap",
        binary: "sqlmap",
        category: "web",
        description: "SQL injection validation with safe/batch defaults.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("--batch --smart -u"),
        version_args: &["--version"],
        timeout_secs: 900,
    },
    ToolMetadata {
        name: "gospider",
        binary: "gospider",
        category: "web",
        description: "Fast web spider for link discovery.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-s"),
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "hakrawler",
        binary: "hakrawler",
        category: "web",
        description: "Web crawler for URLs and endpoints (stdin target).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "qsreplace",
        binary: "qsreplace",
        category: "web",
        description: "Query-string replacement helper for parameter testing.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 30,
    },
    ToolMetadata {
        name: "subjack",
        binary: "subjack",
        category: "web",
        description: "Subdomain takeover fingerprint checks.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-d"),
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "cadaver",
        binary: "cadaver",
        category: "web",
        description: "WebDAV client for authorized upload checks.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "sslstrip",
        binary: "sslstrip",
        category: "web",
        description: "TLS downgrade demonstration in isolated labs only.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "mitmproxy",
        binary: "mitmproxy",
        category: "web",
        description: "Intercepting proxy for authorized traffic analysis.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "arjun",
        binary: "arjun",
        category: "web",
        description: "HTTP parameter discovery for hidden inputs.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "dalfox",
        binary: "dalfox",
        category: "web",
        description: "XSS scanner with DOM/reflection analysis.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "katana",
        binary: "katana",
        category: "web",
        description: "Next-generation crawler for modern web apps.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["-version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "wapiti",
        binary: "wapiti",
        category: "web",
        description: "Web application vulnerability scanner.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["--version"],
        timeout_secs: 900,
    },
    ToolMetadata {
        name: "crlfuzz",
        binary: "crlfuzz",
        category: "web",
        description: "CRLF injection scanner.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "gowitness",
        binary: "gowitness",
        category: "web",
        description: "Screenshot every discovered HTTP endpoint.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "zaproxy",
        binary: "zaproxy",
        category: "web",
        description: "OWASP ZAP web application scanner (baseline/passive checks via container).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-quickurl"),
        version_args: &["-version"],
        timeout_secs: 900,
    },
    ToolMetadata {
        name: "skipfish",
        binary: "skipfish",
        category: "web",
        description: "Active web application security scanner.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 600,
    },
];
