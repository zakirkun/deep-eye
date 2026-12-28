//! recon tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const RECON: &[ToolMetadata] = &[
    ToolMetadata {
        name: "whois",
        binary: "whois",
        category: "recon",
        description: "WHOIS registration lookup (offline-capable, network for live).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "dig",
        binary: "dig",
        category: "recon",
        description: "DNS query with dig (bind9-dnsutils).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["+short"],
        target_flag: None,
        version_args: &["-v"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "dnsrecon",
        binary: "dnsrecon",
        category: "recon",
        description: "DNS enumeration and zone transfer attempts.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-d"),
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "dnsenum",
        binary: "dnsenum",
        category: "recon",
        description: "DNS enumeration, brute force and reverse lookups.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "dnsmap",
        binary: "dnsmap",
        category: "recon",
        description: "Subdomain brute force via DNS.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "fierce",
        binary: "fierce",
        category: "recon",
        description: "DNS reconnaissance and non-contiguous IP discovery.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("--domain"),
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "sublist3r",
        binary: "sublist3r",
        category: "recon",
        description: "Passive subdomain enumeration from public sources.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-d"),
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "dnsx",
        binary: "dnsx",
        category: "recon",
        description: "Fast DNS toolkit for resolution and wildcard filtering.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-d"),
        version_args: &["-version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "subfinder",
        binary: "subfinder",
        category: "recon",
        description: "Passive subdomain discovery.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-d"),
        version_args: &["-version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "theharvester",
        binary: "theHarvester",
        category: "recon",
        description: "OSINT emails, hosts and names from public sources.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-d"),
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "h8mail",
        binary: "h8mail",
        category: "recon",
        description: "Email breach/OSINT lookup using offline or API sources.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-t"),
        version_args: &["-h"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "sherlock",
        binary: "sherlock",
        category: "recon",
        description: "Username enumeration across public sites (authorized OSINT).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "cmseek",
        binary: "cmseek",
        category: "recon",
        description: "CMS detection and version fingerprinting.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-u"),
        version_args: &["--help"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "nbtscan",
        binary: "nbtscan",
        category: "recon",
        description: "NetBIOS name scanning on local authorized networks.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "masscan",
        binary: "masscan",
        category: "recon",
        description: "High-speed port discovery (rate-limited, authorized scope only).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "arp-scan",
        binary: "arp-scan",
        category: "recon",
        description: "Layer-2 host discovery on a directly attached network.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "netdiscover",
        binary: "netdiscover",
        category: "recon",
        description: "Passive/active ARP discovery on local networks.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 180,
    },
    ToolMetadata {
        name: "fping",
        binary: "fping",
        category: "recon",
        description: "Fast ICMP reachability sweep.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-v"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "traceroute",
        binary: "traceroute",
        category: "recon",
        description: "Network path discovery.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "hping3",
        binary: "hping3",
        category: "recon",
        description: "Custom packet crafting for authorized reachability tests.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "amass",
        binary: "amass",
        category: "recon",
        description: "OWASP Amass subdomain/ASN enumeration.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-d"),
        version_args: &["-version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "assetfinder",
        binary: "assetfinder",
        category: "recon",
        description: "Find domains and subdomains related to a target.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-d"),
        version_args: &["--help"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "httprobe",
        binary: "httprobe",
        category: "recon",
        description: "Probe host list for live HTTP/HTTPS services.",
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
        name: "dnsgen",
        binary: "dnsgen",
        category: "recon",
        description: "Generate DNS permutations from a domain list.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "knockpy",
        binary: "knockpy",
        category: "recon",
        description: "Subdomain enumeration over public sources.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-d"),
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "recon-ng",
        binary: "recon-ng",
        category: "recon",
        description: "Modular OSINT reconnaissance framework.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "spiderfoot",
        binary: "spiderfoot",
        category: "recon",
        description: "Automated OSINT collection engine.",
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
        name: "metagoofil",
        binary: "metagoofil",
        category: "recon",
        description: "Extract public metadata/documents for a domain.",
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
        name: "massdns",
        binary: "massdns",
        category: "recon",
        description: "High-performance DNS stub resolver.",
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
        name: "paramspider",
        binary: "paramspider",
        category: "recon",
        description: "Mine URL parameters from web archives.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-d"),
        version_args: &["--help"],
        timeout_secs: 180,
    },
    ToolMetadata {
        name: "findomain",
        binary: "findomain",
        category: "recon",
        description: "Subdomain enumeration from public sources.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-t"),
        version_args: &["--version"],
        timeout_secs: 300,
    },
];
