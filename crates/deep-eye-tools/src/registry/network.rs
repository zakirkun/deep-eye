//! network tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const NETWORK: &[ToolMetadata] = &[
    ToolMetadata {
        name: "nmap",
        binary: "nmap",
        category: "network",
        description: "Port and service scan.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 900,
    },
    ToolMetadata {
        name: "naabu",
        binary: "naabu",
        category: "network",
        description: "Fast port scanner.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-host"),
        version_args: &["-version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "socat",
        binary: "socat",
        category: "network",
        description: "Relay and socket utility for controlled tests.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-V"],
        target_flag: None,
        version_args: &["-V"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "ncat",
        binary: "ncat",
        category: "network",
        description: "Netcat from the nmap project.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "dsniff",
        binary: "dsniff",
        category: "network",
        description: "Credential sniffing in isolated authorized labs only.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 30,
    },
    ToolMetadata {
        name: "ettercap",
        binary: "ettercap",
        category: "network",
        description: "MITM framework for isolated lab traffic analysis.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-v"],
        target_flag: None,
        version_args: &["-v"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "proxychains4",
        binary: "proxychains4",
        category: "network",
        description: "Route traffic through an authorized proxy chain.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--help"],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "mtr",
        binary: "mtr",
        category: "network",
        description: "Combined traceroute and ping with per-hop stats.",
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
        name: "zmap",
        binary: "zmap",
        category: "network",
        description: "Fast single-packet network scanner (needs NET_RAW).",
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
        name: "arping",
        binary: "arping",
        category: "network",
        description: "ARP-level reachability check on the local segment.",
        needs_network: false,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-V"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "bettercap",
        binary: "bettercap",
        category: "network",
        description: "Network attack/recon framework (MITM, sniffing).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "chisel",
        binary: "chisel",
        category: "network",
        description: "TCP/UDP tunnel over HTTP with a single binary.",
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
        name: "ligolo-ng",
        binary: "ligolo-ng",
        category: "network",
        description: "Tunnelling/pivoting agent for authorized pivots.",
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
        name: "sshuttle",
        binary: "sshuttle",
        category: "network",
        description: "Transparent proxy over SSH for pivoting.",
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
        name: "freerdp3",
        binary: "xfreerdp3",
        category: "network",
        description: "RDP client for authorized remote sessions.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["/version"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "swaks",
        binary: "swaks",
        category: "network",
        description: "SMTP test swiss-army knife for auth, TLS and relay checks.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("--server"),
        version_args: &["--version"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "smtp-user-enum",
        binary: "smtp-user-enum",
        category: "network",
        description: "SMTP VRFY/EXPN/RCPT user enumeration.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-t"),
        version_args: &["-h"],
        timeout_secs: 180,
    },
    ToolMetadata {
        name: "ike-scan",
        binary: "ike-scan",
        category: "network",
        description: "IPsec/IKE host discovery and fingerprinting.",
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
        name: "onesixtyone",
        binary: "onesixtyone",
        category: "network",
        description: "SNMP community string scanner.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 120,
    },
];
