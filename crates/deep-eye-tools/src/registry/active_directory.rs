//! active_directory tools (container-only).

use super::ToolMetadata;
use deep_eye_core::ModuleCapability;

pub const ACTIVE_DIRECTORY: &[ToolMetadata] = &[
    ToolMetadata {
        name: "enum4linux",
        binary: "enum4linux",
        category: "active_directory",
        description: "SMB/NetBIOS enumeration for legacy hosts.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-a"),
        version_args: &["-h"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "enum4linux-ng",
        binary: "enum4linux-ng",
        category: "active_directory",
        description: "Modern SMB/AD enumeration.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("--help"),
        version_args: &["--help"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "smbclient",
        binary: "smbclient",
        category: "active_directory",
        description: "SMB share access and enumeration.",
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
        name: "smbmap",
        binary: "smbmap",
        category: "active_directory",
        description: "SMB share permission mapping.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-H"),
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "nxc",
        binary: "nxc",
        category: "active_directory",
        description: "NetExec: SMB/LDAP/WinRM enumeration (authorized).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--version"],
        target_flag: None,
        version_args: &["--version"],
        timeout_secs: 600,
    },
    ToolMetadata {
        name: "responder",
        binary: "responder",
        category: "active_directory",
        description: "LLMNR/NBT-NS/mDNS poisoning detection in isolated labs.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--help"],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "mitm6",
        binary: "mitm6",
        category: "active_directory",
        description: "IPv6 DHCPv6 spoofing for authorized AD assessments.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["--help"],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 60,
    },
    ToolMetadata {
        name: "kinit",
        binary: "kinit",
        category: "active_directory",
        description: "Kerberos ticket acquisition (krb5-user).",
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
        name: "ldapsearch",
        binary: "ldapsearch",
        category: "active_directory",
        description: "LDAP query utility (ldap-utils).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["-VV"],
        timeout_secs: 120,
    },
    ToolMetadata {
        name: "gpp-decrypt",
        binary: "gpp-decrypt",
        category: "active_directory",
        description: "Group Policy Preferences password recovery (authorized).",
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
        name: "certipy",
        binary: "certipy-ad",
        category: "active_directory",
        description: "ADCS assessment toolkit (certipy-ad).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-h"),
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "impacket-GetNPUsers",
        binary: "impacket-GetNPUsers",
        category: "active_directory",
        description: "Impacket AS-REP enumeration (authorized AD).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::WRITES_FILES)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &["-h"],
        target_flag: None,
        version_args: &["-h"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "bloodhound-python",
        binary: "bloodhound-python",
        category: "active_directory",
        description: "AD attack-path collection in Python.",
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
        name: "evil-winrm",
        binary: "evil-winrm",
        category: "active_directory",
        description: "WinRM shell for authorized Windows hosts.",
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
        name: "bloodyad",
        binary: "bloodyad",
        category: "active_directory",
        description: "AD privilege escalation and ACL abuse over LDAP (authorized).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("--host"),
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "coercer",
        binary: "coercer",
        category: "active_directory",
        description: "Coerce Windows hosts to authenticate (PrinterBug, PetitPotam).",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: Some("-t"),
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "krbrelayx",
        binary: "krbrelayx",
        category: "active_directory",
        description: "Kerberos relay and unconstrained delegation toolkit.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 300,
    },
    ToolMetadata {
        name: "kerberoast",
        binary: "kerberoast",
        category: "active_directory",
        description: "Kerberoast and AS-REP roast helpers.",
        needs_network: true,
        capabilities: ModuleCapability::NEEDS_CONTAINER_KALI
            .union(ModuleCapability::NEEDS_NETWORK)
            .union(ModuleCapability::READS_UNTRUSTED_INPUT),
        base_args: &[],
        target_flag: None,
        version_args: &["--help"],
        timeout_secs: 300,
    },
];
