//! Hardening checklists for hosts and services. Each item is evaluated against
//! a declarative configuration snapshot and reports pass/fail/unknown.

use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CheckResult {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: Status,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HardeningReport {
    pub profile: String,
    pub score: u8,
    pub passed: usize,
    pub failed: usize,
    pub unknown: usize,
    pub results: Vec<CheckResult>,
}

impl HardeningReport {
    fn from_results(profile: &str, results: Vec<CheckResult>) -> Self {
        let passed = results.iter().filter(|r| r.status == Status::Pass).count();
        let failed = results.iter().filter(|r| r.status == Status::Fail).count();
        let unknown = results
            .iter()
            .filter(|r| r.status == Status::Unknown)
            .count();
        let known = passed + failed;
        let score = (passed * 100).checked_div(known).unwrap_or(0) as u8;
        Self {
            profile: profile.into(),
            score,
            passed,
            failed,
            unknown,
            results,
        }
    }

    /// Failing checks as `Vuln`s.
    pub fn findings(&self) -> Vec<crate::findings::Vuln> {
        self.results
            .iter()
            .filter(|r| r.status == Status::Fail)
            .map(|r| {
                crate::defense::finding(
                    &format!("hardening.{}", r.id),
                    &r.severity,
                    &self.profile,
                    format!("{}: {}", r.title, r.detail),
                    &r.remediation,
                )
            })
            .collect()
    }
}

/// A key/value configuration snapshot: e.g. `sshd_config` directives,
/// `sysctl` values, Windows registry path→value, or container specs.
pub type Snapshot = BTreeMap<String, String>;

fn lookup<'a>(snap: &'a Snapshot, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| snap.get(*k).map(String::as_str))
}

fn check(
    id: &str,
    title: &str,
    severity: &str,
    remediation: &str,
    observed: Option<&str>,
    ok: impl FnOnce(&str) -> bool,
) -> CheckResult {
    let (status, detail) = match observed {
        None => (Status::Unknown, "not present in snapshot".to_string()),
        Some(v) if ok(v) => (Status::Pass, format!("observed `{v}`")),
        Some(v) => (Status::Fail, format!("observed `{v}`")),
    };
    CheckResult {
        id: id.into(),
        title: title.into(),
        severity: severity.into(),
        status,
        detail,
        remediation: remediation.into(),
    }
}

fn is_no(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "no" | "0" | "false" | "off" | "disabled"
    )
}

fn is_yes(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "yes" | "1" | "true" | "on" | "enabled" | "prohibit-password" | "without-password"
    )
}

/// SSH daemon hardening (`sshd_config` style keys).
pub fn linux_ssh(snap: &Snapshot) -> HardeningReport {
    let r = vec![
        check(
            "ssh_permit_root_login",
            "Root login disabled",
            "high",
            "Set `PermitRootLogin no`",
            lookup(snap, &["PermitRootLogin", "permitrootlogin"]),
            is_no,
        ),
        check(
            "ssh_password_auth",
            "Password authentication disabled",
            "medium",
            "Set `PasswordAuthentication no` and use keys",
            lookup(snap, &["PasswordAuthentication", "passwordauthentication"]),
            is_no,
        ),
        check(
            "ssh_empty_passwords",
            "Empty passwords rejected",
            "high",
            "Set `PermitEmptyPasswords no`",
            lookup(snap, &["PermitEmptyPasswords", "permitemptypasswords"]),
            is_no,
        ),
        check(
            "ssh_x11_forwarding",
            "X11 forwarding disabled",
            "low",
            "Set `X11Forwarding no`",
            lookup(snap, &["X11Forwarding", "x11forwarding"]),
            is_no,
        ),
        check(
            "ssh_max_auth_tries",
            "MaxAuthTries limited",
            "low",
            "Set `MaxAuthTries 3` or lower",
            lookup(snap, &["MaxAuthTries", "maxauthtries"]),
            |v| v.trim().parse::<u32>().is_ok_and(|n| n <= 4),
        ),
        check(
            "ssh_protocol2",
            "Protocol 2 only",
            "medium",
            "Remove any `Protocol 1` directive",
            lookup(snap, &["Protocol", "protocol"]),
            |v| !v.contains('1') || v.trim() == "2",
        ),
        check(
            "ssh_allowtcpforwarding",
            "TCP forwarding disabled unless needed",
            "low",
            "Set `AllowTcpForwarding no` when not needed",
            lookup(snap, &["AllowTcpForwarding", "allowtcpforwarding"]),
            is_no,
        ),
    ];
    HardeningReport::from_results("linux-ssh", r)
}

/// Linux kernel/network hardening (`sysctl` keys).
pub fn linux_sysctl(snap: &Snapshot) -> HardeningReport {
    let r = vec![
        check(
            "sysctl_aslr",
            "ASLR enabled",
            "medium",
            "Set `kernel.randomize_va_space=2`",
            lookup(snap, &["kernel.randomize_va_space"]),
            |v| v.trim() == "2",
        ),
        check(
            "sysctl_ip_forward",
            "IP forwarding off",
            "low",
            "Set `net.ipv4.ip_forward=0` unless routing",
            lookup(snap, &["net.ipv4.ip_forward"]),
            |v| v.trim() == "0",
        ),
        check(
            "sysctl_syn_cookies",
            "SYN cookies enabled",
            "medium",
            "Set `net.ipv4.tcp_syncookies=1`",
            lookup(snap, &["net.ipv4.tcp_syncookies"]),
            |v| v.trim() == "1",
        ),
        check(
            "sysctl_accept_redirects",
            "ICMP redirects ignored",
            "medium",
            "Set `net.ipv4.conf.all.accept_redirects=0`",
            lookup(snap, &["net.ipv4.conf.all.accept_redirects"]),
            |v| v.trim() == "0",
        ),
        check(
            "sysctl_accept_source_route",
            "Source routing disabled",
            "medium",
            "Set `net.ipv4.conf.all.accept_source_route=0`",
            lookup(snap, &["net.ipv4.conf.all.accept_source_route"]),
            |v| v.trim() == "0",
        ),
        check(
            "sysctl_dmesg_restrict",
            "dmesg restricted",
            "low",
            "Set `kernel.dmesg_restrict=1`",
            lookup(snap, &["kernel.dmesg_restrict"]),
            |v| v.trim() == "1",
        ),
        check(
            "sysctl_kptr_restrict",
            "Kernel pointers restricted",
            "low",
            "Set `kernel.kptr_restrict=2`",
            lookup(snap, &["kernel.kptr_restrict"]),
            |v| v.trim() != "0",
        ),
        check(
            "sysctl_ptrace_scope",
            "ptrace restricted",
            "low",
            "Set `kernel.yama.ptrace_scope=1`",
            lookup(snap, &["kernel.yama.ptrace_scope"]),
            |v| v.trim() != "0",
        ),
    ];
    HardeningReport::from_results("linux-sysctl", r)
}

/// Web server/application hardening (`nginx.conf`-style directives).
pub fn web(snap: &Snapshot) -> HardeningReport {
    let r = vec![
        check(
            "web_server_tokens",
            "Server tokens hidden",
            "low",
            "Set `server_tokens off` (nginx) / `ServerTokens Prod` (Apache)",
            lookup(snap, &["server_tokens", "ServerTokens"]),
            is_no_or_prod,
        ),
        check(
            "web_autoindex",
            "Directory listing disabled",
            "medium",
            "Set `autoindex off` / `Options -Indexes`",
            lookup(snap, &["autoindex", "Options"]),
            |v| !v.to_ascii_lowercase().contains("indexes") && !is_yes(v),
        ),
        check(
            "web_ssl_protocols",
            "Only TLS 1.2+ enabled",
            "high",
            "Set `ssl_protocols TLSv1.2 TLSv1.3`",
            lookup(snap, &["ssl_protocols", "SSLProtocol"]),
            |v| !v.contains("SSLv") && !v.contains("TLSv1 ") && !v.contains("TLSv1.1"),
        ),
        check(
            "web_hsts",
            "HSTS configured",
            "medium",
            "Add `Strict-Transport-Security` header",
            lookup(snap, &["Strict-Transport-Security", "add_header"]),
            |v| v.to_ascii_lowercase().contains("strict-transport-security"),
        ),
        check(
            "web_client_max_body",
            "Request body size limited",
            "low",
            "Set `client_max_body_size` to a sane value",
            lookup(snap, &["client_max_body_size"]),
            |v| v.trim().parse::<u64>().is_ok() || v.contains('m') || v.contains('k'),
        ),
        check(
            "web_timeout",
            "Timeouts set",
            "low",
            "Set `client_body_timeout`/`keepalive_timeout`",
            lookup(snap, &["client_body_timeout", "keepalive_timeout"]),
            |v| v.trim().parse::<u32>().is_ok_and(|n| n > 0 && n <= 60),
        ),
    ];
    HardeningReport::from_results("web", r)
}

fn is_no_or_prod(v: &str) -> bool {
    let l = v.trim().to_ascii_lowercase();
    l == "off" || l == "prod" || l == "productonly" || is_no(&l)
}

/// Database hardening (PostgreSQL/MySQL-style settings).
pub fn database(snap: &Snapshot) -> HardeningReport {
    let r = vec![
        check(
            "db_ssl",
            "TLS for connections",
            "high",
            "Require `ssl=on` / `require_secure_transport=ON`",
            lookup(snap, &["ssl", "require_secure_transport"]),
            |v| v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("true") || v == "1",
        ),
        check(
            "db_local_infile",
            "LOCAL INFILE disabled",
            "medium",
            "Set `local_infile=0`",
            lookup(snap, &["local_infile"]),
            |v| v == "0" || is_no(v),
        ),
        check(
            "db_bind_local",
            "Binds to loopback or a private interface",
            "medium",
            "Set `listen_addresses='localhost'` / `bind-address=127.0.0.1`",
            lookup(snap, &["listen_addresses", "bind-address", "bind_address"]),
            |v| {
                v.contains("localhost")
                    || v.contains("127.0.0.1")
                    || v.starts_with("10.")
                    || v.starts_with("192.168.")
            },
        ),
        check(
            "db_log_connections",
            "Connection logging on",
            "low",
            "Enable `log_connections=on`",
            lookup(snap, &["log_connections"]),
            |v| v.eq_ignore_ascii_case("on") || v == "1",
        ),
        check(
            "db_skip_networking_off",
            "Password auth over network requires TLS",
            "medium",
            "Set `skip-networking=0` only behind TLS",
            lookup(snap, &["skip-networking", "skip_networking"]),
            |v| v == "0" || is_no(v),
        ),
    ];
    HardeningReport::from_results("database", r)
}

/// Container / orchestration hardening.
pub fn container(snap: &Snapshot) -> HardeningReport {
    let r = vec![
        check(
            "ctr_privileged",
            "Not privileged",
            "critical",
            "Remove `--privileged`",
            lookup(snap, &["privileged", "Privileged"]),
            is_no,
        ),
        check(
            "ctr_root_user",
            "Runs as non-root",
            "high",
            "Set `user: \"1000:1000\"` or a `USER` directive",
            lookup(snap, &["user", "User"]),
            |v| {
                !v.trim().is_empty()
                    && !v.trim().starts_with("0")
                    && !v.eq_ignore_ascii_case("root")
            },
        ),
        check(
            "ctr_read_only",
            "Read-only root filesystem",
            "medium",
            "Set `read_only: true` / `--read-only`",
            lookup(snap, &["read_only", "readOnlyRootFilesystem"]),
            is_yes,
        ),
        check(
            "ctr_no_new_privs",
            "no-new-privileges set",
            "medium",
            "Set `security_opt: no-new-privileges:true`",
            lookup(snap, &["no-new-privileges", "allowPrivilegeEscalation"]),
            |v| v.eq_ignore_ascii_case("true") || is_yes(v),
        ),
        check(
            "ctr_caps_dropped",
            "Capabilities dropped",
            "high",
            "Add `cap_drop: [ALL]`",
            lookup(snap, &["cap_drop", "drop"]),
            |v| v.to_ascii_lowercase().contains("all"),
        ),
        check(
            "ctr_resource_limits",
            "CPU/memory limits",
            "low",
            "Set `resources.limits` / `--memory`",
            lookup(snap, &["memory", "limits"]),
            |v| !v.trim().is_empty(),
        ),
    ];
    HardeningReport::from_results("container", r)
}

/// Windows baseline (registry-style keys).
pub fn windows(snap: &Snapshot) -> HardeningReport {
    let r = vec![
        check(
            "win_smb1",
            "SMBv1 disabled",
            "high",
            "Disable the SMB1 feature",
            lookup(snap, &["SMB1", "LanmanServer.SMB1"]),
            is_no,
        ),
        check(
            "win_smartscreen",
            "SmartScreen enabled",
            "low",
            "Enable SmartScreen",
            lookup(snap, &["SmartScreenEnabled", "SmartScreen"]),
            is_yes,
        ),
        check(
            "win_uac",
            "UAC enabled",
            "medium",
            "Set `EnableLUA=1`",
            lookup(snap, &["EnableLUA"]),
            |v| v.trim() == "1",
        ),
        check(
            "win_defender",
            "Defender real-time protection",
            "high",
            "Set `DisableRealtimeMonitoring=0`",
            lookup(snap, &["DisableRealtimeMonitoring", "RealTimeProtection"]),
            |v| v.trim() == "0" || is_yes(v),
        ),
        check(
            "win_rdp_nla",
            "RDP requires NLA",
            "medium",
            "Set `UserAuthentication=1`",
            lookup(snap, &["UserAuthentication", "RDP_NLA"]),
            |v| v.trim() == "1",
        ),
        check(
            "win_autorun",
            "Autorun disabled",
            "low",
            "Set `NoDriveTypeAutoRun=0xFF`",
            lookup(snap, &["NoDriveTypeAutoRun"]),
            |v| v.eq_ignore_ascii_case("0xff") || v == "255",
        ),
    ];
    HardeningReport::from_results("windows", r)
}

/// Run every profile and return all reports.
pub fn all(snap: &Snapshot) -> Vec<HardeningReport> {
    vec![
        linux_ssh(snap),
        linux_sysctl(snap),
        web(snap),
        database(snap),
        container(snap),
        windows(snap),
    ]
}
