//! Curated container tool registry, split by category.
//!
//! Every tool is container-only (`runtime: docker-kali`, `container_backed: true`):
//! there is no host-binary fallback. Package availability was verified against the
//! `kali-rolling` apt repository; see `docs/KALI_DOCKER.md` for the package table.

use deep_eye_core::ModuleCapability;

pub mod active_directory;
pub mod cloud;
pub mod credentials;
pub mod forensics;
pub mod hardening;
pub mod malware;
pub mod mobile;
pub mod network;
pub mod recon;
pub mod supply_chain;
pub mod tls;
pub mod utility;
pub mod web;
pub mod wireless;

/// Metadata for one curated external tool.
#[derive(Debug, Clone, Copy)]
pub struct ToolMetadata {
    /// Registry name exposed to the agent.
    pub name: &'static str,
    /// Binary inside the image.
    pub binary: &'static str,
    /// Category group (recon, web, forensics, ...).
    pub category: &'static str,
    /// One-line description.
    pub description: &'static str,
    /// Whether the tool needs outbound network access to the target.
    pub needs_network: bool,
    /// Capability flags (container Kali, network, writes files, untrusted input).
    pub capabilities: ModuleCapability,
    /// Arguments always passed before the target.
    pub base_args: &'static [&'static str],
    /// Flag preceding the target (`-u`, `-h`, ...); `None` puts the target last.
    pub target_flag: Option<&'static str>,
    /// Version/help flags used by the offline smoke test.
    pub version_args: &'static [&'static str],
    /// Default timeout.
    pub timeout_secs: u64,
}

// Concatenate per-category slices at compile time.
macro_rules! concat_tools {
    ($($cat:expr),* $(,)?) => {{
        const fn count(slices: &[&[ToolMetadata]]) -> usize {
            let mut n = 0;
            let mut i = 0;
            while i < slices.len() {
                n += slices[i].len();
                i += 1;
            }
            n
        }
        const fn fill(out: &mut [ToolMetadata], slices: &[&[ToolMetadata]]) {
            let mut o = 0;
            let mut i = 0;
            while i < slices.len() {
                let mut j = 0;
                while j < slices[i].len() {
                    out[o] = slices[i][j];
                    o += 1;
                    j += 1;
                }
                i += 1;
            }
        }
        const SLICES: &[&[ToolMetadata]] = &[$($cat),*];
        const N: usize = count(SLICES);
        const EMPTY: ToolMetadata = ToolMetadata {
            name: "", binary: "", category: "", description: "",
            needs_network: false, capabilities: ModuleCapability::NONE,
            base_args: &[], target_flag: None, version_args: &[], timeout_secs: 0,
        };
        const ARR: [ToolMetadata; N] = {
            let mut out = [EMPTY; N];
            fill(&mut out, SLICES);
            out
        };
        &ARR
    }};
}

/// All curated tools (validation happens in tests: unique ids, valid categories).
pub const ALL: &[ToolMetadata] = concat_tools!(
    recon::RECON,
    web::WEB,
    network::NETWORK,
    active_directory::ACTIVE_DIRECTORY,
    tls::TLS,
    cloud::CLOUD,
    supply_chain::SUPPLY_CHAIN,
    forensics::FORENSICS,
    malware::MALWARE,
    hardening::HARDENING,
    credentials::CREDENTIALS,
    wireless::WIRELESS,
    mobile::MOBILE,
    utility::UTILITY,
);
