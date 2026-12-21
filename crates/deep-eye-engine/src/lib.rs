//! Deep Eye Rust engine: scan lifecycle, checks, pipeline services, exports.
//! Legacy Python remains reference; this crate implements parity in Rust.

pub mod ai;
pub mod attack_chains;
pub mod checks;
pub mod compliance;
pub mod config;
pub mod crawl;
pub mod cve;
pub mod defense;
pub mod diff;
pub mod engine;
pub mod findings;
pub mod formats;
pub mod http;
pub mod mobile;
pub mod modules;
pub mod notify;
pub mod pipeline;
pub mod plugins;
pub mod recon;
pub mod scope_nl;
pub mod secrets;
pub mod templates;

pub use config::EngineConfig;
pub use diff::{_identity_no_sev, diff_scans, load_scan_json};
pub use engine::{ScanEngine, ScanOptions, ScanResults};
pub use findings::{Finding, Severity, Vuln};
pub use http::{HttpClient, HttpConfig, HttpError, HttpMethod, HttpResponse};
