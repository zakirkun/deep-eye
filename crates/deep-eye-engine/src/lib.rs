//! Deep Eye Rust engine: scan lifecycle, checks, pipeline services, exports.
//! Legacy Python remains reference; this crate implements parity in Rust.

pub mod checks;
pub mod config;
pub mod crawl;
pub mod diff;
pub mod engine;
pub mod findings;
pub mod formats;
pub mod http;
pub mod pipeline;
pub mod scope_nl;

pub use config::EngineConfig;
pub use diff::{diff_scans, load_scan_json, _identity_no_sev, dedupe_findings, filter_retest_new};
pub use engine::{ScanEngine, ScanOptions, ScanResults};
pub use findings::{Finding, Severity, Vuln};
pub use http::{HttpClient, HttpConfig, HttpError, HttpMethod, HttpResponse};
