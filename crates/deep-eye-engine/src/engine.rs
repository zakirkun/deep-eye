//! ScanEngine lifecycle placeholder (will be expanded with full ports).
use crate::findings::{ScanResultBundle, Vuln};
use crate::http::HttpClient;

pub type ScanResults = ScanResultBundle;

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub enable_recon: bool,
    pub full_scan: bool,
    pub quick_scan: bool,
    pub scan_subdomains: bool,
}

pub struct ScanEngine {
    pub target_url: String,
    pub http: HttpClient,
}

impl ScanEngine {
    pub fn new(target_url: impl Into<String>, http: HttpClient) -> Self {
        Self { target_url: target_url.into(), http }
    }
    pub async fn scan(&self, _opts: ScanOptions) -> ScanResultBundle {
        ScanResultBundle { target: self.target_url.clone(), ..Default::default() }
    }
    pub fn vulnerabilities(&self) -> Vec<Vuln> { Vec::new() }
}
