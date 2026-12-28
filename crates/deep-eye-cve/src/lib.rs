//! Offline CVE catalog: normalized SQLite schema with provenance, migrations,
//! quarantine, and structured technology correlation.
//!
//! No network access; all data comes from local fixtures or previously
//! ingested feeds. No exploit payloads are stored.

pub mod correlate;
pub mod source;
pub mod store;

pub use correlate::{
    correlate, correlate_named, resolve_product, CorrelateError, CorrelatedCve, HIGH_THRESHOLD,
    KEV_HIGH_FLOOR, MEDIUM_THRESHOLD, PRODUCT_VENDOR_MATCH, UNKNOWN_VERSION_CAP,
    UNKNOWN_VERSION_FACTOR,
};
pub use store::{
    content_hash, migrate, open, open_in_memory, quarantine, NewQuarantine, StoreError,
    CURRENT_VERSION, SCHEMA_SQL,
};

use deep_eye_core::tech::Technology;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Correlate(#[from] CorrelateError),
}

/// Open (creating + migrating) the catalog at `path` and correlate `tech`.
///
/// Offline: opens a local SQLite file, no network.
pub fn correlate_path(
    path: impl AsRef<Path>,
    tech: &Technology,
) -> Result<Vec<CorrelatedCve>, Error> {
    let conn = open(path)?;
    Ok(correlate(&conn, tech)?)
}
