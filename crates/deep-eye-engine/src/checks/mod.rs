//! Built-in vulnerability checks (Rust parity with core/vulnerability_scanner.py).
//! Checks are pure-ish async funcs over HttpClient + response context.

pub mod builtin;
pub mod feature;
pub mod classic;
