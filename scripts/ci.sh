#!/usr/bin/env bash
# Local mirror of .github/workflows/rust-ci.yml.
# Usage: scripts/ci.sh            # full check
#        SKIP_AUDIT=1 scripts/ci.sh  # skip cargo-deny/cargo-audit
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> cargo fmt --all -- --check"
cargo fmt --all -- --check

echo "==> cargo clippy --workspace --all-targets --locked -- -D warnings"
cargo clippy --workspace --all-targets --locked -- -D warnings

echo "==> cargo test --workspace --locked"
cargo test --workspace --locked

if [[ "${SKIP_AUDIT:-0}" == "1" ]]; then
  echo "==> SKIP_AUDIT=1: skipping cargo-deny / cargo-audit"
  exit 0
fi

missing=0
if command -v cargo-deny >/dev/null 2>&1; then
  echo "==> cargo deny check"
  cargo deny check
else
  echo "error: cargo-deny not installed (cargo install cargo-deny --locked)" >&2
  missing=1
fi

if command -v cargo-audit >/dev/null 2>&1; then
  echo "==> cargo audit"
  cargo audit
else
  echo "error: cargo-audit not installed (cargo install cargo-audit --locked)" >&2
  missing=1
fi

if [[ "$missing" -ne 0 ]]; then
  echo "error: supply-chain tools missing; install them or rerun with SKIP_AUDIT=1" >&2
  exit 1
fi
