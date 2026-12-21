#!/bin/sh
# Deep Eye installer for Linux and macOS.
#
#   curl -fsSL https://github.com/zakirkun/deep-eye/releases/latest/download/install.sh | sh
#
# Env overrides:
#   DEEP_EYE_VERSION   tag to install (default: latest), e.g. v1.5.0
#   DEEP_EYE_PREFIX    install dir (default: $HOME/.local/bin, or /usr/local/bin if writable)
#   DEEP_EYE_NO_VERIFY set to 1 to skip the SHA256 check (not recommended)
#
# Windows: use the .zip asset or an install.sh-capable shell (Git Bash / WSL).
set -eu

REPO="zakirkun/deep-eye"
BIN="deep-eye"

say() { printf '%s\n' "$*"; }
die() { say "error: $*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"; }
need curl
need tar
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 \
  || die "missing sha256sum or shasum"

# --- platform detection -------------------------------------------------------
os=$(uname -s)
arch=$(uname -m)
case "$os" in
  Linux)  os_part="unknown-linux-gnu" ;;
  Darwin) os_part="apple-darwin" ;;
  *) die "unsupported OS: $os (use the .zip asset on Windows)" ;;
esac
case "$arch" in
  x86_64|amd64)  arch_part="x86_64" ;;
  arm64|aarch64) arch_part="aarch64" ;;
  *) die "unsupported architecture: $arch" ;;
esac
target="${arch_part}-${os_part}"
asset="${BIN}-${target}.tar.gz"

# --- version ------------------------------------------------------------------
version="${DEEP_EYE_VERSION:-latest}"
if [ -n "${DEEP_EYE_BASE_URL:-}" ]; then
  # Mirror/offline use: assets served from any base URL.
  base="${DEEP_EYE_BASE_URL%/}"
elif [ "$version" = "latest" ]; then
  base="https://github.com/${REPO}/releases/latest/download"
else
  base="https://github.com/${REPO}/releases/download/${version}"
fi

# --- install dir --------------------------------------------------------------
if [ -n "${DEEP_EYE_PREFIX:-}" ]; then
  prefix="$DEEP_EYE_PREFIX"
elif [ -w /usr/local/bin ]; then
  prefix="/usr/local/bin"
else
  prefix="$HOME/.local/bin"
fi
mkdir -p "$prefix"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "==> deep-eye ${version} for ${target}"
say "    downloading ${asset}"
curl -fsSL -o "$tmp/$asset" "${base}/${asset}" \
  || die "download failed: ${base}/${asset} (is there a release asset for ${target}?)"

if [ "${DEEP_EYE_NO_VERIFY:-0}" != "1" ]; then
  if curl -fsSL -o "$tmp/SHA256SUMS" "${base}/SHA256SUMS" 2>/dev/null; then
    expected=$(grep " ${asset}\$" "$tmp/SHA256SUMS" | awk '{print $1}')
    [ -n "$expected" ] || die "no checksum entry for ${asset} in SHA256SUMS"
    if command -v sha256sum >/dev/null 2>&1; then
      actual=$(sha256sum "$tmp/$asset" | awk '{print $1}')
    else
      actual=$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')
    fi
    [ "$expected" = "$actual" ] || die "checksum mismatch for ${asset}: expected ${expected}, got ${actual}"
    say "    sha256 ok"
  else
    say "    warning: SHA256SUMS not published; skipping verification"
  fi
fi

tar -xzf "$tmp/$asset" -C "$tmp"
src="$tmp/${BIN}-${target}/${BIN}"
[ -f "$src" ] || die "archive layout unexpected: missing ${BIN}-${target}/${BIN}"
install -m 0755 "$src" "$prefix/$BIN" 2>/dev/null || {
  cp "$src" "$prefix/$BIN"
  chmod 0755 "$prefix/$BIN"
}

say "==> installed $prefix/$BIN"
case ":$PATH:" in
  *":$prefix:"*) ;;
  *) say "    note: $prefix is not on PATH; add it with:"
     say "      export PATH=\"$prefix:\$PATH\"" ;;
esac
if command -v "$BIN" >/dev/null 2>&1; then
  "$BIN" --version || true
else
  "$prefix/$BIN" --version || true
fi
say "==> next: deep-eye onboard"
