# Release and install

## Cutting a release

```bash
git tag -a v1.5.0 -m "v1.5.0 (Kagura)" -m "Stable v1 release, codename Kagura."
git push origin v1.5.0
```

`.github/workflows/release.yml` builds every target, uploads the archives plus
`SHA256SUMS`, and publishes a GitHub release named
`Deep Eye <tag> (Kagura)` (prerelease when the tag contains `-rc`).
`workflow_dispatch` runs the build matrix without publishing.

| Target | Runner | Asset |
|---|---|---|
| `x86_64-unknown-linux-gnu` | ubuntu | `deep-eye-x86_64-unknown-linux-gnu.tar.gz` |
| `aarch64-unknown-linux-gnu` | ubuntu (cross) | `deep-eye-aarch64-unknown-linux-gnu.tar.gz` |
| `x86_64-apple-darwin` | macos | `deep-eye-x86_64-apple-darwin.tar.gz` |
| `aarch64-apple-darwin` | macos | `deep-eye-aarch64-apple-darwin.tar.gz` |
| `x86_64-pc-windows-msvc` | windows | `deep-eye-x86_64-pc-windows-msvc.zip` |
| `aarch64-pc-windows-msvc` | windows | `deep-eye-aarch64-pc-windows-msvc.zip` |

Each archive contains the binary plus `README.md`, `LICENSE`, `CHANGELOG.md` under
`deep-eye-<target>/`.

## Installers

```bash
# Linux / macOS
curl -fsSL https://github.com/zakirkun/deep-eye/releases/latest/download/install.sh | sh
```

```powershell
iwr -useb https://github.com/zakirkun/deep-eye/releases/latest/download/install.ps1 | iex
```

Both scripts are uploaded as release assets so the URLs above always serve the
tagged copy rather than `main`.

Overrides:

| Var | Effect |
|---|---|
| `DEEP_EYE_VERSION` | tag to install, e.g. `v1.5.0` (default `latest`) |
| `DEEP_EYE_PREFIX` | install directory |
| `DEEP_EYE_BASE_URL` | fetch assets from a mirror instead of GitHub |
| `DEEP_EYE_NO_VERIFY` | `1` skips the SHA256 check |

Checksum mismatch aborts before anything is installed.

## Verifying the installer locally

```bash
cargo build --release -p deep-eye-cli
mkdir -p /tmp/rel/deep-eye-x86_64-unknown-linux-gnu
cp target/release/deep-eye /tmp/rel/deep-eye-x86_64-unknown-linux-gnu/
tar -C /tmp/rel -czf /tmp/srv/deep-eye-x86_64-unknown-linux-gnu.tar.gz deep-eye-x86_64-unknown-linux-gnu
cd /tmp/srv && sha256sum *.tar.gz > SHA256SUMS
python3 -m http.server 8931 &
DEEP_EYE_BASE_URL=http://127.0.0.1:8931 DEEP_EYE_PREFIX=/tmp/prefix sh scripts/install.sh
```

## Workflow scope

Pushing changes under `.github/workflows/*` requires a GitHub token with the
`workflow` scope. If the active credential lacks it, refresh it with
`gh auth refresh -h github.com -s workflow` or push over SSH.
