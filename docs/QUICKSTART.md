# Quick Start (Rust)

## Requirements
- Rust stable (`rust-toolchain.toml`), `cargo`
- Docker only for the Kali tool container (`scripts/build-kali-tools.sh`)

## Build
```bash
cargo build --workspace
cargo build --release -p deep-eye-cli      # binary: target/release/deep-eye
```

## First run
```bash
cargo run -p deep-eye-cli -- onboard       # writes config/config.yaml
export ORVEX_API_KEY=<your-key>
cargo run -p deep-eye-cli -- -u https://target.example
```
Non-interactive/CI: `deep-eye onboard --non-interactive --scope-hosts target.example`.

## Common commands
```bash
deep-eye scan -u https://target.example --formats html,json,sarif,junit,csv,xlsx,pdf
deep-eye scan -u https://target.example --scope-nl "only /api/* no /logout host target.example"
deep-eye --diff baseline.json current.json --diff-format html --diff-output diff.html
deep-eye scan -u https://target.example --retest-new reports/baseline.json
deep-eye agent --goal "assess /api for IDOR" --max-steps 6
deep-eye mcp serve
deep-eye skills list
deep-eye config providers
deep-eye tools list
deep-eye vulndb seed
# Global CVE catalog (SQLite, default data/cve_catalog.db)
deep-eye vulndb sync --source nvd --days 30            # nvd | kev | epss | all
deep-eye vulndb sync --source all --offline-fixture path/to/page.json
deep-eye vulndb status --catalog data/cve_catalog.db
```

## Kali tool container
```bash
scripts/build-kali-tools.sh
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
  deep-eye/kali-tools:latest nmap --version
```
No pentest binaries are installed on the host.

## Tests
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
scripts/ci.sh        # fmt + clippy + test + deny/audit (SKIP_AUDIT=1 to skip)
```

## CLI reference (global flags)
| Flag | Description |
|---|---|
| `-u, --url` | Target URL (runs a scan when no subcommand) |
| `-c, --config` | Config path (default `config/config.yaml`) |
| `-v, --verbose` | Debug logging |
| `--no-banner` | Accepted for compatibility (no banner is printed) |
| `--formats` | Comma list: html,pdf,json,sarif,junit,csv,xlsx |
| `--diff A B` | Diff two scan JSON files |
| `--diff-output`, `--diff-format` | Diff output path and html/json/csv |
| `--retest-new` | Keep only findings new vs baseline JSON |
| `--scope-nl` | Natural-language scope |
| `--setup`, `--setup-force` | Run onboarding |
| `--json` | JSON output where supported |

Subcommands: `scan`, `agent`, `mcp`, `skills`, `config`, `vulndb`, `tools`, `onboard`.
