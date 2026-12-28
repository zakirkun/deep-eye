# Contributing to Deep Eye

Thanks for helping! Deep Eye is an authorized-use security tool written in Rust.

## Code of conduct
- Be respectful and professional.
- Follow ethical security practices; never use the tool against unauthorized targets.
- Report security issues privately (see SECURITY.md).

## Setup
```bash
git clone https://github.com/zakirkun/deep-eye.git
cd deep-eye
cargo build --workspace
cargo test --workspace --locked
# optional tool container
scripts/build-kali-tools.sh
```

## Workflow
1. Branch from the default branch: `git checkout -b feature/your-change`.
2. Run `cargo fmt --all` before committing.
3. Add tests for behavior changes (unit tests with mock HTTP servers / fake docker).
4. Verify: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`,
   `cargo test --workspace --locked`, `cargo deny check`.
5. Update `CHANGELOG.md` and docs (`docs/RUST_PARITY_MATRIX.md` if parity changes).
6. Open a pull request with a clear description.

## Code standards
- Rust 2021, stable toolchain (MSRV in `Cargo.toml`).
- No `unsafe` without review; never add host pentest binaries (use the Kali container).
- Keep scope checks fail-closed and redact secrets before logging/memory/prompts.
- No target scans in tests; use fixtures/mocks.

## Development

See `docs/DEVELOPMENT.md` for local setup, running from source, Docker
development, tests and troubleshooting.

## Project structure
```
crates/          # Rust workspace (9 crates, including deep-eye-cve)
docker/kali-tools/  # Kali Rolling tools image
docker/searxng/  # Bundled SearXNG compose
.agents/skills/  # Skills markdown
docs/            # Documentation
config/          # Config examples
templates/       # Example template data
```
The legacy Python implementation is at tag `legacy-python-v1.4.0`.

## License
By contributing you agree your work is licensed under the project MIT license.
