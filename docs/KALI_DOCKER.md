# Kali Docker tool runtime

External pentest binaries run inside the Kali container, never from the host.
Implementation: `crates/deep-eye-tools/src/container.rs`.

## Image

```bash
scripts/build-kali-tools.sh
# or
docker build -t deep-eye/kali-tools:latest -f docker/kali-tools/Dockerfile .
```

Runs as `10001:10001`, `WORKDIR /work`, no entrypoint. Wordlists at
`/wordlists/kali` (SecLists).

## Curated registry

Only tools in `TOOL_REGISTRY` can run. No arbitrary binary or image.
`nmap`, `httpx`, `nuclei`, `subfinder`, `naabu`, `ffuf`, `gobuster`, `nikto`,
`sqlmap`, `whatweb`, `wafw00f`, `testssl`, `dig`, `curl`, `jq`, `openssl`.

Each entry declares the in-image binary, fixed base args, an optional target
flag (`-u`, `-h`, `-d`, ...) and a default timeout.

## Invocation

Always an argv array via `std::process::Command`; no shell string, so target and
extra args are single argv elements and shell metacharacters are never
interpreted.

```
docker run --rm
  --network bridge
  --cap-drop ALL --security-opt no-new-privileges:true
  --pids-limit 128 --memory 512m --cpus 1.0
  --user 10001:10001 --read-only
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m
  --tmpfs /home/tooluser:rw,noexec,nosuid,nodev,size=32m,mode=1777,uid=10001,gid=10001
  --tmpfs /home/tooluser/.config:rw,noexec,nosuid,nodev,size=16m,mode=1777,uid=10001,gid=10001
  [-e KEY=VALUE ...]
  deep-eye/kali-tools:latest <binary> <base args> [<target flag>] <target> [extra args]
```

- Docker binary from `DEEP_EYE_DOCKER_BIN`, else `docker` on PATH. Host
  environment is cleared (`env_clear`) before launching `docker`; only the
  explicit env allowlist is forwarded via `-e KEY=VALUE`.
- `--network none` is available for offline tools by setting `network`; `host`
  is rejected. No host volumes or docker socket mounts are supported; dangerous
  flags (`--privileged`, `--cap-add`, `-v`, `--mount`, `--network=host`, etc.)
  in extra args are rejected before spawn.
- `ToolSpec.container_backed` and `runtime: "docker-kali"` mark external tools;
  there is no host-binary fallback if the image/docker is missing.

## Env allowlist

`ContainerRuntime::env` is the complete allowlist. Only those keys are passed
with `-e KEY=VALUE`; the host environment is never forwarded. Keys must be
non-empty and must not contain `=` or NUL.

## Scope

`ContainerRuntime::run` (and therefore every `ContainerTool`) checks the target
against `ScopePolicy` before spawning docker. Targets without a scheme get
`https://` for the check. Out-of-scope targets return `ToolError::Denied`
without creating a process. Targets with whitespace/control characters and args
with NUL/newlines are rejected as `InvalidArgs`.

## Timeout and output

- Timeout: per-call `timeout_secs` (1..=3600), else the registry default. On
  expiry the child is killed and `timed_out` is reported.
- Output: stdout/stderr drained concurrently (no pipe deadlock), each capped at
  `output_cap` bytes (default 256 KiB), `truncated` flagged.
- Sanitization: control characters (ANSI escapes included) stripped, then
  `SecretRedactor` removes registered secrets and common credential shapes.
- Non-zero exit is reported (`status`, `stderr`, `ok: false`), not retried.

## Tests

`crates/deep-eye-tools/tests/container_tests.rs` uses a fake docker script via
`DEEP_EYE_DOCKER_BIN`: asserts hardened argv, single-element target, no spawn
when out of scope, timeout kill, output cap, redaction/control stripping, exit
status. No Docker daemon and no network targets.


## Build vs smoke test results (local)

- `kalilinux/kali-rolling` base pulled; image built with `docker build -t deep-eye/kali-tools:latest ...` (~938 MB uncompressed).
- Packages verified available in kali-rolling apt before adding: nmap 7.993, nuclei 3.11.1, httpx-toolkit 1.9.0, subfinder 2.17.0, naabu 2.7.0, ffuf 2.3.0, gobuster 3.8.2, sqlmap 1.10.12, whatweb 0.6.4, wafw00f 2.4.2, nikto 2.6.1, testssl.sh 3.2.4, seclists 2026.2, bind9-dnsutils, jq, openssl, curl. (`dnsutils` has no candidate; use `bind9-dnsutils`.)
- Hardened smoke (`--network none`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`,
  `--read-only`, `--user 10001:10001`) confirmed `nmap`, `ffuf`, `whatweb`, `sqlmap`, `wafw00f`,
  `dig`, `jq`, `openssl`, `httpx`, `nuclei`, `subfinder`, `naabu` print version/help.
- `scripts/build-kali-tools.sh` runs build + hardened version smoke; re-run after Dockerfile edits
  (image build needs network for apt; no target scans are performed).
