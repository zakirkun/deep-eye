# Kali Docker Runtime

Deep Eye runs Kali tooling inside a Docker container through the
`deep-eye-tools` crate (`container` module). There is **no host-binary
fallback**: tools are always executed via the docker CLI using an argument
array, never a shell string.

## Configuration

`ContainerRuntime`:

| Field | Default | Notes |
|---|---|---|
| `docker_bin` | `docker` | Overridable with `DEEP_EYE_DOCKER_BIN` |
| `image` | `deep-eye/kali-tools:latest` | Tool image |
| `memory` | `512m` | `--memory 512m` |
| `cpus` | `1.0` | `--cpus 1.0` |
| `pids_limit` | `128` | `--pids-limit 128` |
| `network` | `bridge` | Only `none` or `bridge`; `host` is rejected |
| `user` | `10001:10001` | Non-root container user |
| `output_cap` | `256 KiB` | stdout/stderr are capped per stream |
| `env` | empty | Explicit env allowlist passed via `-e KEY=VALUE` |
| `volumes` | none | No host mounts are exposed by the adapter |

## Docker invocation shape

```
docker run --rm --network <none|bridge> --cap-drop ALL \
  --security-opt no-new-privileges:true --pids-limit 128 \
  --memory 512m --cpus 1.0 --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --tmpfs /home/tooluser:rw,noexec,nosuid,nodev,size=32m,mode=1777,uid=10001,gid=10001 \
  --tmpfs /home/tooluser/.config:rw,noexec,nosuid,nodev,size=16m,mode=1777,uid=10001,gid=10001 \
  --user 10001:10001 [-e K=V ...] deep-eye/kali-tools:latest <tool> ...args
```

The parent environment is **not** inherited: `env_clear()` runs first and only
explicit `--env` entries are passed.

## Rejected arguments

`validate_arg`/`validate_network` reject arguments before spawn:

- `--network=host` (or any `--network` override)
- `--cap-add`, `--privileged`, `--pid`, `--ipc`, `--device`, `--entrypoint`
- `-v` / `--volume` / `--mount`, `--device`, `--pid`, `--ipc`, `--uts`, `--userns`, `--security-opt`
- any argument referencing `docker.sock`

## Scope

`ContainerRuntime::run` / `ContainerTool` validate `target` with `ScopePolicy`
**before** docker is spawned. Out-of-scope or malformed targets return
`ToolError::Denied { .. }` and no process is started (fail closed). `ContainerRuntime::run`
also succeeds with `--network none` for offline tools; `host` is rejected.

## Errors

Errors are structured `ToolError` variants (`UnknownTool`, `InvalidArgs`, `Denied`,
`Execution`) plus `ContainerOutput` flags (`timed_out`, `truncated`, `status`,
`stdout`, `stderr`). Missing docker binary yields a structured execution error;
there is no fallback to host binaries.

## Tool catalog

`TOOL_REGISTRY` / `metadata(name)` expose `ToolMetadata` for: nmap, httpx, nuclei,
subfinder, naabu, ffuf, gobuster, nikto, sqlmap, whatweb, wafw00f, testssl, dig,
curl, jq, openssl. `tool_spec()` marks each as `runtime: "docker-kali"`,
`container_backed: true`; `version_args(name)` returns per-tool smoke args.

## Build and smoke test (local, verified)

- Image built from `kalilinux/kali-rolling` with curated packages (~938 MB
  uncompressed); `scripts/build-kali-tools.sh` runs build + offline version smoke.
- Smoke verified with `--network none`, `--cap-drop ALL`, `no-new-privileges`,
  `--read-only`, non-root uid 10001: nmap, ffuf, whatweb, sqlmap, wafw00f, dig,
  jq, openssl, httpx, nuclei, subfinder, naabu print version/help.
- No target scans were run; no pentest binaries are installed on the host.


## CI image workflow

`.github/workflows/rust-ci.yml` has:
- `docker-kali-image`: builds `docker/kali-tools/Dockerfile` on every push/PR (no push to a
  registry), then runs an offline version smoke with `--network none --cap-drop ALL
  --read-only --user 10001`.
- `docker-kali-publish`: on `main` or tags only, pushes
  `ghcr.io/<owner>/deep-eye-kali-tools:<sha>` using `GITHUB_TOKEN` (`packages: write`);
  no hardcoded secrets. PRs never push.
- Local tests use fake-docker unit tests; real-daemon smoke stays manual/optional
  (`scripts/build-kali-tools.sh`), so CI does not require a privileged daemon.
