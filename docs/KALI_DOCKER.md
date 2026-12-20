# Kali Docker Runtime

Deep Eye runs Kali tooling inside a Docker container through the
`deep-eye-tools` crate (`container` module). There is **no host-binary
fallback**: tools are always executed via the docker CLI using an argument
array, never a shell string.

## Configuration

`ContainerRunnerConfig`:

| Field | Default | Notes |
|---|---|---|
| `docker_bin` | `docker` | Overridable with `DEEP_EYE_DOCKER_BIN` |
| `image` | `deep-eye/kali-tools:latest` | Tool image |
| `memory_mb` | `512` | `--memory 512m` |
| `cpus` | `1.0` | `--cpus 1.0` |
| `pids_limit` | `128` | `--pids-limit 128` |
| `timeout` | `60s` | Child is killed on expiry |
| `network` | `None` | Only `none` or `bridge`; `host` is rejected |
| `scope` | default | `deep_eye_core::scope::ScopePolicy`, checked before spawn |
| `max_output_bytes` | `256 KiB` | stdout/stderr are capped |
| `env_allowlist` / `env` | empty | Only allowlisted keys reach `--env` |
| `mount_allowlist` | empty | Host paths allowed for `-v`/`--mount` |

## Docker invocation shape

```
docker run --rm --network <none|bridge> --cap-drop ALL \
  --security-opt no-new-privileges:true --pids-limit 128 \
  --memory 512m --cpus 1.0 --read-only \
  --tmpfs /tmp:size=64m,noexec,nosuid,nodev --user 10001:10001 \
  [--env K=V ...] deep-eye/kali-tools:latest <tool> ...args
```

The parent environment is **not** inherited: `env_clear()` runs first and only
explicit `--env` entries are passed.

## Rejected arguments

`build_docker_args` returns `ContainerError::InvalidArg` for:

- `--network=host` (or any `--network` override)
- `--cap-add`, `--privileged`, `--pid`, `--ipc`, `--device`, `--entrypoint`
- `-v` / `--volume` / `--mount` whose host path is outside `mount_allowlist`
- any mount or argument referencing `docker.sock`

## Scope

`ContainerToolInvocation.targets` are validated with `ScopePolicy` **before**
docker is spawned. Out-of-scope or invalid targets return
`ContainerError::DeniedScope` and no process is started (fail closed).

## Errors

`ContainerError`: `DockerUnavailable`, `DeniedScope`, `InvalidArg`, `Timeout`,
`NonZero { code, stderr }`, `Io`.

## Tool catalog

`curated_tools()` returns `KaliTool` metadata (binary, purpose, license,
`P0`/`P1` priority, `requires_network`, `default_safe_args`, `version_args`,
`container_backed: true`, `runtime: "docker-kali"`) for: nmap, httpx, nuclei,
subfinder, naabu, nikto, ffuf, gobuster, sqlmap, whatweb, wafw00f, testssl.sh,
curl, jq, dig, openssl. `version_args("<tool>")` returns the per-tool version
flag list.
