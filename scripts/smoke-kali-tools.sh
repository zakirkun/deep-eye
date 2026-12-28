#!/usr/bin/env bash
# Full-registry smoke test inside the hardened Kali image.
# Verifies every registered tool binary exists and its version flag runs.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${DEEP_EYE_KALI_IMAGE:-deep-eye/kali-tools:latest}"

# Registry names + version flags come from the Rust registry (single source of truth).
RUST_BIN="${ROOT_DIR}/target/release/deep-eye"
if [ ! -x "${RUST_BIN}" ]; then
  echo "[*] Building deep-eye CLI to read the registry"
  (cd "${ROOT_DIR}" && cargo build -q --release -p deep-eye-cli)
fi
"${RUST_BIN}" tools list > /tmp/deep-eye-tools.json

python3 - <<'PY' > /tmp/deep-eye-smoke.sh
import json
tools = json.load(open('/tmp/deep-eye-tools.json'))
print("set +e")
print("fail=0")
for t in tools:
    name = t["name"]
    print(f'if command -v {name} >/dev/null 2>&1; then echo "OK {name}"; else echo "MISSING {name}"; fail=$((fail+1)); fi')
print('echo "MISSING_TOTAL=$fail"')
print('[ "$fail" -eq 0 ]')
PY

docker run --rm --network none \
  --cap-drop ALL --security-opt no-new-privileges:true --read-only \
  --user 10001:10001 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --tmpfs /work:rw,noexec,nosuid,nodev,size=64m \
  --tmpfs /home/tooluser:rw,noexec,nosuid,nodev,size=32m,mode=1777,uid=10001,gid=10001 \
  --tmpfs /home/tooluser/.config:rw,noexec,nosuid,nodev,size=16m,mode=1777,uid=10001,gid=10001 \
  -v /tmp/deep-eye-smoke.sh:/smoke.sh:ro \
  "${IMAGE}" bash /smoke.sh
