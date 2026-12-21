#!/usr/bin/env bash
# Build the curated Deep Eye Kali tools container image.
# All pentest binaries live ONLY inside this image; host needs just docker.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${DEEP_EYE_KALI_IMAGE:-deep-eye/kali-tools:latest}"
DOCKERFILE="${ROOT_DIR}/docker/kali-tools/Dockerfile"

if ! command -v docker >/dev/null 2>&1; then
  echo "[!] docker CLI not found; install Docker on the host (tools stay in the image)." >&2
  exit 1
fi

echo "[*] Building ${IMAGE} from ${DOCKERFILE}"
docker build -t "${IMAGE}" -f "${DOCKERFILE}" "${ROOT_DIR}"

echo "[*] Smoke test (--version / --help, container network disabled)"
# Representative sample per category; full registry smoke lives in scripts/smoke-kali-tools.sh
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --tmpfs /work:rw,noexec,nosuid,nodev,size=64m \
  --tmpfs /home/tooluser:rw,noexec,nosuid,nodev,size=32m,mode=1777,uid=10001,gid=10001 \
  --tmpfs /home/tooluser/.config:rw,noexec,nosuid,nodev,size=16m,mode=1777,uid=10001,gid=10001 \
  --user 10001:10001 "${IMAGE}" sh -c '
    set +e
    check() { if command -v "$1" >/dev/null 2>&1; then echo "OK $1"; else echo "MISSING $1"; fi; }
    for t in nmap nuclei ffuf whatweb sqlmap whois dnsrecon masscan arp-scan nmap testssl.sh sslscan openssl kubectl grype gitleaks fls exiftool tshark yara radare2 lynis hashcat hydra adb apktool curl jq; do check "$t"; done
  '

echo "[+] Done. Image: ${IMAGE}"
