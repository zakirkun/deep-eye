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
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
  "${IMAGE}" sh -c 'nmap --version | head -1; nuclei -version | head -1; ffuf -V | head -1; whatweb --version | head -1; sqlmap --version | head -1'

echo "[+] Done. Image: ${IMAGE}"
