#!/usr/bin/env bash
# Build the shared Ubuntu 24.04 base VHDX used as the parent of every lab VM disk.
# Run once, in WSL (needs qemu-utils):   bash infra/host/prepare-base-image.sh
#
# The image is pinned to a dated release and verified against a pinned SHA-256,
# so a changed or tampered download fails instead of being used.
set -euo pipefail

RELEASE="20261017"
SHA256="04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94"
IMAGE="noble-server-cloudimg-amd64.img"
URL="https://cloud-images.ubuntu.com/noble/${RELEASE}/${IMAGE}"
OUT_DIR="${1:-/mnt/c/pfa-lab/images}"
OUT="${OUT_DIR}/ubuntu-24.04-${RELEASE}-base.vhdx"
DISK_SIZE="20G"

command -v qemu-img >/dev/null || { echo "qemu-img missing: sudo apt install -y qemu-utils" >&2; exit 1; }
if [[ -f "${OUT}" ]]; then echo "already present: ${OUT}"; exit 0; fi

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

echo "downloading ${URL}"
curl -fL --retry 3 -o "${work}/${IMAGE}" "${URL}"
echo "${SHA256}  ${work}/${IMAGE}" | sha256sum --check --strict

qemu-img resize -f qcow2 "${work}/${IMAGE}" "${DISK_SIZE}"
mkdir -p "${OUT_DIR}"
qemu-img convert -p -f qcow2 -O vhdx -o subformat=dynamic "${work}/${IMAGE}" "${OUT}"
# Parent disks of differencing disks must never change: mark read-only.
chmod a-w "${OUT}"
echo "base image ready: ${OUT}"
