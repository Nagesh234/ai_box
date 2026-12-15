#!/usr/bin/env bash
set -euo pipefail

# Build and run the AI Box Appliance VM (qcow2 / OVA) using NixOS + QEMU.
# Usage:
#   ./build-vm.sh build-qcow2   # Build qcow2 image via nixos-generate
#   ./build-vm.sh build-ova     # Convert qcow2 to OVA (via qemu-img + ovf/tar)
#   ./build-vm.sh run           # Boot the qcow2 image in QEMU with port 8080 forwarded

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/out"
QCOW2_IMG="${OUT_DIR}/aibox-appliance.qcow2"
DATA_DISK="${OUT_DIR}/aibox-data.qcow2"

mkdir -p "${OUT_DIR}"

usage() {
  cat <<EOF
AI Box Appliance VM Builder

Commands:
  build-qcow2   Build a NixOS qcow2 VM image from configuration.nix
  build-ova     Convert qcow2 image to VMDK/OVA for VirtualBox/VMware
  run           Boot the qcow2 image in QEMU (forwards host :8080 -> guest :8080)
  help          Show this help message
EOF
}

build_qcow2() {
  echo "[*] Building AI Box NixOS qcow2 image..."
  if ! command -v nixos-generate >/dev/null 2>&1; then
    echo "Error: 'nixos-generate' not found. Install nixos-generators:" >&2
    echo "  nix-env -iA nixpkgs.nixos-generators" >&2
    exit 1
  fi

  RESULT_PATH="$(nixos-generate -f qcow -c "${SCRIPT_DIR}/configuration.nix")"
  cp -f "${RESULT_PATH}" "${QCOW2_IMG}"
  chmod 644 "${QCOW2_IMG}"
  echo "[+] Built qcow2 image: ${QCOW2_IMG}"

  if [[ ! -f "${DATA_DISK}" ]]; then
    echo "[*] Creating 4G encrypted-ready data volume at ${DATA_DISK}..."
    qemu-img create -f qcow2 "${DATA_DISK}" 4G
  fi
}

build_ova() {
  if [[ ! -f "${QCOW2_IMG}" ]]; then
    echo "Error: ${QCOW2_IMG} not found. Run '$0 build-qcow2' first." >&2
    exit 1
  fi
  echo "[*] Converting qcow2 -> vmdk for OVA packaging..."
  VMDK_IMG="${OUT_DIR}/aibox-appliance.vmdk"
  qemu-img convert -f qcow2 -O vmdk -o subformat=streamOptimized "${QCOW2_IMG}" "${VMDK_IMG}"
  echo "[+] Created VMDK: ${VMDK_IMG}"
  echo "[*] Note: Package ${VMDK_IMG} with an OVF descriptor into an OVA archive using ovftool or tar."
}

run_vm() {
  if [[ ! -f "${QCOW2_IMG}" ]]; then
    echo "Error: ${QCOW2_IMG} not found. Run '$0 build-qcow2' first." >&2
    exit 1
  fi
  if [[ ! -f "${DATA_DISK}" ]]; then
    qemu-img create -f qcow2 "${DATA_DISK}" 4G
  fi

  echo "[*] Booting AI Box VM in QEMU (control plane on http://127.0.0.1:8080)..."
  exec qemu-system-x86_64 \
    -enable-kvm \
    -m 2048 \
    -smp 2 \
    -nographic \
    -drive file="${QCOW2_IMG}",format=qcow2,if=virtio \
    -drive file="${DATA_DISK}",format=qcow2,if=virtio \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:8080-:8080 \
    -device virtio-net-pci,netdev=net0
}

case "${1:-help}" in
  build-qcow2) build_qcow2 ;;
  build-ova)   build_ova ;;
  run)         run_vm ;;
  help|*)      usage ;;
esac
