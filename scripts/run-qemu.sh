#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="${ARCH:-arm64}"
KERNEL="${ROOT_DIR}/build/${ARCH}/vmlinuz"
INITRD="${ROOT_DIR}/build/${ARCH}/initramfs.cpio.zst"
API_PORT="${API_PORT:-9090}"
EXTRA_CMDLINE="${EXTRA_CMDLINE:-}"

if [[ ! -f "${KERNEL}" || ! -f "${INITRD}" ]]; then
  echo "ERROR: Missing kernel or initramfs. Run 'make all' first." >&2
  exit 1
fi

ACCEL_ARGS=()
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]]; then
  ACCEL_ARGS=(-accel hvf -cpu host)
else
  ACCEL_ARGS=(-cpu cortex-a57)
fi

CMDLINE="console=ttyAMA0 panic=-1 quiet velox.ip=10.0.2.15/24 velox.gw=10.0.2.2 velox.api_port=9090 ${EXTRA_CMDLINE}"

echo "==> Booting Velox OS (${ARCH}) in QEMU (API -> http://127.0.0.1:${API_PORT})..."
exec qemu-system-aarch64 \
  -M virt \
  "${ACCEL_ARGS[@]}" \
  -smp 2 \
  -m 256M \
  -nographic \
  -no-reboot \
  -kernel "${KERNEL}" \
  -initrd "${INITRD}" \
  -append "${CMDLINE}" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${API_PORT}-:9090" \
  -device virtio-net-pci,netdev=net0
