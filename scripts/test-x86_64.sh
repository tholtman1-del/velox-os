#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL="${ROOT_DIR}/build/x86_64/vmlinuz"
INITRD="${ROOT_DIR}/build/x86_64/initramfs.cpio.zst"
API_PORT="${API_PORT:-19097}"
LOG_FILE="${ROOT_DIR}/build/x86_64/qemu-x86_64.log"

if [[ ! -f "${KERNEL}" || ! -f "${INITRD}" ]]; then
  echo "ERROR: Missing build/x86_64/vmlinuz or initramfs. Run 'make all ARCH=x86_64' first." >&2
  exit 1
fi

rm -f "${LOG_FILE}"
CMDLINE="console=ttyS0 panic=-1 quiet velox.ip=10.0.2.15/24 velox.gw=10.0.2.2 velox.api_port=9090 velox.test_mode=1"

echo "==> Booting Velox OS (x86_64) in qemu-system-x86_64 (API -> http://127.0.0.1:${API_PORT})..."
qemu-system-x86_64 \
  -M q35 \
  -cpu max \
  -smp 1 \
  -m 256M \
  -nographic \
  -no-reboot \
  -kernel "${KERNEL}" \
  -initrd "${INITRD}" \
  -append "${CMDLINE}" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${API_PORT}-:9090" \
  -device virtio-net-pci,netdev=net0 \
  > "${LOG_FILE}" 2>&1 &
QEMU_PID=$!

cleanup() {
  if kill -0 "${QEMU_PID}" 2>/dev/null; then
    kill "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

READY=0
for _ in $(seq 1 250); do
  if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
    echo "ERROR: x86_64 QEMU exited early! Log:" >&2
    cat "${LOG_FILE}" >&2
    exit 1
  fi
  if HEALTH="$(curl -sf --max-time 1 "http://127.0.0.1:${API_PORT}/healthz" 2>/dev/null)"; then
    READY=1
    break
  fi
  sleep 0.1
done

if [[ "${READY}" -ne 1 ]]; then
  echo "ERROR: Timed out waiting for x86_64 /healthz. Log:" >&2
  cat "${LOG_FILE}" >&2
  exit 1
fi

echo "==> x86_64 /healthz: ${HEALTH}"
BEFORE="$(curl -sf "http://127.0.0.1:${API_PORT}/stats")"
for _ in $(seq 1 4); do
  curl -sf "http://127.0.0.1:${API_PORT}/healthz" >/dev/null
done
AFTER="$(curl -sf "http://127.0.0.1:${API_PORT}/stats")"

python3 - "${HEALTH}" "${BEFORE}" "${AFTER}" <<'PY'
import json, sys
h = json.loads(sys.argv[1])
b = json.loads(sys.argv[2])
a = json.loads(sys.argv[3])
assert h["status"] == "ok", h
assert h["arch"] == "x86_64", f"expected x86_64 arch, got {h}"
assert h["xdp_mode"] in ("DRV_MODE", "SKB_MODE"), h
assert a["rx_packets"] > b["rx_packets"], (b, a)
print(f"==> x86_64 ASSERTIONS PASSED: arch={h['arch']} xdp={h['xdp_mode']} boot={h['boot_ms']}ms +{a['rx_packets']-b['rx_packets']} pkts")
PY

curl -sf -X POST "http://127.0.0.1:${API_PORT}/shutdown" >/dev/null || true
wait "${QEMU_PID}" || true
trap - EXIT

DISK="${ROOT_DIR}/build/x86_64/velox-x86_64.raw"
UEFI_CODE="/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
UEFI_VARS_SRC="/opt/homebrew/share/qemu/edk2-i386-vars.fd"
if [[ -f "${DISK}" && -f "${UEFI_CODE}" && -f "${UEFI_VARS_SRC}" ]]; then
  echo "==> Verifying production x86_64 UEFI + NVMe GPT EBS disk (${DISK})..."
  UEFI_PORT=$((API_PORT + 1))
  UEFI_LOG="${ROOT_DIR}/build/x86_64/qemu-x86_64-uefi.log"
  TMP_VARS="$(mktemp)"
  cp "${UEFI_VARS_SRC}" "${TMP_VARS}"
  rm -f "${UEFI_LOG}"

  qemu-system-x86_64 \
    -M q35 \
    -cpu max \
    -smp 1 \
    -m 256M \
    -nographic \
    -no-reboot \
    -drive "if=pflash,format=raw,readonly=on,file=${UEFI_CODE}" \
    -drive "if=pflash,format=raw,file=${TMP_VARS}" \
    -drive "file=${DISK},format=raw,readonly=on,if=none,id=nvme0" \
    -device "nvme,serial=velox64,drive=nvme0" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${UEFI_PORT}-:9090" \
    -device virtio-net-pci,netdev=net0 \
    > "${UEFI_LOG}" 2>&1 &
  UEFI_PID=$!

  cleanup_uefi() {
    if kill -0 "${UEFI_PID}" 2>/dev/null; then
      kill "${UEFI_PID}" 2>/dev/null || true
      wait "${UEFI_PID}" 2>/dev/null || true
    fi
    rm -f "${TMP_VARS}"
  }
  trap cleanup_uefi EXIT

  UEFI_READY=0
  for _ in $(seq 1 300); do
    if ! kill -0 "${UEFI_PID}" 2>/dev/null; then
      echo "ERROR: x86_64 UEFI QEMU exited early! Log:" >&2
      cat "${UEFI_LOG}" >&2
      exit 1
    fi
    if UEFI_HEALTH="$(curl -sf --max-time 1 "http://127.0.0.1:${UEFI_PORT}/healthz" 2>/dev/null)"; then
      UEFI_READY=1
      break
    fi
    sleep 0.2
  done

  if [[ "${UEFI_READY}" -ne 1 ]]; then
    echo "ERROR: Timed out waiting for x86_64 UEFI NVMe boot. Log:" >&2
    cat "${UEFI_LOG}" >&2
    exit 1
  fi

  HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${UEFI_PORT}/block/198.51.100.1")"
  python3 - "${UEFI_HEALTH}" "${HTTP_CODE}" <<'PY'
import json, sys
h = json.loads(sys.argv[1])
code = int(sys.argv[2])
assert h["status"] == "ok" and h["arch"] == "x86_64", h
assert h["dhcp"] is True and h["wan_ip"] == "10.0.2.15", h
assert h["xdp_mode"] == "DRV_MODE" and h["nat_mode"] == "hairpin", h
assert code == 403, f"expected 403 read-only lock on production disk, got {code}"
print(f"==> x86_64 UEFI+NVMe ASSERTIONS PASSED: dhcp=true xdp={h['xdp_mode']} ram={h['mem_used_kb']/1024:.1f}MB unauth_write=HTTP_{code}")
PY
  cleanup_uefi
  trap - EXIT
fi

echo "==> x86_64 VELOX OS BOOT + XDP TEST PASSED!"
