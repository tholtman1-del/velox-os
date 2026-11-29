#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="${ARCH:-arm64}"
API_PORT="${API_PORT:-19093}"
TEST_DISK="${ROOT_DIR}/build/${ARCH}/velox-${ARCH}-uefi-test.raw"
LOG_FILE="${ROOT_DIR}/build/${ARCH}/qemu-uefi-cloud.log"

UEFI_CODE="/opt/homebrew/share/qemu/edk2-aarch64-code.fd"
UEFI_VARS_SRC="/opt/homebrew/share/qemu/edk2-arm-vars.fd"
if [[ ! -f "${UEFI_CODE}" ]]; then
  # Linux fallback paths
  UEFI_CODE="/usr/share/AAVMF/AAVMF_CODE.fd"
  UEFI_VARS_SRC="/usr/share/AAVMF/AAVMF_VARS.fd"
fi
if [[ ! -f "${UEFI_CODE}" ]]; then
  echo "ERROR: ARM64 UEFI firmware (edk2-aarch64-code.fd) not found." >&2
  exit 1
fi

TMP_VARS="$(mktemp)"
cp "${UEFI_VARS_SRC}" "${TMP_VARS}"

# Valid 32-byte base64 test public key for WireGuard peer verification
TEST_PEER_PUBKEY="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
TEST_CMDLINE="console=ttyAMA0 panic=-1 quiet velox.dhcp=1 velox.nat_mode=hairpin velox.lan_cidr=10.10.0.0/24 velox.allow_domains=api.openai.com,*.github.com velox.wg_ip=10.200.0.1/24 velox.wg_port=51820 velox.wg_peer=${TEST_PEER_PUBKEY}@10.200.0.2/32@198.51.100.10:51820 velox.api_port=9090 velox.test_mode=1"

echo "==> Building UEFI GPT test NVMe disk (${TEST_DISK})..."
docker run --rm \
  -v "${ROOT_DIR}:/workspace" \
  -e ARCH_TARGET="${ARCH}" \
  -e DISK_IMG="/workspace/build/${ARCH}/velox-${ARCH}-uefi-test.raw" \
  -e DISK_CMDLINE="${TEST_CMDLINE}" \
  velox-os-builder:latest \
  bash /workspace/builder/build-ami-disk.sh

ACCEL_ARGS=()
if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]]; then
  ACCEL_ARGS=(-accel hvf -cpu host)
else
  ACCEL_ARGS=(-cpu cortex-a57)
fi

rm -f "${LOG_FILE}"
START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"

echo "==> Booting Velox OS from GPT/FAT32 UEFI + NVMe disk (NO -kernel / NO -initrd)..."
qemu-system-aarch64 \
  -M virt \
  "${ACCEL_ARGS[@]}" \
  -smp 2 \
  -m 256M \
  -nographic \
  -no-reboot \
  -drive "if=pflash,format=raw,readonly=on,file=${UEFI_CODE}" \
  -drive "if=pflash,format=raw,file=${TMP_VARS}" \
  -drive "file=${TEST_DISK},format=raw,if=none,id=nvme0" \
  -device "nvme,serial=velox0,drive=nvme0" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${API_PORT}-:9090" \
  -device "virtio-net-pci,netdev=net0" \
  > "${LOG_FILE}" 2>&1 &
QEMU_PID=$!

cleanup() {
  if kill -0 "${QEMU_PID}" 2>/dev/null; then
    kill "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true
  fi
  rm -f "${TMP_VARS}"
}
trap cleanup EXIT

READY=0
for _ in $(seq 1 200); do
  if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
    echo "ERROR: UEFI QEMU VM exited prematurely! Log:" >&2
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
  echo "ERROR: Timed out waiting for UEFI VM /healthz. Log:" >&2
  cat "${LOG_FILE}" >&2
  exit 1
fi

READY_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
echo "==> UEFI + NVMe + DHCPv4 + WireGuard LIVE in $((READY_MS - START_MS))ms!"
echo "==> /healthz: ${HEALTH}"

python3 - "${HEALTH}" <<'PY'
import json, sys
h = json.loads(sys.argv[1])
assert h["status"] == "ok", f"bad status: {h}"
assert h["dhcp"] is True, f"DHCPv4 did not acquire lease: {h}"
assert h["wan_ip"] == "10.0.2.15", f"unexpected DHCP IP: {h}"
assert h["xdp_mode"] == "DRV_MODE", f"expected DRV_MODE: {h}"
assert h["nat_mode"] == "hairpin", f"expected hairpin: {h}"
wg = h.get("wireguard")
assert wg is not None, f"WireGuard failed to initialize: {h}"
assert wg["iface"] == "wg0" and wg["ip"] == "10.200.0.1", f"unexpected wg config: {wg}"
assert wg["listen_port"] == 51820 and wg["peers"] == 1, f"unexpected wg netlink state: {wg}"
print(f"==> ALL UEFI + NVMe + DHCPv4 + WIREGUARD ASSERTIONS PASSED (kernel boot={h['boot_ms']}ms, ram={h['mem_used_kb']/1024:.1f} MB)")
PY

echo "==> Requesting clean UEFI VM shutdown..."
curl -sf -X POST "http://127.0.0.1:${API_PORT}/shutdown" >/dev/null || true
wait "${QEMU_PID}" || true
trap - EXIT
rm -f "${TMP_VARS}"

echo "==> Serial console output (filtered to Velox OS boot):"
grep -E "VELOX OS|\[velox-" "${LOG_FILE}" || tail -n 30 "${LOG_FILE}"
echo "==> UEFI CLOUD BOOT TEST PASSED!"
