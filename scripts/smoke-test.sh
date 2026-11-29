#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="${ARCH:-arm64}"
API_PORT="${API_PORT:-19090}"
LOG_FILE="${ROOT_DIR}/build/${ARCH}/qemu-smoke.log"

mkdir -p "$(dirname "${LOG_FILE}")"
rm -f "${LOG_FILE}"

START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"

API_PORT="${API_PORT}" EXTRA_CMDLINE="velox.test_mode=1" \
  bash "${ROOT_DIR}/scripts/run-qemu.sh" > "${LOG_FILE}" 2>&1 &
QEMU_PID=$!

cleanup() {
  if kill -0 "${QEMU_PID}" 2>/dev/null; then
    kill "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "==> Waiting for Velox OS API on http://127.0.0.1:${API_PORT}/healthz ..."
READY=0
for _ in $(seq 1 100); do
  if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
    echo "ERROR: QEMU exited prematurely! Boot log:" >&2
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
  echo "ERROR: Timed out waiting for /healthz. Boot log:" >&2
  cat "${LOG_FILE}" >&2
  exit 1
fi

READY_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
WALL_MS=$((READY_MS - START_MS))

echo "==> LIVE in ${WALL_MS}ms (wall clock including QEMU startup)!"
echo "==> /healthz: ${HEALTH}"

echo "==> Reading initial XDP eBPF stats..."
STATS_BEFORE="$(curl -sf "http://127.0.0.1:${API_PORT}/stats")"
echo "    before: ${STATS_BEFORE}"

echo "==> Sending live packets through XDP data plane + testing live blocklist map..."
curl -sf -X POST "http://127.0.0.1:${API_PORT}/block/203.0.113.99" >/dev/null
curl -sf -X DELETE "http://127.0.0.1:${API_PORT}/block/203.0.113.99" >/dev/null
for _ in $(seq 1 5); do
  curl -sf "http://127.0.0.1:${API_PORT}/healthz" >/dev/null
done

STATS_AFTER="$(curl -sf "http://127.0.0.1:${API_PORT}/stats")"
echo "    after:  ${STATS_AFTER}"

python3 - "${STATS_BEFORE}" "${STATS_AFTER}" "${HEALTH}" <<'PY'
import json, sys
before = json.loads(sys.argv[1])
after = json.loads(sys.argv[2])
health = json.loads(sys.argv[3])

assert health["status"] == "ok", f"bad health: {health}"
assert health["xdp_mode"] in ("DRV_MODE", "SKB_MODE"), f"bad xdp_mode: {health}"
assert after["rx_packets"] > before["rx_packets"], f"XDP rx_packets did not increment: {before} -> {after}"
assert after["ipv4_packets"] > before["ipv4_packets"], f"XDP ipv4_packets did not increment: {before} -> {after}"
assert after["tcp_packets"] > before["tcp_packets"], f"XDP tcp_packets did not increment: {before} -> {after}"
assert after["passed_packets"] > before["passed_packets"], f"XDP passed_packets did not increment: {before} -> {after}"
print(f"==> ASSERTIONS PASSED: +{after['rx_packets'] - before['rx_packets']} packets processed in XDP ({health['xdp_mode']}), kernel boot_ms={health['boot_ms']}ms")
PY

echo "==> Live Prometheus /metrics output:"
curl -sf "http://127.0.0.1:${API_PORT}/metrics"

echo "==> Requesting clean VM poweroff..."
curl -sf -X POST "http://127.0.0.1:${API_PORT}/shutdown" >/dev/null || true
wait "${QEMU_PID}" || true
trap - EXIT

echo "==> Serial console boot log:"
cat "${LOG_FILE}"
echo "==> SMOKE TEST PASSED!"
