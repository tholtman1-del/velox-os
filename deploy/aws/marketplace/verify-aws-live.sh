#!/usr/bin/env bash
set -euo pipefail

# Post-deploy live verification script for Velox OS running on real AWS EC2 Nitro.
# Run this from an EC2 instance inside one of the VPC's private subnets routed through Velox OS.
#
# Usage:
#   VELOX_IP=10.50.0.12 API_TOKEN=my-secret ./deploy/aws/marketplace/verify-aws-live.sh
#   VELOX_IP=10.50.0.12 ./deploy/aws/marketplace/verify-aws-live.sh   # read-only mode (expects HTTP 403 on write)

VELOX_IP="${VELOX_IP:?Set VELOX_IP to the Velox OS appliance private IP (e.g. 10.50.0.12)}"
API_PORT="${API_PORT:-9090}"
API_TOKEN="${API_TOKEN:-}"
ALLOW_HOST="${ALLOW_HOST:-api.openai.com}"
DENY_HOST="${DENY_HOST:-example.com}"
BASE_URL="http://${VELOX_IP}:${API_PORT}"

echo "================================================================"
echo "  VELOX OS — LIVE AWS NITRO VERIFICATION (${BASE_URL})"
echo "================================================================"

echo "==> [1/5] Checking /healthz (XDP DRV_MODE, DHCP, NAT Hairpin, HA)..."
HEALTH="$(curl -fsS --max-time 5 "${BASE_URL}/healthz")"
echo "    ${HEALTH}"
python3 - "${HEALTH}" <<'PY'
import json, sys
h = json.loads(sys.argv[1])
assert h.get("status") == "ok", f"unexpected status: {h}"
assert h.get("xdp_mode") == "DRV_MODE", f"expected native ENA DRV_MODE, got: {h.get('xdp_mode')}"
assert h.get("dhcp") is True, f"expected dhcp=true on AWS ENI, got: {h.get('dhcp')}"
assert h.get("nat_mode") == "hairpin", f"expected nat_mode=hairpin, got: {h.get('nat_mode')}"
print(f"    OK: version={h['version']} arch={h['arch']} xdp={h['xdp_mode']} ram={h['mem_used_kb']/1024:.1f}MB ha={h['ha']}")
PY

echo "==> [2/5] Checking Prometheus /metrics endpoint..."
METRICS="$(curl -fsS --max-time 5 "${BASE_URL}/metrics")"
echo "${METRICS}" | grep -q 'velox_xdp_rx_packets_total'
echo "${METRICS}" | grep -q 'velox_ha_failovers_total'
echo "    OK: Prometheus XDP & HA telemetry live."

echo "==> [3/5] Verifying control-plane write security on POST /domains/allow/verify-test.internal..."
UNAUTH_CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
  -X POST "${BASE_URL}/domains/allow/verify-test.internal")"

if [[ -n "${API_TOKEN}" ]]; then
  if [[ "${UNAUTH_CODE}" != "401" ]]; then
    echo "ERROR: Expected HTTP 401 without Bearer token, got ${UNAUTH_CODE}" >&2
    exit 1
  fi
  AUTH_CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
    -X POST "${BASE_URL}/domains/allow/verify-test.internal" \
    -H "Authorization: Bearer ${API_TOKEN}")"
  if [[ "${AUTH_CODE}" != "200" ]]; then
    echo "ERROR: Expected HTTP 200 with valid Bearer token, got ${AUTH_CODE}" >&2
    exit 1
  fi
  curl -s -o /dev/null --max-time 5 \
    -X DELETE "${BASE_URL}/domains/allow/verify-test.internal" \
    -H "Authorization: Bearer ${API_TOKEN}" || true
  echo "    OK: Unauthenticated write -> HTTP 401 | Valid Bearer token -> HTTP 200 (and cleaned up)."
else
  if [[ "${UNAUTH_CODE}" != "403" ]]; then
    echo "ERROR: Expected HTTP 403 in read-only default mode, got ${UNAUTH_CODE}" >&2
    exit 1
  fi
  echo "    OK: Read-only default lock verified -> HTTP 403."
fi

echo "==> [4/5] Testing allowed TLS SNI egress (https://${ALLOW_HOST})..."
ALLOW_CODE="$(curl -sI -o /dev/null -w '%{http_code}' --connect-timeout 5 "https://${ALLOW_HOST}" || true)"
if [[ "${ALLOW_CODE}" == "000" ]]; then
  echo "ERROR: Allowed host https://${ALLOW_HOST} failed to connect through Velox NAT!" >&2
  exit 1
fi
echo "    OK: https://${ALLOW_HOST} reachable via Velox XDP SNAT (HTTP ${ALLOW_CODE})."

echo "==> [5/5] Testing blocked TLS SNI egress (https://${DENY_HOST})..."
DENY_CODE="$(curl -sI -o /dev/null -w '%{http_code}' --connect-timeout 3 "https://${DENY_HOST}" || true)"
if [[ "${DENY_CODE}" != "000" ]]; then
  echo "WARNING: https://${DENY_HOST} returned HTTP ${DENY_CODE} (check default_deny_domains=1 and allow_domains)." >&2
  exit 1
fi
echo "    OK: https://${DENY_HOST} cleanly dropped by in-kernel XDP SNI firewall."

echo ""
echo "================================================================"
echo "  ALL LIVE AWS NITRO VELOX OS CHECKS PASSED!"
echo "  Optional HA Failover Drill:"
echo "    Stop the peer AZ Velox EC2 instance in AWS Console and verify:"
echo "      curl -s ${BASE_URL}/healthz   # ha.failover_active == true within <3s"
echo "================================================================"
