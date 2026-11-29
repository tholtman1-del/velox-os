#!/usr/bin/env python3
"""
Live QEMU verification of Velox OS v0.4.0 production security & HA features:
  1. Constant-time Bearer-token API authentication:
     - GET /healthz, /stats, /metrics allowed without auth (Prometheus scrape)
     - POST /domains/allow/... without Authorization -> 401 Unauthorized
     - POST /domains/allow/... with wrong token      -> 401 Unauthorized
     - POST /domains/allow/... with valid Bearer     -> 200 OK
  2. Multi-AZ AWS Route-Table HA Failover + Cryptographic AWS SigV4 Verification:
     - Starts a mock peer AZ Velox node (HTTP /healthz -> 200) and a mock AWS EC2 endpoint
     - Boots Velox OS configured to monitor peer via QEMU gateway (10.0.2.2)
     - Verifies initial HA state: enabled=true, peer_up=true, failover_active=false
     - Kills the mock peer -> waits <3s -> captures Velox OS's automatic EC2 ReplaceRoute call
     - Independently recomputes and cryptographically verifies the AWS4-HMAC-SHA256 signature!
     - Confirms /healthz & Prometheus /metrics reflect failover_active=true, failovers_total=1
"""

import hashlib
import hmac
import http.server
import json
import os
import platform
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
KERNEL = os.path.join(ROOT_DIR, "build", "arm64", "vmlinuz")
INITRD = os.path.join(ROOT_DIR, "build", "arm64", "initramfs.cpio.zst")

API_TOKEN = "vx_live_secret_9f8a7b6c5d"
TEST_AK = "AKIAVELOXTEST123456"
TEST_SK = "VeloxSuperSecretKeyForSigV4Verification99"
TEST_TOK = "IQoJb3JpZ2luX2V4YW1wbGVfdG9rZW4="
TEST_REGION = "us-east-1"
PEER_RTB = "rtb-0peerazb1111"
MY_ENI = "eni-0selfaza2222"


def verify_sigv4(headers: dict, body: bytes, access_key: str, secret_key: str, region: str) -> bool:
    auth = headers.get("Authorization", "")
    assert auth.startswith("AWS4-HMAC-SHA256 "), f"Missing SigV4 header: {auth}"
    parts = dict(item.strip().split("=", 1) for item in auth[len("AWS4-HMAC-SHA256 "):].split(","))
    cred = parts["Credential"]
    signed_headers_str = parts["SignedHeaders"]
    got_sig = parts["Signature"]

    ak, date_stamp, reg, svc, req_term = cred.split("/")
    assert ak == access_key and reg == region and svc == "ec2" and req_term == "aws4_request", f"Bad cred scope: {cred}"

    amz_date = headers["X-Amz-Date"]
    payload_hash = hashlib.sha256(body).hexdigest()
    assert headers.get("X-Amz-Content-Sha256") == payload_hash, "Payload SHA256 mismatch"

    lower_hdrs = {k.lower(): v.strip() for k, v in headers.items()}
    signed_list = signed_headers_str.split(";")
    canonical_headers = "".join(f"{h}:{lower_hdrs[h]}\n" for h in signed_list)
    canonical_req = f"POST\n/\n\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}"

    scope = f"{date_stamp}/{region}/ec2/aws4_request"
    string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical_req.encode()).hexdigest()}"

    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "ec2")
    k_signing = _hmac(k_service, "aws4_request")
    expected_sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    assert hmac.compare_digest(got_sig, expected_sig), f"SigV4 mismatch: got={got_sig} expected={expected_sig}"
    return True


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def start_mock_peer():
    peer_alive = {"ok": True}

    class PeerHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if peer_alive["ok"] and self.path == "/healthz":
                body = b'{"status":"ok"}\n'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(503)
                self.end_headers()

        def log_message(self, *args):
            pass

    srv = ReusableTCPServer(("127.0.0.1", 0), PeerHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, peer_alive


def start_mock_ec2():
    captured = []

    class Ec2Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            captured.append((dict(self.headers.items()), body))
            resp = b"<ReplaceRouteResponse xmlns='http://ec2.amazonaws.com/doc/2016-11-15/'><return>true</return></ReplaceRouteResponse>"
            self.send_response(200)
            self.send_header("Content-Type", "text/xml")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, *args):
            pass

    srv = ReusableTCPServer(("127.0.0.1", 0), Ec2Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, captured


def http_req(port: int, path: str, method: str = "GET", token: str | None = None) -> tuple[int, str]:
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=2.0) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def main():
    if not os.path.exists(KERNEL) or not os.path.exists(INITRD):
        sys.exit("ERROR: Missing build/arm64/vmlinuz or initramfs. Run 'make all' first.")

    peer_srv, peer_port, peer_alive = start_mock_peer()
    ec2_srv, ec2_port, captured = start_mock_ec2()
    api_port = 19094
    log_path = os.path.join(ROOT_DIR, "build", "arm64", "qemu-auth-ha.log")

    accel = ["-accel", "hvf", "-cpu", "host"] if (platform.system() == "Darwin" and platform.machine() == "arm64") else ["-cpu", "cortex-a57"]
    # QEMU user-mode SLIRP routes guest traffic to 10.0.2.2 -> host 127.0.0.1!
    cmdline = (
        "console=ttyAMA0 panic=-1 quiet "
        "velox.ip=10.0.2.15/24 velox.gw=10.0.2.2 velox.api_port=9090 velox.test_mode=1 "
        f"velox.api_token={API_TOKEN} "
        f"velox.ha_peer=10.0.2.2:{peer_port} "
        f"velox.ha_peer_rtb={PEER_RTB} "
        f"velox.ha_eni_id={MY_ENI} "
        f"velox.ha_region={TEST_REGION} "
        "velox.ha_interval_ms=250 velox.ha_threshold=3 "
        f"velox.ha_ec2_endpoint=http://10.0.2.2:{ec2_port} "
        f"velox.ha_creds={TEST_AK}:{TEST_SK}:{TEST_TOK}"
    )

    qemu_cmd = [
        "qemu-system-aarch64",
        "-M", "virt",
        *accel,
        "-smp", "1",
        "-m", "256M",
        "-nographic",
        "-no-reboot",
        "-kernel", KERNEL,
        "-initrd", INITRD,
        "-append", cmdline,
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{api_port}-:9090",
        "-device", "virtio-net-pci,netdev=net0",
    ]

    log_f = open(log_path, "wb")
    proc = subprocess.Popen(qemu_cmd, stdout=log_f, stderr=subprocess.STDOUT)
    try:
        # Wait for boot
        deadline = time.monotonic() + 12.0
        health = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError("QEMU exited early:\n" + open(log_path).read())
            try:
                code, body = http_req(api_port, "/healthz")
                if code == 200:
                    health = json.loads(body)
                    break
            except Exception:
                time.sleep(0.05)
        assert health is not None, "Timed out waiting for Velox OS"
        print(f"[OK] Booted v{health['version']} in {health['boot_ms']}ms | api_auth={health['api_auth']} | ha={health['ha']}")
        assert health["api_auth"] is True
        assert health["ha"]["enabled"] is True and health["ha"]["peer_up"] is True and health["ha"]["failover_active"] is False

        # --- Test 1: Constant-Time Bearer Token Auth ---
        print("\n[Test 1] Verifying Bearer-token auth on policy writes & open read-only /metrics")
        c_m, _ = http_req(api_port, "/metrics")
        assert c_m == 200, f"/metrics should be readable without auth, got {c_m}"
        c_noauth, _ = http_req(api_port, "/domains/allow/api.openai.com", method="POST")
        assert c_noauth == 401, f"Expected 401 without token, got {c_noauth}"
        c_bad, _ = http_req(api_port, "/domains/allow/api.openai.com", method="POST", token="wrong-token")
        assert c_bad == 401, f"Expected 401 with wrong token, got {c_bad}"
        c_ok, body_ok = http_req(api_port, "/domains/allow/api.openai.com", method="POST", token=API_TOKEN)
        assert c_ok == 200 and "api.openai.com" in body_ok, f"Expected 200 with valid token, got {c_ok} {body_ok}"
        print("  -> No token: 401 | Wrong token: 401 | Valid Bearer token: 200 OK | /metrics: 200 OK")

        # --- Test 2: Live Multi-AZ HA Failover + AWS SigV4 Verification ---
        print("\n[Test 2] Simulating AZ-B peer crash -> waiting for automatic AWS SigV4 ReplaceRoute...")
        time.sleep(0.6)
        assert len(captured) == 0, "Unexpected failover while peer was healthy!"
        peer_alive["ok"] = False
        t_crash = time.monotonic()

        wait_until = time.monotonic() + 6.0
        while time.monotonic() < wait_until and len(captured) == 0:
            time.sleep(0.1)

        assert len(captured) >= 1, "HA daemon never triggered EC2 ReplaceRoute after peer crash!"
        fo_ms = (time.monotonic() - t_crash) * 1000.0
        hdrs, body = captured[0]
        params = urllib.parse.parse_qs(body.decode("utf-8"))
        assert params["Action"] == ["ReplaceRoute"]
        assert params["RouteTableId"] == [PEER_RTB]
        assert params["NetworkInterfaceId"] == [MY_ENI]
        assert params["DestinationCidrBlock"] == ["0.0.0.0/0"]
        assert hdrs.get("X-Amz-Security-Token") == TEST_TOK
        verify_sigv4(hdrs, body, TEST_AK, TEST_SK, TEST_REGION)
        print(f"  -> Failover fired in {fo_ms:.0f}ms: ReplaceRoute({PEER_RTB} -> {MY_ENI})")
        print("  -> AWS4-HMAC-SHA256 Signature cryptographically VERIFIED (with STS Session Token)!")

        # Check live health & Prometheus HA metrics
        _, h2_body = http_req(api_port, "/healthz")
        h2 = json.loads(h2_body)
        assert h2["ha"]["peer_up"] is False and h2["ha"]["failover_active"] is True and h2["ha"]["failovers_total"] == 1
        _, m_body = http_req(api_port, "/metrics")
        assert "velox_ha_peer_up 0" in m_body and "velox_ha_failover_active 1" in m_body and "velox_ha_failovers_total 1" in m_body
        print("  -> /healthz & Prometheus /metrics confirm failover_active=1, failovers_total=1")

        # Clean shutdown (requires valid Bearer token!)
        c_sd_noauth, _ = http_req(api_port, "/shutdown", method="POST")
        assert c_sd_noauth == 401
        http_req(api_port, "/shutdown", method="POST", token=API_TOKEN)
        proc.wait(timeout=5)
        print("\n==> ALL BEARER-AUTH + MULTI-AZ AWS SIGV4 HA FAILOVER TESTS PASSED!")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
        log_f.close()
        peer_srv.shutdown()
        ec2_srv.shutdown()


if __name__ == "__main__":
    main()
