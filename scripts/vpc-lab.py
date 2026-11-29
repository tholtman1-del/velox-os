#!/usr/bin/env python3
"""
Velox OS Virtual VPC Lab (Zero-sudo E2E Test Suite on macOS / Linux)

Connects directly to Velox OS's QEMU virtio-net NICs using QEMU's native
4-byte-length-prefixed TCP socket wire protocol and tests:
  1. Dual-NIC XDP_REDIRECT mode (LAN eth1 <-> WAN eth0, MGMT eth2)
     - Stateful TCP SNAT + return DNAT with strict RFC 1071/793 checksum verification
     - TLS ClientHello SNI egress firewall: exact allow, wildcard *.domain allow,
       default-deny drop, explicit deny override, and live HTTP API hot-reload
     - UDP:53 DNS QNAME filtering (allow + wildcard + block) + UDP NAT & checksums
     - ICMP Echo NAT + checksums
     - Burst packet integrity stress test (2,000 NAT packets)
  2. AWS Single-ENI Hairpin XDP_TX mode (single data NIC eth0 + MGMT eth1)
"""

import json
import os
import platform
import select
import socket
import struct
import subprocess
import sys
import time
import urllib.request

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
KERNEL = os.path.join(ROOT_DIR, "build", "arm64", "vmlinuz")
INITRD = os.path.join(ROOT_DIR, "build", "arm64", "initramfs.cpio.zst")

CLIENT_MAC = bytes.fromhex("020000000110")
VELOX_WAN_MAC = bytes.fromhex("525400100001")
VELOX_LAN_MAC = bytes.fromhex("525400100002")
VELOX_MGMT_MAC = bytes.fromhex("525400100003")
WAN_GW_MAC = bytes.fromhex("020000000201")

CLIENT_IP = "10.10.0.10"
VELOX_LAN_IP = "10.10.0.1"
VELOX_WAN_IP = "172.16.0.2"
EXT_SERVER_IP = "198.51.100.42"
DNS_SERVER_IP = "198.51.100.53"


# ---------------------------------------------------------------------------
# Packet Builders & Strict RFC Checksum Validators
# ---------------------------------------------------------------------------

def ones_complement_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def verify_ipv4_checksum(ip_hdr: bytes) -> bool:
    return ones_complement_checksum(ip_hdr) == 0


def l4_checksum(src_ip: bytes, dst_ip: bytes, proto: int, l4_bytes: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, proto, len(l4_bytes))
    return ones_complement_checksum(pseudo + l4_bytes)


def verify_tcp_checksum(src_ip: bytes, dst_ip: bytes, tcp_bytes: bytes) -> bool:
    return l4_checksum(src_ip, dst_ip, 6, tcp_bytes) == 0


def verify_udp_checksum(src_ip: bytes, dst_ip: bytes, udp_bytes: bytes) -> bool:
    cksum = struct.unpack("!H", udp_bytes[6:8])[0]
    if cksum == 0:
        return True
    return l4_checksum(src_ip, dst_ip, 17, udp_bytes) == 0


def verify_icmp_checksum(icmp_bytes: bytes) -> bool:
    return ones_complement_checksum(icmp_bytes) == 0


def build_eth(dst_mac: bytes, src_mac: bytes, ethertype: int = 0x0800) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", ethertype)


def build_ipv4(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64, ident: int = 0x1234) -> bytes:
    src_b = socket.inet_aton(src)
    dst_b = socket.inet_aton(dst)
    tot_len = 20 + len(payload)
    hdr_no_csum = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot_len, ident, 0x4000, ttl, proto, 0, src_b, dst_b)
    csum = ones_complement_checksum(hdr_no_csum)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot_len, ident, 0x4000, ttl, proto, csum, src_b, dst_b)
    return hdr + payload


def build_tcp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: int = 0x02,
    seq: int = 1000,
    ack: int = 0,
    payload: bytes = b"",
    ttl: int = 64,
    options: bytes = b"",
) -> bytes:
    assert len(options) % 4 == 0
    doff = ((20 + len(options)) // 4) << 4
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    tcp_no_csum = struct.pack("!HHLLBBHHH", sport, dport, seq, ack, doff, flags, 65535, 0, 0) + options + payload
    csum = l4_checksum(src_b, dst_b, 6, tcp_no_csum)
    tcp = struct.pack("!HHLLBBHHH", sport, dport, seq, ack, doff, flags, 65535, csum, 0) + options + payload
    frame = build_eth(dst_mac, src_mac) + build_ipv4(src_ip, dst_ip, 6, tcp, ttl=ttl)
    return frame


def build_udp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes,
    ttl: int = 64,
) -> bytes:
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    ulen = 8 + len(payload)
    udp_no_csum = struct.pack("!HHHH", sport, dport, ulen, 0) + payload
    csum = l4_checksum(src_b, dst_b, 17, udp_no_csum)
    if csum == 0:
        csum = 0xFFFF
    udp = struct.pack("!HHHH", sport, dport, ulen, csum) + payload
    return build_eth(dst_mac, src_mac) + build_ipv4(src_ip, dst_ip, 17, udp, ttl=ttl)


def build_icmp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    icmp_type: int,
    ident: int,
    seq: int,
    payload: bytes = b"velox-ping-test!",
    ttl: int = 64,
) -> bytes:
    icmp_no_csum = struct.pack("!BBHHH", icmp_type, 0, 0, ident, seq) + payload
    csum = ones_complement_checksum(icmp_no_csum)
    icmp = struct.pack("!BBHHH", icmp_type, 0, csum, ident, seq) + payload
    return build_eth(dst_mac, src_mac) + build_ipv4(src_ip, dst_ip, 1, icmp, ttl=ttl)


def build_tls_client_hello(sni: str) -> bytes:
    """Build a realistic RFC 5246/8446 TLS ClientHello with SNI + ALPN + SupportedVersions extensions."""
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0x00, len(sni_bytes)) + sni_bytes
    sni_ext_data = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_ext_data)) + sni_ext_data

    # Add a realistic preceding extension (ec_point_formats) to verify extension walking!
    ext_ec = struct.pack("!HHBB", 0x000B, 2, 1, 0)
    # Add trailing supported_versions extension (TLS 1.3)
    ext_sv = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)

    extensions = ext_ec + ext_sni + ext_sv

    client_version = b"\x03\x03"
    random_bytes = bytes(range(32))
    session_id = b"\x00"  # len 0
    cipher_suites = struct.pack("!HHH", 4, 0x1301, 0x1302)  # 2 suites (4 bytes)
    compression = b"\x01\x00"  # 1 method: null
    ext_block = struct.pack("!H", len(extensions)) + extensions

    ch_body = client_version + random_bytes + session_id + cipher_suites + compression + ext_block
    hs_hdr = struct.pack("!B", 0x01) + len(ch_body).to_bytes(3, "big")
    hs = hs_hdr + ch_body
    tls_record = struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs
    return tls_record


def build_dns_query(domain: str, txid: int = 0xCAFE) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for label in domain.strip(".").split("."):
        lb = label.encode("ascii")
        qname += bytes([len(lb)]) + lb
    qname += b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return hdr + question


def parse_ipv4_frame(frame: bytes) -> dict:
    assert len(frame) >= 34, f"frame too short: {len(frame)}"
    dst_mac = frame[0:6]
    src_mac = frame[6:12]
    eth_proto = struct.unpack("!H", frame[12:14])[0]
    assert eth_proto == 0x0800, f"expected IPv4, got 0x{eth_proto:04x}"

    ihl = (frame[14] & 0x0F) * 4
    ip_hdr = frame[14 : 14 + ihl]
    tot_len = struct.unpack("!H", ip_hdr[2:4])[0]
    ttl = ip_hdr[8]
    proto = ip_hdr[9]
    src_b = ip_hdr[12:16]
    dst_b = ip_hdr[16:20]
    l4 = frame[14 + ihl : 14 + tot_len]

    res = {
        "dst_mac": dst_mac,
        "src_mac": src_mac,
        "ttl": ttl,
        "proto": proto,
        "src_ip": socket.inet_ntoa(src_b),
        "dst_ip": socket.inet_ntoa(dst_b),
        "ip_csum_ok": verify_ipv4_checksum(ip_hdr),
        "l4": l4,
    }
    if proto == 6:
        sport, dport = struct.unpack("!HH", l4[0:4])
        res["sport"] = sport
        res["dport"] = dport
        res["l4_csum_ok"] = verify_tcp_checksum(src_b, dst_b, l4)
    elif proto == 17:
        sport, dport = struct.unpack("!HH", l4[0:4])
        res["sport"] = sport
        res["dport"] = dport
        res["l4_csum_ok"] = verify_udp_checksum(src_b, dst_b, l4)
    elif proto == 1:
        icmp_type, _, _, ident, seq = struct.unpack("!BBHHH", l4[0:8])
        res["icmp_type"] = icmp_type
        res["icmp_id"] = ident
        res["icmp_seq"] = seq
        res["l4_csum_ok"] = verify_icmp_checksum(l4)
    return res


# ---------------------------------------------------------------------------
# QEMU Socket Wire Helper (4-byte big-endian length prefix per Ethernet frame)
# ---------------------------------------------------------------------------

class QemuWire:
    def __init__(self, name: str):
        self.name = name
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.srv.listen(1)
        self.conn = None

    def accept(self, timeout: float = 10.0):
        self.srv.settimeout(timeout)
        self.conn, _ = self.srv.accept()
        self.conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def send_frame(self, frame: bytes):
        if len(frame) < 60:
            frame = frame + b"\x00" * (60 - len(frame))
        self.conn.sendall(struct.pack("!I", len(frame)) + frame)

    def _recv_exact(self, n: int, deadline: float):
        buf = bytearray()
        while len(buf) < n:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None
            r, _, _ = select.select([self.conn], [], [], rem)
            if not r:
                return None
            chunk = self.conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def recv_ipv4_frame(self, timeout: float = 1.0, filter_fn=None):
        deadline = time.monotonic() + timeout
        while True:
            hdr = self._recv_exact(4, deadline)
            if hdr is None:
                return None
            flen = struct.unpack("!I", hdr)[0]
            frame = self._recv_exact(flen, deadline)
            if frame is None:
                return None
            if len(frame) >= 34 and struct.unpack("!H", frame[12:14])[0] == 0x0800:
                parsed = parse_ipv4_frame(frame)
                if filter_fn is None or filter_fn(parsed):
                    return parsed

    def drain(self):
        while True:
            r, _, _ = select.select([self.conn], [], [], 0.02)
            if not r:
                break
            hdr = self._recv_exact(4, time.monotonic() + 0.05)
            if not hdr:
                break
            flen = struct.unpack("!I", hdr)[0]
            self._recv_exact(flen, time.monotonic() + 0.05)

    def close(self):
        if self.conn:
            try:
                self.conn.close()
            except Exception:
                pass
        try:
            self.srv.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# HTTP Helper
# ---------------------------------------------------------------------------

def api_call(port: int, path: str, method: str = "GET") -> dict:
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method)
    with urllib.request.urlopen(req, timeout=2.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_for_health(port: int, proc: subprocess.Popen, log_path: str) -> dict:
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            with open(log_path, "r", errors="replace") as f:
                raise RuntimeError(f"QEMU exited early:\n{f.read()}")
        try:
            return api_call(port, "/healthz")
        except Exception:
            time.sleep(0.05)
    with open(log_path, "r", errors="replace") as f:
        raise RuntimeError(f"Timed out waiting for Velox API:\n{f.read()}")


def qemu_accel_args():
    if platform.system() == "Darwin" and platform.machine() == "arm64":
        return ["-accel", "hvf", "-cpu", "host"]
    return ["-cpu", "cortex-a57"]


# ---------------------------------------------------------------------------
# Scenario 1: Dual-NIC Gateway Mode (XDP_REDIRECT via DevMap)
# ---------------------------------------------------------------------------

def run_dual_nic_suite():
    print("\n============================================================")
    print("  SCENARIO 1: Dual-NIC Gateway Mode (XDP_REDIRECT + DevMap) ")
    print("============================================================")
    api_port = 19091
    log_path = os.path.join(ROOT_DIR, "build", "arm64", "qemu-vpc-dual.log")

    wan_wire = QemuWire("WAN")
    lan_wire = QemuWire("LAN")

    cmdline = (
        "console=ttyAMA0 panic=-1 quiet "
        f"velox.wan_iface=eth0 velox.wan_ip={VELOX_WAN_IP}/24 velox.wan_gw=none "
        f"velox.wan_gw_mac={WAN_GW_MAC.hex(':')} "
        f"velox.lan_iface=eth1 velox.lan_ip={VELOX_LAN_IP}/24 velox.lan_cidr=10.10.0.0/24 "
        "velox.mgmt_iface=eth2 velox.mgmt_ip=10.0.2.15/24 velox.mgmt_gw=10.0.2.2 "
        "velox.nat_mode=dual velox.default_deny_domains=1 "
        "velox.allow_domains=api.openai.com,*.github.com "
        "velox.api_port=9090 velox.test_mode=1"
    )

    qemu_cmd = [
        "qemu-system-aarch64",
        "-M", "virt",
        *qemu_accel_args(),
        "-smp", "1",
        "-m", "256M",
        "-nographic",
        "-no-reboot",
        "-kernel", KERNEL,
        "-initrd", INITRD,
        "-append", cmdline,
        "-netdev", f"socket,id=wan0,connect=127.0.0.1:{wan_wire.port}",
        "-device", f"virtio-net-pci,netdev=wan0,mac={VELOX_WAN_MAC.hex(':')}",
        "-netdev", f"socket,id=lan0,connect=127.0.0.1:{lan_wire.port}",
        "-device", f"virtio-net-pci,netdev=lan0,mac={VELOX_LAN_MAC.hex(':')}",
        "-netdev", f"user,id=mgmt0,hostfwd=tcp:127.0.0.1:{api_port}-:9090",
        "-device", f"virtio-net-pci,netdev=mgmt0,mac={VELOX_MGMT_MAC.hex(':')}",
    ]

    log_f = open(log_path, "wb")
    proc = subprocess.Popen(qemu_cmd, stdout=log_f, stderr=subprocess.STDOUT)
    try:
        wan_wire.accept(timeout=10.0)
        lan_wire.accept(timeout=10.0)
        health = wait_for_health(api_port, proc, log_path)
        print(f"[OK] Booted in {health['boot_ms']}ms | nat_mode={health['nat_mode']} | xdp={health['xdp_mode']} | default_deny={health['default_deny_domains']}")
        assert health["nat_mode"] == "dual_nic"
        assert health["xdp_mode"] == "DRV_MODE"
        assert health["default_deny_domains"] is True

        # Drain any unsolicited boot packets (ARP/IPv6 RS)
        wan_wire.drain()
        lan_wire.drain()

        # --- Test 0: Read-only GET /policy Audit Endpoint ---
        policy = api_call(api_port, "/policy")
        assert policy["default_deny_domains"] is True
        assert policy["max_tcp_mss"] == 1460, f"Unexpected max_tcp_mss: {policy}"
        assert "api.openai.com" in policy["allow_domains"]
        assert "*.github.com" in policy["allow_domains"]
        assert policy["deny_domains"] == []
        print(f"  -> GET /policy audit OK: max_tcp_mss={policy['max_tcp_mss']} allow={policy['allow_domains']} deny={policy['deny_domains']}")

        # --- Test 1: Stateful TCP SNAT + DNAT + Strict Checksum & Jumbo MSS Clamping Proof ---
        print("\n[Test 1] Stateful TCP SNAT -> WAN -> Return DNAT -> LAN (RFC 1624 Checksum + MSS Clamping Proof)")
        jumbo_mss_opt = b"\x02\x04" + struct.pack("!H", 8961)
        syn = build_tcp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, EXT_SERVER_IP, 54321, 443, flags=0x02, options=jumbo_mss_opt)
        lan_wire.send_frame(syn)
        out = wan_wire.recv_ipv4_frame(timeout=2.0, filter_fn=lambda p: p["proto"] == 6 and p["dst_ip"] == EXT_SERVER_IP)
        assert out is not None, "SNAT outbound TCP SYN never arrived on WAN!"
        assert out["src_ip"] == VELOX_WAN_IP, f"Expected SNAT src {VELOX_WAN_IP}, got {out['src_ip']}"
        assert out["src_mac"] == VELOX_WAN_MAC and out["dst_mac"] == WAN_GW_MAC
        assert out["ttl"] == 63, f"Expected TTL 63, got {out['ttl']}"
        assert 32768 <= out["sport"] < 61000, f"Unexpected ephemeral port {out['sport']}"
        clamped_mss = struct.unpack("!H", out["l4"][22:24])[0]
        assert clamped_mss == 1460, f"Expected XDP TCP MSS clamping 8961 -> 1460, got {clamped_mss}"
        assert out["ip_csum_ok"] and out["l4_csum_ok"], f"Invalid checksums after SNAT+MSS clamp: {out}"
        mapped_port = out["sport"]
        print(f"  -> Outbound SNAT+MSS OK: {CLIENT_IP}:54321 -> {out['src_ip']}:{mapped_port} (MSS 8961->1460, IP+TCP csums VALID)")

        synack = build_tcp_frame(WAN_GW_MAC, VELOX_WAN_MAC, EXT_SERVER_IP, VELOX_WAN_IP, 443, mapped_port, flags=0x12)
        wan_wire.send_frame(synack)
        ret = lan_wire.recv_ipv4_frame(timeout=2.0, filter_fn=lambda p: p["proto"] == 6 and p["src_ip"] == EXT_SERVER_IP)
        assert ret is not None, "DNAT return TCP SYN-ACK never arrived on LAN!"
        assert ret["dst_ip"] == CLIENT_IP and ret["dport"] == 54321
        assert ret["src_mac"] == VELOX_LAN_MAC and ret["dst_mac"] == CLIENT_MAC
        assert ret["ttl"] == 63
        assert ret["ip_csum_ok"] and ret["l4_csum_ok"], f"Invalid checksums after DNAT: {ret}"
        print(f"  -> Return DNAT OK:   {ret['src_ip']}:443 -> {ret['dst_ip']}:{ret['dport']} (MAC+IP+TCP csums VALID)")

        # --- Test 2: TLS ClientHello SNI Domain Egress Firewall ---
        print("\n[Test 2] Zero-Trust TLS ClientHello SNI Egress Firewall (Exact, Wildcard, Default-Deny, Live Hot-Reload)")
        # 2a. Exact allow: api.openai.com
        ch_ok1 = build_tcp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, EXT_SERVER_IP, 54321, 443, flags=0x18, payload=build_tls_client_hello("api.openai.com"))
        lan_wire.send_frame(ch_ok1)
        got1 = wan_wire.recv_ipv4_frame(timeout=1.5, filter_fn=lambda p: p["proto"] == 6 and p["sport"] == mapped_port)
        assert got1 is not None and got1["ip_csum_ok"] and got1["l4_csum_ok"], "Allowed exact SNI api.openai.com was dropped!"
        print("  -> Exact allow    'api.openai.com'      : PASSED + SNAT'd")

        # 2b. Wildcard allow: raw.v2.github.com matches *.github.com
        ch_ok2 = build_tcp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, EXT_SERVER_IP, 54322, 443, flags=0x18, payload=build_tls_client_hello("RAW.v2.GitHub.COM"))
        lan_wire.send_frame(ch_ok2)
        got2 = wan_wire.recv_ipv4_frame(timeout=1.5, filter_fn=lambda p: p["proto"] == 6 and p["dst_ip"] == EXT_SERVER_IP)
        assert got2 is not None and got2["ip_csum_ok"] and got2["l4_csum_ok"], "Allowed wildcard SNI RAW.v2.GitHub.COM was dropped!"
        print("  -> Wildcard allow 'RAW.v2.GitHub.COM'   : PASSED (case-insensitive *.github.com match)")

        # 2c. Default-deny block: evil.exfil.io
        ch_bad = build_tcp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, EXT_SERVER_IP, 54323, 443, flags=0x18, payload=build_tls_client_hello("evil.exfil.io"))
        lan_wire.send_frame(ch_bad)
        got_bad = wan_wire.recv_ipv4_frame(timeout=0.3, filter_fn=lambda p: p["proto"] == 6 and p["dst_ip"] == EXT_SERVER_IP)
        assert got_bad is None, f"SECURITY FAILURE: blocked SNI evil.exfil.io leaked to WAN: {got_bad}"
        print("  -> Default-deny   'evil.exfil.io'       : DROPPED IN XDP (0 bytes leaked)")

        # 2d. Explicit deny overrides wildcard allow (*.github.com allowed, blocked.github.com denied live!)
        api_call(api_port, "/domains/deny/blocked.github.com", method="POST")
        ch_override = build_tcp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, EXT_SERVER_IP, 54324, 443, flags=0x18, payload=build_tls_client_hello("blocked.github.com"))
        lan_wire.send_frame(ch_override)
        got_ov = wan_wire.recv_ipv4_frame(timeout=0.3, filter_fn=lambda p: p["proto"] == 6 and p["dst_ip"] == EXT_SERVER_IP)
        assert got_ov is None, "SECURITY FAILURE: explicit deny did not override *.github.com!"
        print("  -> Deny override  'blocked.github.com'  : DROPPED IN XDP (beats *.github.com)")

        # 2e. Live hot-reload allow without restart: api.stripe.com
        ch_pre = build_tcp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, EXT_SERVER_IP, 54325, 443, flags=0x18, payload=build_tls_client_hello("api.stripe.com"))
        lan_wire.send_frame(ch_pre)
        assert wan_wire.recv_ipv4_frame(timeout=0.25, filter_fn=lambda p: p["proto"] == 6) is None
        api_call(api_port, "/domains/allow/api.stripe.com", method="POST")
        ch_post = build_tcp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, EXT_SERVER_IP, 54326, 443, flags=0x18, payload=build_tls_client_hello("api.stripe.com"))
        lan_wire.send_frame(ch_post)
        got_post = wan_wire.recv_ipv4_frame(timeout=1.5, filter_fn=lambda p: p["proto"] == 6 and p["dst_ip"] == EXT_SERVER_IP)
        assert got_post is not None, "Hot-reloaded allow rule api.stripe.com did not take effect!"
        print("  -> Live hot-add   'api.stripe.com'      : BLOCKED -> API allow -> PASSED immediately")

        # --- Test 3: DNS UDP:53 Egress Firewall + UDP NAT ---
        print("\n[Test 3] In-Kernel DNS (UDP:53) Egress Filtering + UDP NAT")
        dns_ok = build_udp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, DNS_SERVER_IP, 40001, 53, build_dns_query("codeload.github.com"))
        lan_wire.send_frame(dns_ok)
        got_dns = wan_wire.recv_ipv4_frame(timeout=1.5, filter_fn=lambda p: p["proto"] == 17 and p["dport"] == 53)
        assert got_dns is not None and got_dns["ip_csum_ok"] and got_dns["l4_csum_ok"], "Allowed DNS query failed!"
        # Send DNS reply back -> verify UDP DNAT!
        dns_reply = build_udp_frame(WAN_GW_MAC, VELOX_WAN_MAC, DNS_SERVER_IP, VELOX_WAN_IP, 53, got_dns["sport"], b"\xca\xfe\x81\x80" + b"\x00" * 16)
        wan_wire.send_frame(dns_reply)
        got_dns_ret = lan_wire.recv_ipv4_frame(timeout=1.5, filter_fn=lambda p: p["proto"] == 17 and p["dport"] == 40001)
        assert got_dns_ret is not None and got_dns_ret["dst_ip"] == CLIENT_IP and got_dns_ret["l4_csum_ok"]
        print("  -> Allowed DNS    'codeload.github.com' : SNAT + Return DNAT OK (UDP csums VALID)")

        dns_bad = build_udp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, DNS_SERVER_IP, 40002, 53, build_dns_query("c2.attacker.biz"))
        lan_wire.send_frame(dns_bad)
        assert wan_wire.recv_ipv4_frame(timeout=0.3, filter_fn=lambda p: p["proto"] == 17 and p["dport"] == 53) is None
        print("  -> Blocked DNS    'c2.attacker.biz'     : DROPPED IN XDP (0 bytes leaked)")

        # --- Test 4: ICMP Echo NAT ---
        print("\n[Test 4] ICMP Echo Request/Reply XDP NAT")
        ping_req = build_icmp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, EXT_SERVER_IP, 8, 0x1337, 1)
        lan_wire.send_frame(ping_req)
        got_ping = wan_wire.recv_ipv4_frame(timeout=1.5, filter_fn=lambda p: p["proto"] == 1 and p["icmp_type"] == 8)
        assert got_ping is not None and got_ping["ip_csum_ok"] and got_ping["l4_csum_ok"]
        ping_rep = build_icmp_frame(WAN_GW_MAC, VELOX_WAN_MAC, EXT_SERVER_IP, VELOX_WAN_IP, 0, got_ping["icmp_id"], 1)
        wan_wire.send_frame(ping_rep)
        got_rep = lan_wire.recv_ipv4_frame(timeout=1.5, filter_fn=lambda p: p["proto"] == 1 and p["icmp_type"] == 0)
        assert got_rep is not None and got_rep["dst_ip"] == CLIENT_IP and got_rep["icmp_id"] == 0x1337 and got_rep["l4_csum_ok"]
        print(f"  -> ICMP NAT OK: Echo id 0x1337 -> 0x{got_ping['icmp_id']:04x} -> 0x{got_rep['icmp_id']:04x} (checksums VALID)")

        # --- Test 5: 2,000-Packet NAT Burst & Zero-Corruption Stress Test ---
        print("\n[Test 5] 2,000-Packet NAT Burst Integrity & Throughput Test")
        n_pairs = 1000
        t0 = time.monotonic()
        data_out = build_tcp_frame(CLIENT_MAC, VELOX_LAN_MAC, CLIENT_IP, EXT_SERVER_IP, 54321, 443, flags=0x10, payload=b"A" * 128)
        data_in = build_tcp_frame(WAN_GW_MAC, VELOX_WAN_MAC, EXT_SERVER_IP, VELOX_WAN_IP, 443, mapped_port, flags=0x10, payload=b"B" * 128)
        for i in range(n_pairs):
            lan_wire.send_frame(data_out)
            o = wan_wire.recv_ipv4_frame(timeout=2.0, filter_fn=lambda p: p["proto"] == 6)
            assert o is not None and o["ip_csum_ok"] and o["l4_csum_ok"], f"Outbound burst pkt {i} failed"
            wan_wire.send_frame(data_in)
            r = lan_wire.recv_ipv4_frame(timeout=2.0, filter_fn=lambda p: p["proto"] == 6)
            assert r is not None and r["ip_csum_ok"] and r["l4_csum_ok"], f"Inbound burst pkt {i} failed"
        dt = time.monotonic() - t0
        pps = (n_pairs * 2) / dt
        print(f"  -> 2,000 NAT round-trip packets passed with 0 errors in {dt:.2f}s ({pps:.0f} req/resp pkt/s over Python QEMU socket)")

        stats = api_call(api_port, "/stats")
        print(f"\n[Stats] {json.dumps(stats)}")
        assert stats["nat_outbound"] >= 1005
        assert stats["nat_inbound"] >= 1003
        assert stats["nat_errors"] == 0
        assert stats["sni_allowed"] == 3, f"expected 3 sni_allowed, got {stats}"
        assert stats["sni_blocked"] == 3, f"expected 3 sni_blocked, got {stats}"
        assert stats["dns_allowed"] == 1, f"expected 1 dns_allowed, got {stats}"
        assert stats["dns_blocked"] == 1, f"expected 1 dns_blocked, got {stats}"

        try:
            api_call(api_port, "/shutdown", method="POST")
        except Exception:
            pass
        proc.wait(timeout=5)
        print("[PASS] Scenario 1 (Dual-NIC XDP_REDIRECT) ALL CHECKS PASSED!")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
        log_f.close()
        wan_wire.close()
        lan_wire.close()


# ---------------------------------------------------------------------------
# Scenario 2: AWS Nitro Single-ENI Hairpin Mode (XDP_TX)
# ---------------------------------------------------------------------------

def run_aws_hairpin_suite():
    print("\n============================================================")
    print("  SCENARIO 2: AWS Single-ENI Hairpin Mode (XDP_TX)          ")
    print("============================================================")
    api_port = 19092
    log_path = os.path.join(ROOT_DIR, "build", "arm64", "qemu-vpc-hairpin.log")
    vpc_wire = QemuWire("AWS_VPC")

    cmdline = (
        "console=ttyAMA0 panic=-1 quiet "
        f"velox.wan_iface=eth0 velox.wan_ip={VELOX_WAN_IP}/24 velox.wan_gw=none "
        "velox.lan_cidr=10.10.0.0/24 "
        "velox.mgmt_iface=eth1 velox.mgmt_ip=10.0.2.15/24 velox.mgmt_gw=10.0.2.2 "
        "velox.nat_mode=hairpin velox.default_deny_domains=1 "
        "velox.allow_domains=api.openai.com "
        "velox.api_port=9090 velox.test_mode=1"
    )

    qemu_cmd = [
        "qemu-system-aarch64",
        "-M", "virt",
        *qemu_accel_args(),
        "-smp", "1",
        "-m", "256M",
        "-nographic",
        "-no-reboot",
        "-kernel", KERNEL,
        "-initrd", INITRD,
        "-append", cmdline,
        "-netdev", f"socket,id=vpc0,connect=127.0.0.1:{vpc_wire.port}",
        "-device", f"virtio-net-pci,netdev=vpc0,mac={VELOX_WAN_MAC.hex(':')}",
        "-netdev", f"user,id=mgmt0,hostfwd=tcp:127.0.0.1:{api_port}-:9090",
        "-device", f"virtio-net-pci,netdev=mgmt0,mac={VELOX_MGMT_MAC.hex(':')}",
    ]

    log_f = open(log_path, "wb")
    proc = subprocess.Popen(qemu_cmd, stdout=log_f, stderr=subprocess.STDOUT)
    try:
        vpc_wire.accept(timeout=10.0)
        health = wait_for_health(api_port, proc, log_path)
        print(f"[OK] Booted in {health['boot_ms']}ms | nat_mode={health['nat_mode']} | xdp={health['xdp_mode']}")
        assert health["nat_mode"] == "hairpin"
        assert health["xdp_mode"] == "DRV_MODE"
        vpc_wire.drain()

        # In AWS Nitro single-ENI hairpin, AWS VPC router MAC delivers packet to eth0,
        # and Velox OS bounces it back to AWS VPC router MAC via XDP_TX!
        aws_vpc_router_mac = WAN_GW_MAC
        syn = build_tcp_frame(aws_vpc_router_mac, VELOX_WAN_MAC, CLIENT_IP, EXT_SERVER_IP, 55000, 443, flags=0x02)
        vpc_wire.send_frame(syn)
        out = vpc_wire.recv_ipv4_frame(timeout=2.0, filter_fn=lambda p: p["proto"] == 6 and p["src_ip"] == VELOX_WAN_IP)
        assert out is not None and out["ip_csum_ok"] and out["l4_csum_ok"]
        assert out["src_mac"] == VELOX_WAN_MAC and out["dst_mac"] == aws_vpc_router_mac
        mapped = out["sport"]
        print(f"  -> Hairpin XDP_TX SNAT OK: {CLIENT_IP}:55000 -> {VELOX_WAN_IP}:{mapped} (swapped MAC -> VPC router)")

        # Allowed TLS SNI bounces back out via XDP_TX
        ch_ok = build_tcp_frame(aws_vpc_router_mac, VELOX_WAN_MAC, CLIENT_IP, EXT_SERVER_IP, 55000, 443, flags=0x18, payload=build_tls_client_hello("api.openai.com"))
        vpc_wire.send_frame(ch_ok)
        got_ok = vpc_wire.recv_ipv4_frame(timeout=1.5, filter_fn=lambda p: p["proto"] == 6 and p["sport"] == mapped)
        assert got_ok is not None
        print("  -> Hairpin Allowed SNI 'api.openai.com' : PASSED via XDP_TX")

        # Blocked TLS SNI dropped on single ENI
        ch_bad = build_tcp_frame(aws_vpc_router_mac, VELOX_WAN_MAC, CLIENT_IP, EXT_SERVER_IP, 55001, 443, flags=0x18, payload=build_tls_client_hello("unauthorized.bad"))
        vpc_wire.send_frame(ch_bad)
        assert vpc_wire.recv_ipv4_frame(timeout=0.3, filter_fn=lambda p: p["proto"] == 6) is None
        print("  -> Hairpin Blocked SNI 'unauthorized.bad': DROPPED IN XDP")

        # Return DNAT bounces back to VPC router via XDP_TX
        synack = build_tcp_frame(aws_vpc_router_mac, VELOX_WAN_MAC, EXT_SERVER_IP, VELOX_WAN_IP, 443, mapped, flags=0x12)
        vpc_wire.send_frame(synack)
        ret = vpc_wire.recv_ipv4_frame(timeout=2.0, filter_fn=lambda p: p["proto"] == 6 and p["dst_ip"] == CLIENT_IP)
        assert ret is not None and ret["dport"] == 55000 and ret["ip_csum_ok"] and ret["l4_csum_ok"]
        print(f"  -> Hairpin XDP_TX DNAT OK: -> {ret['dst_ip']}:{ret['dport']} (IP+TCP csums VALID)")

        stats = api_call(api_port, "/stats")
        print(f"[Stats] {json.dumps(stats)}")
        assert stats["nat_outbound"] == 2 and stats["nat_inbound"] == 1
        assert stats["sni_allowed"] == 1 and stats["sni_blocked"] == 1 and stats["nat_errors"] == 0

        try:
            api_call(api_port, "/shutdown", method="POST")
        except Exception:
            pass
        proc.wait(timeout=5)
        print("[PASS] Scenario 2 (AWS Single-ENI Hairpin XDP_TX) ALL CHECKS PASSED!")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
        log_f.close()
        vpc_wire.close()


if __name__ == "__main__":
    if not os.path.exists(KERNEL) or not os.path.exists(INITRD):
        sys.exit("ERROR: Missing build/arm64/vmlinuz or initramfs. Run 'make all' first.")
    run_dual_nic_suite()
    run_aws_hairpin_suite()
    print("\n============================================================")
    print("  ALL VELOX OS VIRTUAL VPC LAB TESTS PASSED!                ")
    print("============================================================")
