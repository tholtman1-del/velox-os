use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::ebpf::Dataplane;
use crate::ha::HaState;
use crate::sys;
use crate::wg::WgStatus;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= core::hint::black_box(x ^ y);
    }
    diff == 0
}

pub struct ApiState {
    pub dataplane: Mutex<Dataplane>,
    pub boot_ms: u64,
    pub dhcp_active: bool,
    pub dhcp_renewals: Arc<AtomicU64>,
    pub wan_ip: Ipv4Addr,
    pub imds_diag: String,
    pub wg: Option<WgStatus>,
    pub ha: Arc<HaState>,
    pub api_token: Option<String>,
    pub test_mode: bool,
}

pub fn serve(port: u16, state: Arc<ApiState>) {
    let bind_addr = format!("0.0.0.0:{}", port);
    let listener = match TcpListener::bind(&bind_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[velox-api] failed to bind {}: {}", bind_addr, e);
            return;
        }
    };
    let auth_mode = if state.api_token.is_some() {
        "bearer-token"
    } else if state.test_mode {
        "test-open"
    } else {
        "read-only-locked"
    };
    println!(
        "[velox-api] listening on http://{} (write-auth={})",
        bind_addr, auth_mode
    );

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let st = Arc::clone(&state);
        thread::spawn(move || handle_client(stream, st));
    }
}

enum AuthDecision {
    Allowed,
    Unauthorized,
    ReadOnlyLocked,
}

fn check_write_auth(req: &str, state: &ApiState) -> AuthDecision {
    match &state.api_token {
        Some(expected) => {
            for line in req.lines().skip(1) {
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("authorization") {
                        let v = v.trim();
                        if let Some(provided) = v
                            .strip_prefix("Bearer ")
                            .or_else(|| v.strip_prefix("bearer "))
                        {
                            if ct_eq(provided.trim().as_bytes(), expected.as_bytes()) {
                                return AuthDecision::Allowed;
                            }
                        }
                    }
                }
            }
            AuthDecision::Unauthorized
        }
        None => {
            if state.test_mode {
                AuthDecision::Allowed
            } else {
                AuthDecision::ReadOnlyLocked
            }
        }
    }
}

fn require_write(stream: &mut TcpStream, req: &str, state: &ApiState) -> bool {
    match check_write_auth(req, state) {
        AuthDecision::Allowed => true,
        AuthDecision::Unauthorized => {
            let body = "{\"error\":\"unauthorized\",\"hint\":\"provide Authorization: Bearer <token>\"}\n";
            let hdr = format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"velox-os\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(body.as_bytes());
            false
        }
        AuthDecision::ReadOnlyLocked => {
            write_resp(
                stream,
                "403 Forbidden",
                "application/json",
                "{\"error\":\"read_only_mode\",\"hint\":\"set api_token in user-data to enable policy writes\"}\n",
            );
            false
        }
    }
}

fn handle_client(mut stream: TcpStream, state: Arc<ApiState>) {
    let mut buf = [0u8; 4096];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };

    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    match (method, path) {
        // --- Read-only health & telemetry (Prometheus scraping) ---
        ("GET", "/healthz") => {
            let dp = state.dataplane.lock().unwrap();
            let lan = dp.lan_iface.as_deref().unwrap_or("none");
            let wg_json = match &state.wg {
                Some(w) => format!(
                    "{{\"iface\":\"{}\",\"ip\":\"{}\",\"listen_port\":{},\"peers\":{}}}",
                    w.iface, w.ip, w.listen_port, w.peers
                ),
                None => "null".to_string(),
            };
            let ha_json = format!(
                "{{\"enabled\":{},\"peer_up\":{},\"failover_active\":{},\"failovers_total\":{}}}",
                state.ha.enabled,
                state.ha.peer_up.load(Ordering::Relaxed),
                state.ha.failover_active.load(Ordering::Relaxed),
                state.ha.failovers_total.load(Ordering::Relaxed)
            );
            let imds_safe: String = state
                .imds_diag
                .chars()
                .map(|c| match c {
                    '"' | '\\' | '\r' | '\n' => ' ',
                    _ => c,
                })
                .collect();
            let body = format!(
                "{{\"status\":\"ok\",\"os\":\"velox-os\",\"version\":\"0.5.0\",\"arch\":\"{}\",\"iface\":\"{}\",\"mtu\":{},\"max_tcp_mss\":{},\"wan_ip\":\"{}\",\"dhcp\":{},\"imds\":\"{}\",\"lan_iface\":\"{}\",\"nat_mode\":\"{}\",\"default_deny_domains\":{},\"xdp_mode\":\"{}\",\"api_auth\":{},\"wireguard\":{},\"ha\":{},\"boot_ms\":{},\"uptime_ms\":{},\"mem_used_kb\":{}}}\n",
                std::env::consts::ARCH,
                dp.wan_iface,
                crate::net::read_mtu(&dp.wan_iface),
                dp.config.max_tcp_mss,
                state.wan_ip,
                state.dhcp_active,
                imds_safe,
                lan,
                dp.nat_mode_name(),
                dp.config.default_deny_domains != 0,
                dp.xdp_mode,
                state.api_token.is_some(),
                wg_json,
                ha_json,
                state.boot_ms,
                sys::uptime_ms(),
                sys::mem_used_kb()
            );
            write_resp(&mut stream, "200 OK", "application/json", &body);
        }
        ("GET", "/policy") => {
            let dp = state.dataplane.lock().unwrap();
            let json_str_list = |items: &std::collections::BTreeSet<String>| -> String {
                let mut out = String::from("[");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    for c in item.chars() {
                        match c {
                            '"' | '\\' | '\r' | '\n' => {}
                            _ => out.push(c),
                        }
                    }
                    out.push('"');
                }
                out.push(']');
                out
            };
            let ips: Vec<String> = dp
                .blocklist_ipv4
                .iter()
                .map(|ip| format!("\"{}\"", ip))
                .collect();
            let body = format!(
                "{{\"default_deny_domains\":{},\"max_tcp_mss\":{},\"allow_domains\":{},\"deny_domains\":{},\"blocklist_ipv4\":[{}]}}\n",
                dp.config.default_deny_domains != 0,
                dp.config.max_tcp_mss,
                json_str_list(&dp.allow_domains),
                json_str_list(&dp.deny_domains),
                ips.join(",")
            );
            write_resp(&mut stream, "200 OK", "application/json", &body);
        }
        ("GET", "/stats") => {
            let dp = state.dataplane.lock().unwrap();
            match dp.read_stats() {
                Ok(s) => {
                    let body = format!(
                        "{{\"iface\":\"{}\",\"xdp_mode\":\"{}\",\"nat_mode\":\"{}\",\"rx_packets\":{},\"rx_bytes\":{},\"ipv4_packets\":{},\"tcp_packets\":{},\"udp_packets\":{},\"icmp_packets\":{},\"passed_packets\":{},\"dropped_packets\":{},\"nat_outbound\":{},\"nat_inbound\":{},\"nat_errors\":{},\"sni_allowed\":{},\"sni_blocked\":{},\"dns_allowed\":{},\"dns_blocked\":{}}}\n",
                        dp.wan_iface,
                        dp.xdp_mode,
                        dp.nat_mode_name(),
                        s.rx_packets,
                        s.rx_bytes,
                        s.ipv4_packets,
                        s.tcp_packets,
                        s.udp_packets,
                        s.icmp_packets,
                        s.passed_packets,
                        s.dropped_packets,
                        s.nat_outbound,
                        s.nat_inbound,
                        s.nat_errors,
                        s.sni_allowed,
                        s.sni_blocked,
                        s.dns_allowed,
                        s.dns_blocked
                    );
                    write_resp(&mut stream, "200 OK", "application/json", &body);
                }
                Err(e) => {
                    write_resp(
                        &mut stream,
                        "500 Internal Server Error",
                        "text/plain",
                        &format!("error: {e}\n"),
                    );
                }
            }
        }
        ("GET", "/metrics") => {
            let dp = state.dataplane.lock().unwrap();
            match dp.read_stats() {
                Ok(s) => {
                    let uptime_s = sys::uptime_ms() as f64 / 1000.0;
                    let ha_peer_up = if state.ha.peer_up.load(Ordering::Relaxed) { 1 } else { 0 };
                    let ha_fo_active = if state.ha.failover_active.load(Ordering::Relaxed) { 1 } else { 0 };
                    let ha_fo_total = state.ha.failovers_total.load(Ordering::Relaxed);
                    let dhcp_ren = state.dhcp_renewals.load(Ordering::Relaxed);
                    let body = format!(
                        "# HELP velox_xdp_rx_packets_total Total packets received by XDP fast-path\n\
                         # TYPE velox_xdp_rx_packets_total counter\n\
                         velox_xdp_rx_packets_total{{iface=\"{iface}\",mode=\"{mode}\"}} {rx_p}\n\
                         # TYPE velox_xdp_rx_bytes_total counter\n\
                         velox_xdp_rx_bytes_total{{iface=\"{iface}\",mode=\"{mode}\"}} {rx_b}\n\
                         # TYPE velox_xdp_ipv4_packets_total counter\n\
                         velox_xdp_ipv4_packets_total {ipv4}\n\
                         # TYPE velox_xdp_tcp_packets_total counter\n\
                         velox_xdp_tcp_packets_total {tcp}\n\
                         # TYPE velox_xdp_udp_packets_total counter\n\
                         velox_xdp_udp_packets_total {udp}\n\
                         # TYPE velox_xdp_passed_packets_total counter\n\
                         velox_xdp_passed_packets_total {pass}\n\
                         # TYPE velox_xdp_dropped_packets_total counter\n\
                         velox_xdp_dropped_packets_total {drop}\n\
                         # TYPE velox_nat_outbound_packets_total counter\n\
                         velox_nat_outbound_packets_total {nat_out}\n\
                         # TYPE velox_nat_inbound_packets_total counter\n\
                         velox_nat_inbound_packets_total {nat_in}\n\
                         # TYPE velox_nat_errors_total counter\n\
                         velox_nat_errors_total {nat_err}\n\
                         # TYPE velox_sni_allowed_total counter\n\
                         velox_sni_allowed_total {sni_ok}\n\
                         # TYPE velox_sni_blocked_total counter\n\
                         velox_sni_blocked_total {sni_blk}\n\
                         # TYPE velox_dns_allowed_total counter\n\
                         velox_dns_allowed_total {dns_ok}\n\
                         # TYPE velox_dns_blocked_total counter\n\
                         velox_dns_blocked_total {dns_blk}\n\
                         # TYPE velox_dhcp_renewals_total counter\n\
                         velox_dhcp_renewals_total {dhcp_ren}\n\
                         # TYPE velox_ha_peer_up gauge\n\
                         velox_ha_peer_up {ha_up}\n\
                         # TYPE velox_ha_failover_active gauge\n\
                         velox_ha_failover_active {ha_act}\n\
                         # TYPE velox_ha_failovers_total counter\n\
                         velox_ha_failovers_total {ha_tot}\n\
                         # TYPE velox_uptime_seconds gauge\n\
                         velox_uptime_seconds {up:.3}\n",
                        iface = dp.wan_iface,
                        mode = dp.xdp_mode,
                        rx_p = s.rx_packets,
                        rx_b = s.rx_bytes,
                        ipv4 = s.ipv4_packets,
                        tcp = s.tcp_packets,
                        udp = s.udp_packets,
                        pass = s.passed_packets,
                        drop = s.dropped_packets,
                        nat_out = s.nat_outbound,
                        nat_in = s.nat_inbound,
                        nat_err = s.nat_errors,
                        sni_ok = s.sni_allowed,
                        sni_blk = s.sni_blocked,
                        dns_ok = s.dns_allowed,
                        dns_blk = s.dns_blocked,
                        dhcp_ren = dhcp_ren,
                        ha_up = ha_peer_up,
                        ha_act = ha_fo_active,
                        ha_tot = ha_fo_total,
                        up = uptime_s
                    );
                    write_resp(
                        &mut stream,
                        "200 OK",
                        "text/plain; version=0.0.4",
                        &body,
                    );
                }
                Err(e) => {
                    write_resp(
                        &mut stream,
                        "500 Internal Server Error",
                        "text/plain",
                        &format!("error: {e}\n"),
                    );
                }
            }
        }

        // --- Authenticated policy mutation endpoints ---
        ("POST", p) if p.starts_with("/block/") => {
            if !require_write(&mut stream, &req, &state) {
                return;
            }
            let ip_str = &p["/block/".len()..];
            match ip_str.parse::<Ipv4Addr>() {
                Ok(ip) => {
                    let mut dp = state.dataplane.lock().unwrap();
                    match dp.block_ipv4(ip) {
                        Ok(()) => write_resp(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            &format!("{{\"blocked\":\"{}\"}}\n", ip),
                        ),
                        Err(e) => write_resp(
                            &mut stream,
                            "500 Internal Server Error",
                            "text/plain",
                            &format!("error: {e}\n"),
                        ),
                    }
                }
                Err(_) => write_resp(&mut stream, "400 Bad Request", "text/plain", "invalid ipv4\n"),
            }
        }
        ("DELETE", p) if p.starts_with("/block/") => {
            if !require_write(&mut stream, &req, &state) {
                return;
            }
            let ip_str = &p["/block/".len()..];
            match ip_str.parse::<Ipv4Addr>() {
                Ok(ip) => {
                    let mut dp = state.dataplane.lock().unwrap();
                    let _ = dp.unblock_ipv4(ip);
                    write_resp(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &format!("{{\"unblocked\":\"{}\"}}\n", ip),
                    );
                }
                Err(_) => write_resp(&mut stream, "400 Bad Request", "text/plain", "invalid ipv4\n"),
            }
        }
        ("POST", p) if p.starts_with("/domains/allow/") => {
            if !require_write(&mut stream, &req, &state) {
                return;
            }
            let rule = &p["/domains/allow/".len()..];
            let mut dp = state.dataplane.lock().unwrap();
            match dp.allow_domain(rule) {
                Ok(()) => write_resp(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &format!("{{\"allowed_domain\":\"{}\"}}\n", rule),
                ),
                Err(e) => write_resp(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain",
                    &format!("error: {e}\n"),
                ),
            }
        }
        ("DELETE", p) if p.starts_with("/domains/allow/") => {
            if !require_write(&mut stream, &req, &state) {
                return;
            }
            let rule = &p["/domains/allow/".len()..];
            let mut dp = state.dataplane.lock().unwrap();
            let _ = dp.remove_allow_domain(rule);
            write_resp(
                &mut stream,
                "200 OK",
                "application/json",
                &format!("{{\"removed_allow_domain\":\"{}\"}}\n", rule),
            );
        }
        ("POST", p) if p.starts_with("/domains/deny/") => {
            if !require_write(&mut stream, &req, &state) {
                return;
            }
            let rule = &p["/domains/deny/".len()..];
            let mut dp = state.dataplane.lock().unwrap();
            match dp.deny_domain(rule) {
                Ok(()) => write_resp(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &format!("{{\"denied_domain\":\"{}\"}}\n", rule),
                ),
                Err(e) => write_resp(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain",
                    &format!("error: {e}\n"),
                ),
            }
        }
        ("DELETE", p) if p.starts_with("/domains/deny/") => {
            if !require_write(&mut stream, &req, &state) {
                return;
            }
            let rule = &p["/domains/deny/".len()..];
            let mut dp = state.dataplane.lock().unwrap();
            let _ = dp.remove_deny_domain(rule);
            write_resp(
                &mut stream,
                "200 OK",
                "application/json",
                &format!("{{\"removed_deny_domain\":\"{}\"}}\n", rule),
            );
        }
        ("POST", p) if p.starts_with("/policy/default-deny/") => {
            if !require_write(&mut stream, &req, &state) {
                return;
            }
            let flag = &p["/policy/default-deny/".len()..];
            let enabled = flag == "1" || flag.eq_ignore_ascii_case("true");
            let mut dp = state.dataplane.lock().unwrap();
            match dp.set_default_deny_domains(enabled) {
                Ok(()) => write_resp(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &format!("{{\"default_deny_domains\":{}}}\n", enabled),
                ),
                Err(e) => write_resp(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain",
                    &format!("error: {e}\n"),
                ),
            }
        }
        ("POST", "/shutdown") if state.test_mode => {
            if !require_write(&mut stream, &req, &state) {
                return;
            }
            write_resp(
                &mut stream,
                "200 OK",
                "application/json",
                "{\"status\":\"shutting_down\"}\n",
            );
            let _ = stream.flush();
            thread::spawn(|| {
                thread::sleep(std::time::Duration::from_millis(50));
                sys::poweroff();
            });
        }
        _ => {
            write_resp(&mut stream, "404 Not Found", "text/plain", "not found\n");
        }
    }
}

fn write_resp(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}
