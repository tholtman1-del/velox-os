use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::{digest, hmac};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::config::{imdsv2_get, imdsv2_token};

#[derive(Debug, Clone)]
pub struct HaConfig {
    pub peer: String,
    pub peer_rtb: String,
    pub my_rtb: Option<String>,
    pub region: String,
    pub my_eni_id: String,
    pub interval_ms: u64,
    pub threshold: u32,
    /// Defaults to `https://ec2.<region>.amazonaws.com`; overridable for local mock AWS EC2 tests.
    pub ec2_endpoint: Option<String>,
    /// Optional static test creds `access_key:secret_key[:session_token]` (production uses IMDSv2 IAM role).
    pub static_creds: Option<AwsCreds>,
}

#[derive(Debug, Clone)]
pub struct AwsCreds {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

pub struct HaState {
    pub enabled: bool,
    pub peer_up: AtomicBool,
    pub failover_active: AtomicBool,
    pub failovers_total: AtomicU64,
    pub probes_failed: AtomicU64,
}

impl HaState {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            peer_up: AtomicBool::new(false),
            failover_active: AtomicBool::new(false),
            failovers_total: AtomicU64::new(0),
            probes_failed: AtomicU64::new(0),
        }
    }

    pub fn new_enabled() -> Self {
        Self {
            enabled: true,
            peer_up: AtomicBool::new(true),
            failover_active: AtomicBool::new(false),
            failovers_total: AtomicU64::new(0),
            probes_failed: AtomicU64::new(0),
        }
    }
}

pub fn spawn(cfg: HaConfig, state: Arc<HaState>) {
    println!(
        "[velox-ha] starting Multi-AZ failover monitor | peer={} peer_rtb={} my_eni={} region={} interval={}ms threshold={}",
        cfg.peer, cfg.peer_rtb, cfg.my_eni_id, cfg.region, cfg.interval_ms, cfg.threshold
    );

    thread::spawn(move || {
        // On boot/replacement, reclaim our own AZ route table if configured
        if let Some(ref my_rtb) = cfg.my_rtb {
            match replace_route(&cfg, my_rtb, &cfg.my_eni_id) {
                Ok(_) => println!("[velox-ha] reclaimed own route table {} -> {}", my_rtb, cfg.my_eni_id),
                Err(e) => eprintln!("[velox-ha] WARN: reclaim own route table {} failed: {}", my_rtb, e),
            }
        }

        let mut consecutive_failures: u32 = 0;
        let mut consecutive_ok: u32 = 0;

        loop {
            thread::sleep(Duration::from_millis(cfg.interval_ms.max(200)));

            if probe_peer(&cfg.peer) {
                consecutive_failures = 0;
                consecutive_ok = consecutive_ok.saturating_add(1);
                state.peer_up.store(true, Ordering::Relaxed);

                if state.failover_active.load(Ordering::Relaxed) && consecutive_ok >= cfg.threshold {
                    println!("[velox-ha] peer {} recovered cleanly (peer may now reclaim {})", cfg.peer, cfg.peer_rtb);
                    state.failover_active.store(false, Ordering::Relaxed);
                }
            } else {
                consecutive_ok = 0;
                consecutive_failures = consecutive_failures.saturating_add(1);
                state.probes_failed.fetch_add(1, Ordering::Relaxed);

                if consecutive_failures >= cfg.threshold {
                    state.peer_up.store(false, Ordering::Relaxed);
                    if !state.failover_active.load(Ordering::Relaxed) {
                        println!(
                            "[velox-ha] PEER {} DOWN ({} missed probes) -> executing EC2 ReplaceRoute({} -> {})",
                            cfg.peer, consecutive_failures, cfg.peer_rtb, cfg.my_eni_id
                        );
                        match replace_route(&cfg, &cfg.peer_rtb, &cfg.my_eni_id) {
                            Ok(()) => {
                                state.failover_active.store(true, Ordering::Relaxed);
                                state.failovers_total.fetch_add(1, Ordering::Relaxed);
                                println!(
                                    "[velox-ha] FAILOVER COMPLETE: {} now routed via {}",
                                    cfg.peer_rtb, cfg.my_eni_id
                                );
                            }
                            Err(e) => {
                                eprintln!("[velox-ha] ERROR: ReplaceRoute failed: {}", e);
                            }
                        }
                    }
                }
            }
        }
    });
}

fn probe_peer(peer: &str) -> bool {
    let Ok(mut addrs) = peer.to_socket_addrs() else {
        return false;
    };
    let Some(addr) = addrs.next() else {
        return false;
    };
    let timeout = Duration::from_millis(500);
    let Ok(mut s) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let req = format!(
        "GET /healthz HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        peer
    );
    if s.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    match s.read(&mut buf) {
        Ok(n) if n > 12 => {
            let head = String::from_utf8_lossy(&buf[..n]);
            head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
        }
        _ => false,
    }
}

fn fetch_imds_iam_creds() -> Option<AwsCreds> {
    let tok = imdsv2_token()?;
    let role_list = imdsv2_get(&tok, "/latest/meta-data/iam/security-credentials/")?;
    let role = role_list.lines().next()?.trim();
    if role.is_empty() {
        return None;
    }
    let json = imdsv2_get(
        &tok,
        &format!("/latest/meta-data/iam/security-credentials/{}", role),
    )?;
    Some(AwsCreds {
        access_key: extract_json_str(&json, "AccessKeyId")?,
        secret_key: extract_json_str(&json, "SecretAccessKey")?,
        session_token: extract_json_str(&json, "Token"),
    })
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = json.find(&pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let after = after.strip_prefix('"')?;
    let end = after.find('"')?;
    Some(after[..end].to_string())
}

fn sha256_hex(data: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, data);
    hex_lower(d.as_ref())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data).as_ref().to_vec()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Convert UNIX epoch seconds into `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` UTC strings (Howard Hinnant algorithm).
fn utc_sigv4_timestamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let h = sod / 3600;
    let m = (sod % 3600) / 60;
    let s = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    if mo <= 2 {
        y += 1;
    }

    let date_stamp = format!("{:04}{:02}{:02}", y, mo, d);
    let amz_date = format!("{}T{:02}{:02}{:02}Z", date_stamp, h, m, s);
    (date_stamp, amz_date)
}

/// Sign and execute an AWS EC2 `ReplaceRoute` Query API call using AWS Signature Version 4.
pub fn replace_route(cfg: &HaConfig, route_table_id: &str, eni_id: &str) -> Result<(), String> {
    let creds = cfg
        .static_creds
        .clone()
        .or_else(fetch_imds_iam_creds)
        .ok_or_else(|| "no AWS IAM credentials available via IMDSv2 or static config".to_string())?;

    let endpoint = cfg
        .ec2_endpoint
        .clone()
        .unwrap_or_else(|| format!("https://ec2.{}.amazonaws.com", cfg.region));

    let (use_tls, host_port) = if let Some(rest) = endpoint.strip_prefix("https://") {
        (true, rest.trim_end_matches('/'))
    } else if let Some(rest) = endpoint.strip_prefix("http://") {
        (false, rest.trim_end_matches('/'))
    } else {
        (true, endpoint.trim_end_matches('/'))
    };

    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(if use_tls { 443 } else { 80 })),
        None => (host_port, if use_tls { 443 } else { 80 }),
    };

    let body = format!(
        "Action=ReplaceRoute&DestinationCidrBlock=0.0.0.0%2F0&NetworkInterfaceId={}&RouteTableId={}&Version=2016-11-15",
        eni_id, route_table_id
    );

    let (date_stamp, amz_date) = utc_sigv4_timestamps();
    let payload_hash = sha256_hex(body.as_bytes());
    let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
        host.to_string()
    } else {
        format!("{}:{}", host, port)
    };

    let (canonical_headers, signed_headers) = match &creds.session_token {
        Some(tok) => (
            format!(
                "content-type:application/x-www-form-urlencoded\nhost:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\nx-amz-security-token:{}\n",
                host_header, payload_hash, amz_date, tok
            ),
            "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        ),
        None => (
            format!(
                "content-type:application/x-www-form-urlencoded\nhost:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
                host_header, payload_hash, amz_date
            ),
            "content-type;host;x-amz-content-sha256;x-amz-date",
        ),
    };

    let canonical_request = format!(
        "POST\n/\n\n{}\n{}\n{}",
        canonical_headers, signed_headers, payload_hash
    );
    let credential_scope = format!("{}/{}/ec2/aws4_request", date_stamp, cfg.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", creds.secret_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, cfg.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"ec2");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        creds.access_key, credential_scope, signed_headers, signature
    );

    let mut req = format!(
        "POST / HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\
         X-Amz-Date: {}\r\n\
         X-Amz-Content-Sha256: {}\r\n\
         Authorization: {}\r\n",
        host_header,
        body.len(),
        amz_date,
        payload_hash,
        auth_header
    );
    if let Some(ref tok) = creds.session_token {
        req.push_str(&format!("X-Amz-Security-Token: {}\r\n", tok));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(&body);

    let addr: SocketAddr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS/resolve {}:{} failed: {}", host, port, e))?
        .next()
        .ok_or_else(|| format!("no address for {}:{}", host, port))?;

    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("connect {} failed: {}", addr, e))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));

    let resp = if use_tls {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|e| format!("invalid TLS host {}: {}", host, e))?;
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|e| format!("TLS init failed: {}", e))?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(req.as_bytes())
            .map_err(|e| format!("TLS write failed: {}", e))?;
        let mut out = String::new();
        let _ = tls.read_to_string(&mut out);
        out
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes())
            .map_err(|e| format!("HTTP write failed: {}", e))?;
        let mut out = String::new();
        let _ = tcp.read_to_string(&mut out);
        out
    };

    let status_line = resp.lines().next().unwrap_or("");
    if status_line.contains(" 200 ") {
        Ok(())
    } else {
        Err(format!("EC2 API returned `{}`", status_line))
    }
}
