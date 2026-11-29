use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::Duration;

use velox_common::{NAT_MODE_DUAL_NIC, NAT_MODE_HAIRPIN, NAT_MODE_OFF};

use crate::ha::{AwsCreds, HaConfig};
use crate::net::parse_mac;
use crate::wg::{decode_base64_key, WgConfig, WgPeerConfig};

#[derive(Debug, Clone)]
pub struct VeloxConfig {
    pub iface: Option<String>,
    pub use_dhcp: bool,
    pub ipv4: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub wan_gw_mac: [u8; 6],

    pub lan_iface: Option<String>,
    pub lan_ip: Option<(Ipv4Addr, u8)>,
    pub lan_cidr: Option<(Ipv4Addr, u8)>,

    pub mgmt_iface: Option<String>,
    pub mgmt_ip: Option<(Ipv4Addr, u8)>,
    pub mgmt_gw: Option<Ipv4Addr>,

    pub nat_mode: u32,
    pub default_deny_domains: bool,
    pub api_port: u16,
    pub api_token: Option<String>,
    pub blocklist: Vec<Ipv4Addr>,
    pub allow_domains: Vec<String>,
    pub deny_domains: Vec<String>,

    pub wg_iface: String,
    pub wg_ip: Option<(Ipv4Addr, u8)>,
    pub wg_port: u16,
    pub wg_private_key: Option<[u8; 32]>,
    pub wg_peers: Vec<WgPeerConfig>,

    pub ha_peer: Option<String>,
    pub ha_peer_rtb: Option<String>,
    pub ha_my_rtb: Option<String>,
    pub ha_region: Option<String>,
    pub ha_eni_id: Option<String>,
    pub ha_interval_ms: u64,
    pub ha_threshold: u32,
    pub ha_ec2_endpoint: Option<String>,
    pub ha_static_creds: Option<AwsCreds>,

    pub use_imds: bool,
    pub imds_diag: String,
    pub test_mode: bool,
}

impl Default for VeloxConfig {
    fn default() -> Self {
        Self {
            iface: None,
            use_dhcp: false,
            ipv4: Ipv4Addr::new(10, 0, 2, 15),
            prefix: 24,
            gateway: Some(Ipv4Addr::new(10, 0, 2, 2)),
            wan_gw_mac: [0; 6],

            lan_iface: None,
            lan_ip: None,
            lan_cidr: None,

            mgmt_iface: None,
            mgmt_ip: None,
            mgmt_gw: None,

            nat_mode: NAT_MODE_OFF,
            default_deny_domains: false,
            api_port: 9090,
            api_token: None,
            blocklist: Vec::new(),
            allow_domains: Vec::new(),
            deny_domains: Vec::new(),

            wg_iface: "wg0".to_string(),
            wg_ip: None,
            wg_port: 51820,
            wg_private_key: None,
            wg_peers: Vec::new(),

            ha_peer: None,
            ha_peer_rtb: None,
            ha_my_rtb: None,
            ha_region: None,
            ha_eni_id: None,
            ha_interval_ms: 1000,
            ha_threshold: 3,
            ha_ec2_endpoint: None,
            ha_static_creds: None,

            use_imds: false,
            imds_diag: "disabled".to_string(),
            test_mode: false,
        }
    }
}

pub fn parse_cidr(val: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_s, pfx_s) = val.split_once('/')?;
    let ip = ip_s.parse::<Ipv4Addr>().ok()?;
    let pfx = pfx_s.parse::<u8>().ok()?;
    Some((ip, pfx))
}

impl VeloxConfig {
    pub fn load_cmdline() -> Self {
        let mut cfg = Self::default();
        if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
            for token in cmdline.split_whitespace() {
                if let Some((k, v)) = token.split_once('=') {
                    cfg.apply_kv(k, v);
                }
            }
        }
        if cfg.lan_iface.is_some() && cfg.nat_mode == NAT_MODE_OFF {
            cfg.nat_mode = NAT_MODE_DUAL_NIC;
        }
        cfg
    }

    /// Fetch AWS IMDSv2 VPC CIDR, region, ENI ID, and declarative EC2 user-data.
    pub fn apply_aws_imds(&mut self, wan_mac_str: &str) {
        if !self.use_imds {
            self.imds_diag = "disabled".to_string();
            return;
        }
        let token = match imdsv2_token_diag() {
            Ok(t) => t,
            Err(e) => {
                eprintln!("[velox-imds] WARN: IMDSv2 token failed: {}", e);
                self.imds_diag = format!("tok_err:{}", e);
                return;
            }
        };

        let mut parts = Vec::new();

        if self.lan_cidr.is_none() {
            let path = format!(
                "/latest/meta-data/network/interfaces/macs/{}/vpc-ipv4-cidr-block",
                wan_mac_str
            );
            if let Some(vpc_cidr) = imdsv2_get(&token, &path) {
                if let Some(parsed) = parse_cidr(vpc_cidr.trim()) {
                    println!(
                        "[velox-imds] auto-discovered AWS VPC CIDR: {}/{}",
                        parsed.0, parsed.1
                    );
                    self.lan_cidr = Some(parsed);
                    parts.push(format!("cidr={}/{}", parsed.0, parsed.1));
                }
            }
        }

        if self.ha_region.is_none() {
            if let Some(reg) = imdsv2_get(&token, "/latest/meta-data/placement/region") {
                let reg = reg.trim().to_string();
                if !reg.is_empty() {
                    self.ha_region = Some(reg);
                }
            }
        }

        if self.ha_eni_id.is_none() {
            let path = format!(
                "/latest/meta-data/network/interfaces/macs/{}/interface-id",
                wan_mac_str
            );
            if let Some(eni) = imdsv2_get(&token, &path) {
                let eni = eni.trim().to_string();
                if !eni.is_empty() {
                    self.ha_eni_id = Some(eni);
                }
            }
        }

        if let Some(userdata) = imdsv2_get(&token, "/latest/user-data") {
            println!(
                "[velox-imds] loaded {} bytes from AWS IMDSv2 user-data",
                userdata.len()
            );
            parts.push(format!("ud={}B", userdata.len()));
            for line in userdata.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once(':').or_else(|| trimmed.split_once('=')) {
                    self.apply_kv(k.trim(), v.trim());
                }
            }
        } else {
            parts.push("ud=none".to_string());
        }

        self.imds_diag = if parts.is_empty() {
            "ok".to_string()
        } else {
            format!("ok:{}", parts.join(","))
        };
    }

    pub fn wireguard_config(&self) -> Option<WgConfig> {
        let (ip, prefix) = self.wg_ip?;
        Some(WgConfig {
            iface: self.wg_iface.clone(),
            ip,
            prefix,
            listen_port: self.wg_port,
            private_key: self.wg_private_key,
            peers: self.wg_peers.clone(),
        })
    }

    pub fn ha_config(&self) -> Option<HaConfig> {
        Some(HaConfig {
            peer: self.ha_peer.clone()?,
            peer_rtb: self.ha_peer_rtb.clone()?,
            my_rtb: self.ha_my_rtb.clone(),
            region: self
                .ha_region
                .clone()
                .unwrap_or_else(|| "us-east-1".to_string()),
            my_eni_id: self.ha_eni_id.clone()?,
            interval_ms: self.ha_interval_ms,
            threshold: self.ha_threshold,
            ec2_endpoint: self.ha_ec2_endpoint.clone(),
            static_creds: self.ha_static_creds.clone(),
        })
    }

    fn apply_kv(&mut self, key: &str, val: &str) {
        match key {
            "velox.dhcp" | "dhcp" => {
                self.use_dhcp = val == "1" || val.eq_ignore_ascii_case("true");
            }
            "velox.iface" | "velox.wan_iface" | "iface" | "wan_iface" => {
                if !val.is_empty() {
                    self.iface = Some(val.to_string());
                }
            }
            "velox.ip" | "velox.wan_ip" | "ip" | "wan_ip" => {
                if let Some((ip, pfx)) = parse_cidr(val) {
                    self.ipv4 = ip;
                    self.prefix = pfx;
                } else if let Ok(ip) = val.parse::<Ipv4Addr>() {
                    self.ipv4 = ip;
                }
            }
            "velox.gw" | "velox.wan_gw" | "gw" | "gateway" => {
                if val == "none" {
                    self.gateway = None;
                } else if let Ok(gw) = val.parse::<Ipv4Addr>() {
                    self.gateway = Some(gw);
                }
            }
            "velox.wan_gw_mac" | "wan_gw_mac" => {
                if let Some(mac) = parse_mac(val) {
                    self.wan_gw_mac = mac;
                }
            }
            "velox.lan_iface" | "lan_iface" => {
                if !val.is_empty() {
                    self.lan_iface = Some(val.to_string());
                }
            }
            "velox.lan_ip" | "lan_ip" => {
                if let Some(cidr) = parse_cidr(val) {
                    self.lan_ip = Some(cidr);
                }
            }
            "velox.lan_cidr" | "lan_cidr" => {
                if let Some(cidr) = parse_cidr(val) {
                    self.lan_cidr = Some(cidr);
                }
            }
            "velox.mgmt_iface" | "mgmt_iface" => {
                if !val.is_empty() {
                    self.mgmt_iface = Some(val.to_string());
                }
            }
            "velox.mgmt_ip" | "mgmt_ip" => {
                if let Some(cidr) = parse_cidr(val) {
                    self.mgmt_ip = Some(cidr);
                }
            }
            "velox.mgmt_gw" | "mgmt_gw" => {
                if val == "none" {
                    self.mgmt_gw = None;
                } else if let Ok(gw) = val.parse::<Ipv4Addr>() {
                    self.mgmt_gw = Some(gw);
                }
            }
            "velox.nat_mode" | "nat_mode" => match val.to_ascii_lowercase().as_str() {
                "hairpin" | "aws" => self.nat_mode = NAT_MODE_HAIRPIN,
                "dual" | "dual_nic" => self.nat_mode = NAT_MODE_DUAL_NIC,
                "off" | "none" => self.nat_mode = NAT_MODE_OFF,
                _ => {}
            },
            "velox.default_deny" | "velox.default_deny_domains" | "default_deny_domains" => {
                self.default_deny_domains = val == "1" || val.eq_ignore_ascii_case("true");
            }
            "velox.api_port" | "api_port" => {
                if let Ok(p) = val.parse::<u16>() {
                    self.api_port = p;
                }
            }
            "velox.api_token" | "api_token" => {
                if !val.is_empty() {
                    self.api_token = Some(val.to_string());
                }
            }
            "velox.block" | "block" => {
                for item in val.split(',') {
                    if let Ok(ip) = item.trim().parse::<Ipv4Addr>() {
                        self.blocklist.push(ip);
                    }
                }
            }
            "velox.allow_domains" | "allow_domains" => {
                for item in val.split(',') {
                    let s = item.trim();
                    if !s.is_empty() {
                        self.allow_domains.push(s.to_string());
                    }
                }
            }
            "velox.deny_domains" | "deny_domains" => {
                for item in val.split(',') {
                    let s = item.trim();
                    if !s.is_empty() {
                        self.deny_domains.push(s.to_string());
                    }
                }
            }
            "velox.wg_iface" | "wg_iface" => {
                if !val.is_empty() {
                    self.wg_iface = val.to_string();
                }
            }
            "velox.wg_ip" | "wg_ip" => {
                if let Some(cidr) = parse_cidr(val) {
                    self.wg_ip = Some(cidr);
                }
            }
            "velox.wg_port" | "wg_port" => {
                if let Ok(p) = val.parse::<u16>() {
                    self.wg_port = p;
                }
            }
            "velox.wg_private_key" | "wg_private_key" => {
                if let Some(k) = decode_base64_key(val) {
                    self.wg_private_key = Some(k);
                }
            }
            "velox.wg_peer" | "wg_peer" => {
                let parts: Vec<&str> = val.split('@').collect();
                if parts.len() >= 2 {
                    if let (Some(pk), Some(cidr)) =
                        (decode_base64_key(parts[0]), parse_cidr(parts[1]))
                    {
                        let ep = parts.get(2).and_then(|s| s.parse::<SocketAddrV4>().ok());
                        self.wg_peers.push(WgPeerConfig {
                            public_key: pk,
                            endpoint: ep,
                            allowed_ip: cidr,
                            keepalive_secs: 25,
                        });
                    }
                }
            }
            "velox.ha_peer" | "ha_peer" => {
                if !val.is_empty() {
                    self.ha_peer = Some(val.to_string());
                }
            }
            "velox.ha_peer_rtb" | "ha_peer_rtb" => {
                if !val.is_empty() {
                    self.ha_peer_rtb = Some(val.to_string());
                }
            }
            "velox.ha_my_rtb" | "ha_my_rtb" => {
                if !val.is_empty() {
                    self.ha_my_rtb = Some(val.to_string());
                }
            }
            "velox.ha_region" | "ha_region" => {
                if !val.is_empty() {
                    self.ha_region = Some(val.to_string());
                }
            }
            "velox.ha_eni_id" | "ha_eni_id" => {
                if !val.is_empty() {
                    self.ha_eni_id = Some(val.to_string());
                }
            }
            "velox.ha_interval_ms" | "ha_interval_ms" => {
                if let Ok(v) = val.parse::<u64>() {
                    self.ha_interval_ms = v;
                }
            }
            "velox.ha_threshold" | "ha_threshold" => {
                if let Ok(v) = val.parse::<u32>() {
                    self.ha_threshold = v;
                }
            }
            "velox.ha_ec2_endpoint" | "ha_ec2_endpoint" => {
                if !val.is_empty() {
                    self.ha_ec2_endpoint = Some(val.to_string());
                }
            }
            "velox.ha_creds" | "ha_creds" => {
                let parts: Vec<&str> = val.split(':').collect();
                if parts.len() >= 2 {
                    self.ha_static_creds = Some(AwsCreds {
                        access_key: parts[0].to_string(),
                        secret_key: parts[1].to_string(),
                        session_token: parts.get(2).map(|s| s.to_string()),
                    });
                }
            }
            "velox.imds" | "imds" => {
                self.use_imds = val == "1" || val.eq_ignore_ascii_case("true");
            }
            "velox.test_mode" | "test_mode" => {
                self.test_mode = val == "1" || val.eq_ignore_ascii_case("true");
            }
            _ => {}
        }
    }
}

pub fn imdsv2_token() -> Option<String> {
    imdsv2_token_diag().ok()
}

pub fn imdsv2_token_diag() -> Result<String, String> {
    let addr = SocketAddr::from(([169, 254, 169, 254], 80));
    let timeout = Duration::from_millis(800);
    let mut last_err = "unknown".to_string();
    let mut timeout_hits = 0u32;
    // Velox OS boots in ~180ms — faster than AWS Nitro binds its IMDSv2 socket on a brand-new
    // VPC/ENI (~1-3s), which returns ECONNREFUSED until ready. Retry up to ~10s on ECONNREFUSED
    // while failing fast on TimedOut (non-AWS / local QEMU).
    for attempt in 0..40 {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(mut s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                let req = b"PUT /latest/api/token HTTP/1.1\r\nHost: 169.254.169.254\r\nX-aws-ec2-metadata-token-ttl-seconds: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                match s.write_all(req) {
                    Ok(()) => {
                        let mut resp = String::new();
                        match s.read_to_string(&mut resp) {
                            Ok(_) | Err(_) if !resp.is_empty() => {
                                let first = resp.lines().next().unwrap_or("").trim();
                                if first.contains(" 200") {
                                    if let Some(tok) = http_body(&resp).map(|b| b.trim().to_string()) {
                                        if !tok.is_empty() {
                                            return Ok(tok);
                                        }
                                    }
                                    last_err = format!("empty_body({})", first);
                                } else {
                                    last_err = format!("http({})", first);
                                }
                            }
                            Ok(_) => last_err = "eof_empty".to_string(),
                            Err(e) => last_err = format!("read({})", e),
                        }
                    }
                    Err(e) => last_err = format!("write({})", e),
                }
            }
            Err(e) => {
                let kind = e.kind();
                last_err = format!("conn({})", e);
                if kind == std::io::ErrorKind::TimedOut {
                    timeout_hits += 1;
                    if timeout_hits >= 2 {
                        break;
                    }
                }
            }
        }
        if attempt < 39 {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    Err(last_err)
}

pub fn imdsv2_get(token: &str, path: &str) -> Option<String> {
    let addr = SocketAddr::from(([169, 254, 169, 254], 80));
    let timeout = Duration::from_millis(500);
    let mut s = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: 169.254.169.254\r\nX-aws-ec2-metadata-token: {}\r\nConnection: close\r\n\r\n",
        path, token
    );
    s.write_all(req.as_bytes()).ok()?;
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    if !resp.starts_with("HTTP/1.1 200") && !resp.starts_with("HTTP/1.0 200") {
        return None;
    }
    http_body(&resp).map(|b| b.to_string())
}

fn http_body(resp: &str) -> Option<&str> {
    resp.split_once("\r\n\r\n").map(|(_, b)| b)
}
