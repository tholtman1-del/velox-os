use std::fs::File;
use std::io::{self, Read};
use std::mem;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::net;

// Netlink constants
const NETLINK_ROUTE: libc::c_int = 0;
const NETLINK_GENERIC: libc::c_int = 16;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP: u16 = 0x0300;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const NLA_F_NESTED: u16 = 0x8000;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

// Linux UAPI <linux/wireguard.h>
const WG_GENL_VERSION: u8 = 1;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;

const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_ALLOWEDIPS: u16 = 9;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

#[derive(Debug, Clone)]
pub struct WgPeerConfig {
    pub public_key: [u8; 32],
    pub endpoint: Option<SocketAddrV4>,
    pub allowed_ip: (Ipv4Addr, u8),
    pub keepalive_secs: u16,
}

#[derive(Debug, Clone)]
pub struct WgConfig {
    pub iface: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub listen_port: u16,
    pub private_key: Option<[u8; 32]>,
    pub peers: Vec<WgPeerConfig>,
}

#[derive(Debug, Clone)]
pub struct WgStatus {
    pub iface: String,
    pub ip: Ipv4Addr,
    pub listen_port: u16,
    pub peers: usize,
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn push_nla(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let total_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&total_len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    for _ in 0..pad {
        buf.push(0);
    }
}

fn push_nla_nested<F: FnOnce(&mut Vec<u8>)>(buf: &mut Vec<u8>, attr_type: u16, build: F) {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
    build(buf);
    let len = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
}

fn open_netlink(protocol: libc::c_int) -> io::Result<libc::c_int> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let rc = unsafe {
        libc::bind(
            fd,
            (&sa as *const libc::sockaddr_nl).cast(),
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(fd)
}

fn nl_send_and_recv(fd: libc::c_int, msg: &[u8]) -> io::Result<Vec<u8>> {
    let mut sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            fd,
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&sa as *const libc::sockaddr_nl).cast(),
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut resp = vec![0u8; 8192];
    let n = unsafe { libc::recv(fd, resp.as_mut_ptr().cast(), resp.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    resp.truncate(n as usize);
    Ok(resp)
}

fn check_nl_ack(resp: &[u8], allow_eexist: bool) -> io::Result<()> {
    if resp.len() < 20 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short netlink response"));
    }
    let nlmsg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    if nlmsg_type == NLMSG_ERROR {
        let err = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
        if err == 0 || (allow_eexist && -err == libc::EEXIST) {
            return Ok(());
        }
        return Err(io::Error::from_raw_os_error(-err));
    }
    Ok(())
}

fn create_wg_link(iface: &str) -> io::Result<()> {
    let fd = open_netlink(NETLINK_ROUTE)?;
    let mut msg = Vec::with_capacity(128);
    // nlmsghdr (16 bytes)
    msg.extend_from_slice(&0u32.to_ne_bytes()); // len (patched below)
    msg.extend_from_slice(&RTM_NEWLINK.to_ne_bytes());
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL).to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
    msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
    // ifinfomsg (16 bytes zeroed)
    msg.extend_from_slice(&[0u8; 16]);

    let mut ifname_z = iface.as_bytes().to_vec();
    ifname_z.push(0);
    push_nla(&mut msg, IFLA_IFNAME, &ifname_z);
    push_nla_nested(&mut msg, IFLA_LINKINFO, |b| {
        push_nla(b, IFLA_INFO_KIND, b"wireguard\0");
    });

    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());

    let res = nl_send_and_recv(fd, &msg).and_then(|r| check_nl_ack(&r, true));
    unsafe { libc::close(fd) };
    res
}

fn resolve_wg_genl_family_id(fd: libc::c_int) -> io::Result<u16> {
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&GENL_ID_CTRL.to_ne_bytes());
    msg.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    msg.extend_from_slice(&2u32.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    // genlmsghdr (cmd=CTRL_CMD_GETFAMILY, version=1, reserved=0)
    msg.extend_from_slice(&[CTRL_CMD_GETFAMILY, 1, 0, 0]);
    push_nla(&mut msg, CTRL_ATTR_FAMILY_NAME, b"wireguard\0");

    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());

    let resp = nl_send_and_recv(fd, &msg)?;
    let nlmsg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    if nlmsg_type == NLMSG_ERROR {
        check_nl_ack(&resp, false)?;
    }

    // Parse NLA attributes starting at byte 20 (16 nlmsghdr + 4 genlmsghdr)
    let mut off = 20usize;
    while off + 4 <= resp.len() {
        let alen = u16::from_ne_bytes([resp[off], resp[off + 1]]) as usize;
        let atype = u16::from_ne_bytes([resp[off + 2], resp[off + 3]]) & 0x3fff;
        if alen < 4 || off + alen > resp.len() {
            break;
        }
        if atype == CTRL_ATTR_FAMILY_ID && alen >= 6 {
            return Ok(u16::from_ne_bytes([resp[off + 4], resp[off + 5]]));
        }
        off += align4(alen);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "wireguard genetlink family not found (kernel CONFIG_WIREGUARD enabled?)",
    ))
}

fn generate_ephemeral_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut key);
    }
    // RFC 7748 Curve25519 private key clamping
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    key
}

pub fn decode_base64_key(s: &str) -> Option<[u8; 32]> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = s.trim().as_bytes();
    if bytes.len() < 43 || bytes.len() > 44 {
        return None;
    }
    let mut out = Vec::with_capacity(33);
    let mut i = 0;
    while i < bytes.len() {
        let c0 = val(bytes[i])? as u32;
        let c1 = val(*bytes.get(i + 1)?)? as u32;
        let c2 = bytes.get(i + 2).copied().unwrap_or(b'=');
        let c3 = bytes.get(i + 3).copied().unwrap_or(b'=');
        let v2 = if c2 == b'=' { 0 } else { val(c2)? as u32 };
        let v3 = if c3 == b'=' { 0 } else { val(c3)? as u32 };
        let triple = (c0 << 18) | (c1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xff) as u8);
        if c2 != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if c3 != b'=' {
            out.push((triple & 0xff) as u8);
        }
        i += 4;
    }
    if out.len() != 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    Some(key)
}

fn query_wg_listen_port(fd: libc::c_int, fam_id: u16, iface: &str) -> Option<u16> {
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&fam_id.to_ne_bytes());
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    msg.extend_from_slice(&4u32.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&[WG_CMD_GET_DEVICE, WG_GENL_VERSION, 0, 0]);
    let mut ifname_z = iface.as_bytes().to_vec();
    ifname_z.push(0);
    push_nla(&mut msg, WGDEVICE_A_IFNAME, &ifname_z);
    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());

    let resp = nl_send_and_recv(fd, &msg).ok()?;
    let mut msg_off = 0usize;
    while msg_off + 20 <= resp.len() {
        let mlen = u32::from_ne_bytes([
            resp[msg_off],
            resp[msg_off + 1],
            resp[msg_off + 2],
            resp[msg_off + 3],
        ]) as usize;
        let mtype = u16::from_ne_bytes([resp[msg_off + 4], resp[msg_off + 5]]);
        if mlen < 16 || msg_off + mlen > resp.len() || mtype == NLMSG_DONE {
            break;
        }
        let mut off = msg_off + 20;
        let end = msg_off + mlen;
        while off + 4 <= end {
            let alen = u16::from_ne_bytes([resp[off], resp[off + 1]]) as usize;
            let atype = u16::from_ne_bytes([resp[off + 2], resp[off + 3]]) & 0x3fff;
            if alen < 4 || off + alen > end {
                break;
            }
            if atype == WGDEVICE_A_LISTEN_PORT && alen >= 6 {
                return Some(u16::from_ne_bytes([resp[off + 4], resp[off + 5]]));
            }
            off += align4(alen);
        }
        msg_off += align4(mlen);
    }
    None
}

/// Create and configure a native Linux kernel WireGuard device via Netlink (zero external binaries).
pub fn setup_wireguard(cfg: &WgConfig) -> io::Result<WgStatus> {
    create_wg_link(&cfg.iface)?;
    net::configure_ipv4(&cfg.iface, cfg.ip, cfg.prefix)?;

    let fd = open_netlink(NETLINK_GENERIC)?;
    let res = (|| -> io::Result<WgStatus> {
        let fam_id = resolve_wg_genl_family_id(fd)?;
        let priv_key = cfg.private_key.unwrap_or_else(generate_ephemeral_key);

        let mut msg = Vec::with_capacity(256);
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&fam_id.to_ne_bytes());
        msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        msg.extend_from_slice(&3u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&[WG_CMD_SET_DEVICE, WG_GENL_VERSION, 0, 0]);

        let mut ifname_z = cfg.iface.as_bytes().to_vec();
        ifname_z.push(0);
        push_nla(&mut msg, WGDEVICE_A_IFNAME, &ifname_z);
        push_nla(&mut msg, WGDEVICE_A_PRIVATE_KEY, &priv_key);
        push_nla(&mut msg, WGDEVICE_A_LISTEN_PORT, &cfg.listen_port.to_ne_bytes());

        if !cfg.peers.is_empty() {
            push_nla_nested(&mut msg, WGDEVICE_A_PEERS, |peers_buf| {
                for (idx, peer) in cfg.peers.iter().enumerate() {
                    push_nla_nested(peers_buf, idx as u16, |pbuf| {
                        push_nla(pbuf, WGPEER_A_PUBLIC_KEY, &peer.public_key);
                        if let Some(ep) = peer.endpoint {
                            let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
                            sa.sin_family = libc::AF_INET as libc::sa_family_t;
                            sa.sin_port = ep.port().to_be();
                            sa.sin_addr = libc::in_addr {
                                s_addr: u32::from_ne_bytes(ep.ip().octets()),
                            };
                            let sa_bytes: [u8; mem::size_of::<libc::sockaddr_in>()] =
                                unsafe { mem::transmute(sa) };
                            push_nla(pbuf, WGPEER_A_ENDPOINT, &sa_bytes);
                        }
                        if peer.keepalive_secs > 0 {
                            push_nla(
                                pbuf,
                                WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                                &peer.keepalive_secs.to_ne_bytes(),
                            );
                        }
                        push_nla_nested(pbuf, WGPEER_A_ALLOWEDIPS, |aips| {
                            push_nla_nested(aips, 0, |aip| {
                                push_nla(
                                    aip,
                                    WGALLOWEDIP_A_FAMILY,
                                    &(libc::AF_INET as u16).to_ne_bytes(),
                                );
                                push_nla(aip, WGALLOWEDIP_A_IPADDR, &peer.allowed_ip.0.octets());
                                push_nla(aip, WGALLOWEDIP_A_CIDR_MASK, &[peer.allowed_ip.1]);
                            });
                        });
                    });
                }
            });
        }

        let total_len = msg.len() as u32;
        msg[0..4].copy_from_slice(&total_len.to_ne_bytes());

        let resp = nl_send_and_recv(fd, &msg)?;
        check_nl_ack(&resp, false)?;

        let active_port = query_wg_listen_port(fd, fam_id, &cfg.iface).unwrap_or(cfg.listen_port);
        Ok(WgStatus {
            iface: cfg.iface.clone(),
            ip: cfg.ip,
            listen_port: active_port,
            peers: cfg.peers.len(),
        })
    })();

    unsafe { libc::close(fd) };
    res
}
