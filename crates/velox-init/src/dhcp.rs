use std::fs::File;
use std::io::{self, Read};
use std::mem;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::net;

const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_MAGIC: [u8; 4] = [99, 130, 83, 99];

const DHCP_MSG_DISCOVER: u8 = 1;
const DHCP_MSG_OFFER: u8 = 2;
const DHCP_MSG_REQUEST: u8 = 3;
const DHCP_MSG_ACK: u8 = 5;

#[derive(Debug, Clone)]
pub struct DhcpLease {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub mtu: Option<u16>,
    pub server_id: Option<Ipv4Addr>,
    pub lease_secs: u32,
}

fn random_xid() -> u32 {
    let mut b = [0u8; 4];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut b).is_ok() {
            return u32::from_be_bytes(b);
        }
    }
    0x5645_4c58 // "VELX"
}

fn mask_to_prefix(mask: Ipv4Addr) -> u8 {
    u32::from(mask).leading_ones() as u8
}

fn open_dhcp_socket(iface: &str) -> io::Result<libc::c_int> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BROADCAST,
            (&one as *const libc::c_int).cast(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        );

        let mut dev = [0u8; libc::IFNAMSIZ];
        let n = iface.len().min(libc::IFNAMSIZ - 1);
        dev[..n].copy_from_slice(&iface.as_bytes()[..n]);
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            dev.as_ptr().cast(),
            (n + 1) as libc::socklen_t,
        );

        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 600_000,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut bind_addr: libc::sockaddr_in = unsafe { mem::zeroed() };
    bind_addr.sin_family = libc::AF_INET as libc::sa_family_t;
    bind_addr.sin_port = DHCP_CLIENT_PORT.to_be();
    bind_addr.sin_addr = libc::in_addr { s_addr: 0 };

    let rc = unsafe {
        libc::bind(
            fd,
            (&bind_addr as *const libc::sockaddr_in).cast(),
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    Ok(fd)
}

fn send_broadcast(fd: libc::c_int, pkt: &[u8]) -> io::Result<()> {
    let mut dst: libc::sockaddr_in = unsafe { mem::zeroed() };
    dst.sin_family = libc::AF_INET as libc::sa_family_t;
    dst.sin_port = DHCP_SERVER_PORT.to_be();
    dst.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes([255, 255, 255, 255]),
    };

    let n = unsafe {
        libc::sendto(
            fd,
            pkt.as_ptr().cast(),
            pkt.len(),
            0,
            (&dst as *const libc::sockaddr_in).cast(),
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn build_dhcp_packet(
    xid: u32,
    mac: [u8; 6],
    msg_type: u8,
    req_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 1; // BOOTREQUEST
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // MAC len
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    // Set BROADCAST flag (0x8000) so AWS DHCP & QEMU SLIRP reply via broadcast to 0.0.0.0:68
    pkt[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC);

    // Option 53: DHCP Message Type
    pkt.extend_from_slice(&[53, 1, msg_type]);

    if let Some(ip) = req_ip {
        pkt.extend_from_slice(&[50, 4]);
        pkt.extend_from_slice(&ip.octets());
    }
    if let Some(sid) = server_id {
        pkt.extend_from_slice(&[54, 4]);
        pkt.extend_from_slice(&sid.octets());
    }

    // Option 55: Parameter Request List (Subnet Mask, Router, DNS, Interface MTU, Lease Time)
    pkt.extend_from_slice(&[55, 5, 1, 3, 6, 26, 51]);
    // Option 255: End
    pkt.push(255);

    while pkt.len() < 300 {
        pkt.push(0);
    }
    pkt
}

struct ParsedReply {
    msg_type: u8,
    yiaddr: Ipv4Addr,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    mtu: Option<u16>,
    server_id: Option<Ipv4Addr>,
    lease_secs: u32,
}

fn parse_dhcp_reply(buf: &[u8], expected_xid: u32) -> Option<ParsedReply> {
    if buf.len() < 244 || buf[0] != 2 {
        return None;
    }
    if u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) != expected_xid {
        return None;
    }
    if buf[236..240] != DHCP_MAGIC {
        return None;
    }

    let yiaddr = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
    let mut msg_type = 0u8;
    let mut prefix = 24u8;
    let mut gateway = None;
    let mut mtu = None;
    let mut server_id = None;
    let mut lease_secs = 3600u32;

    let mut i = 240usize;
    while i < buf.len() {
        let opt = buf[i];
        i += 1;
        if opt == 0 {
            continue;
        }
        if opt == 255 {
            break;
        }
        if i >= buf.len() {
            break;
        }
        let len = buf[i] as usize;
        i += 1;
        if i + len > buf.len() {
            break;
        }
        let data = &buf[i..i + len];
        match opt {
            53 if len >= 1 => msg_type = data[0],
            1 if len >= 4 => {
                prefix = mask_to_prefix(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
            }
            3 if len >= 4 => {
                gateway = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
            }
            26 if len >= 2 => mtu = Some(u16::from_be_bytes([data[0], data[1]])),
            51 if len >= 4 => {
                lease_secs = u32::from_be_bytes([data[0], data[1], data[2], data[3]]).max(120)
            }
            54 if len >= 4 => {
                server_id = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
            }
            _ => {}
        }
        i += len;
    }

    if msg_type == 0 || yiaddr.is_unspecified() {
        return None;
    }
    Some(ParsedReply {
        msg_type,
        yiaddr,
        prefix,
        gateway,
        mtu,
        server_id,
        lease_secs,
    })
}

fn recv_matching(fd: libc::c_int, xid: u32, want_type: u8, timeout: Duration) -> Option<ParsedReply> {
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 1500];
    while Instant::now() < deadline {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n > 0 {
            if let Some(rep) = parse_dhcp_reply(&buf[..n as usize], xid) {
                if rep.msg_type == want_type {
                    return Some(rep);
                }
            }
        }
    }
    None
}

/// Run full RFC 2131 DHCPv4 handshake (DISCOVER -> OFFER -> REQUEST -> ACK) on `iface`.
pub fn acquire_lease(iface: &str) -> io::Result<DhcpLease> {
    net::bring_link_up(iface)?;
    let mac = net::read_mac(iface)?;
    let fd = open_dhcp_socket(iface)?;
    let xid = random_xid();

    let result = (|| -> io::Result<DhcpLease> {
        let discover = build_dhcp_packet(xid, mac, DHCP_MSG_DISCOVER, None, None);
        let mut offer = None;
        for attempt in 1..=5 {
            send_broadcast(fd, &discover)?;
            if let Some(o) = recv_matching(fd, xid, DHCP_MSG_OFFER, Duration::from_millis(800)) {
                offer = Some(o);
                break;
            }
            println!("[velox-dhcp] {} DISCOVER attempt {}/5...", iface, attempt);
        }
        let offer = offer.ok_or_else(|| {
            io::Error::new(io::ErrorKind::TimedOut, "no DHCPOFFER received")
        })?;

        let request = build_dhcp_packet(
            xid,
            mac,
            DHCP_MSG_REQUEST,
            Some(offer.yiaddr),
            offer.server_id,
        );
        let mut ack = None;
        for _ in 0..4 {
            send_broadcast(fd, &request)?;
            if let Some(a) = recv_matching(fd, xid, DHCP_MSG_ACK, Duration::from_millis(800)) {
                ack = Some(a);
                break;
            }
        }
        let ack = ack.unwrap_or(offer);
        Ok(DhcpLease {
            ip: ack.yiaddr,
            prefix: ack.prefix,
            gateway: ack.gateway,
            mtu: ack.mtu,
            server_id: ack.server_id,
            lease_secs: ack.lease_secs,
        })
    })();

    unsafe {
        libc::close(fd);
    }
    result
}

/// Spawn a lightweight RFC 2131 background lease renewal thread (renews at T1 = lease / 2).
pub fn spawn_renewal(iface: String, initial: DhcpLease, renewals: Arc<AtomicU64>) {
    thread::spawn(move || {
        let mut lease = initial;
        loop {
            let sleep_secs = (lease.lease_secs / 2).max(60) as u64;
            thread::sleep(Duration::from_secs(sleep_secs));

            let Ok(mac) = net::read_mac(&iface) else {
                thread::sleep(Duration::from_secs(30));
                continue;
            };
            let Ok(fd) = open_dhcp_socket(&iface) else {
                thread::sleep(Duration::from_secs(30));
                continue;
            };
            let xid = random_xid();
            let req = build_dhcp_packet(xid, mac, DHCP_MSG_REQUEST, Some(lease.ip), lease.server_id);
            let mut renewed = None;
            for _ in 0..4 {
                if send_broadcast(fd, &req).is_ok() {
                    if let Some(ack) = recv_matching(fd, xid, DHCP_MSG_ACK, Duration::from_millis(900)) {
                        renewed = Some(ack);
                        break;
                    }
                }
            }
            unsafe {
                libc::close(fd);
            }

            if let Some(ack) = renewed {
                lease.lease_secs = ack.lease_secs;
                if ack.server_id.is_some() {
                    lease.server_id = ack.server_id;
                }
                let n = renewals.fetch_add(1, Ordering::Relaxed) + 1;
                println!(
                    "[velox-dhcp] renewed {} lease {} (ttl={}s, total_renewals={})",
                    iface, ack.yiaddr, ack.lease_secs, n
                );
            } else {
                eprintln!("[velox-dhcp] WARN: lease renewal on {} missed ACK; retrying in 60s", iface);
                lease.lease_secs = 120;
            }
        }
    });
}
