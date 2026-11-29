use std::fs;
use std::io;
use std::mem;
use std::net::Ipv4Addr;

pub fn list_hw_interfaces() -> Vec<String> {
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let mut hw_nics = Vec::new();
    let mut fallback = Vec::new();

    for entry in entries.filter_map(|e| e.ok()) {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name == "lo"
            || name.starts_with("dummy")
            || name.starts_with("sit")
            || name.starts_with("gre")
            || name.starts_with("tunl")
            || name.starts_with("ip6")
            || name.starts_with("wg")
        {
            continue;
        }
        if entry.path().join("device").exists() {
            hw_nics.push(name);
        } else {
            fallback.push(name);
        }
    }

    hw_nics.sort();
    fallback.sort();
    hw_nics.extend(fallback);
    hw_nics
}

pub fn detect_primary_interface() -> Option<String> {
    list_hw_interfaces().into_iter().next()
}

pub fn read_ifindex(iface: &str) -> io::Result<u32> {
    let raw = fs::read_to_string(format!("/sys/class/net/{}/ifindex", iface))?;
    raw.trim()
        .parse::<u32>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

pub fn read_mac(iface: &str) -> io::Result<[u8; 6]> {
    let raw = fs::read_to_string(format!("/sys/class/net/{}/address", iface))?;
    parse_mac(&raw).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid mac"))
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    let mask: u32 = if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    };
    Ipv4Addr::from(mask)
}

fn make_sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr {
    let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_port = 0;
    sa.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip.octets()),
    };
    unsafe { mem::transmute(sa) }
}

fn make_ifreq(iface: &str) -> libc::ifreq {
    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    let bytes = iface.as_bytes();
    let max_len = bytes.len().min(libc::IFNAMSIZ - 1);
    for (i, &b) in bytes[..max_len].iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    ifr
}

pub fn bring_link_up(iface: &str) -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let res = (|| -> io::Result<()> {
        let mut ifr = make_ifreq(iface);
        if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        }
        if unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    unsafe { libc::close(fd) };
    res
}

pub fn read_mtu(iface: &str) -> u16 {
    fs::read_to_string(format!("/sys/class/net/{}/mtu", iface))
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(1500)
}

pub fn set_mtu(iface: &str, mtu: u16) -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut ifr = make_ifreq(iface);
    ifr.ifr_ifru.ifru_mtu = mtu as libc::c_int;
    let rc = unsafe { libc::ioctl(fd, libc::SIOCSIFMTU as _, &ifr) };
    let res = if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    unsafe { libc::close(fd) };
    res
}

/// Reserve half of combined RX/TX channels for native XDP TX queues when required by NIC drivers
/// such as AWS ENA (`ena_xdp_legal_queue_count`: `2 * queues <= max_num_io_queues`).
pub fn tune_xdp_channels(iface: &str) -> Option<(u32, u32, u32)> {
    const SIOCETHTOOL: libc::c_ulong = 0x8946;
    const ETHTOOL_GCHANNELS: u32 = 0x0000_003c;
    const ETHTOOL_SCHANNELS: u32 = 0x0000_003d;

    #[repr(C)]
    struct EthtoolChannels {
        cmd: u32,
        max_rx: u32,
        max_tx: u32,
        max_other: u32,
        max_combined: u32,
        rx_count: u32,
        tx_count: u32,
        other_count: u32,
        combined_count: u32,
    }

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return None;
    }

    let result = (|| -> Option<(u32, u32, u32)> {
        let mut ch = EthtoolChannels {
            cmd: ETHTOOL_GCHANNELS,
            max_rx: 0,
            max_tx: 0,
            max_other: 0,
            max_combined: 0,
            rx_count: 0,
            tx_count: 0,
            other_count: 0,
            combined_count: 0,
        };
        let mut ifr = make_ifreq(iface);
        ifr.ifr_ifru.ifru_data = (&mut ch as *mut EthtoolChannels).cast::<libc::c_char>();
        if unsafe { libc::ioctl(fd, SIOCETHTOOL as _, &mut ifr) } < 0 {
            return None;
        }
        if ch.max_combined < 2 || ch.combined_count * 2 <= ch.max_combined {
            return None;
        }
        let old = ch.combined_count;
        let target = (ch.max_combined / 2).max(1);
        ch.cmd = ETHTOOL_SCHANNELS;
        ch.combined_count = target;
        ch.rx_count = 0;
        ch.tx_count = 0;
        let mut ifr_set = make_ifreq(iface);
        ifr_set.ifr_ifru.ifru_data = (&mut ch as *mut EthtoolChannels).cast::<libc::c_char>();
        if unsafe { libc::ioctl(fd, SIOCETHTOOL as _, &mut ifr_set) } < 0 {
            return None;
        }
        Some((old, target, ch.max_combined))
    })();

    unsafe { libc::close(fd) };
    result
}

/// Probe `target` via UDP and read `/proc/net/arp` to resolve next-hop router MAC (e.g. AWS VPC Router).
pub fn resolve_arp_mac(target: Ipv4Addr) -> Option<[u8; 6]> {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        let _ = sock.send_to(b"velox-arp", (target, 9));
    }
    let target_str = target.to_string();
    for _ in 0..8 {
        if let Ok(table) = fs::read_to_string("/proc/net/arp") {
            for line in table.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 && cols[0] == target_str {
                    if let Some(mac) = parse_mac(cols[3]) {
                        if mac != [0; 6] {
                            return Some(mac);
                        }
                    }
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    None
}

pub fn configure_ipv4(iface: &str, ip: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let result = (|| -> io::Result<()> {
        let mut ifr = make_ifreq(iface);
        ifr.ifr_ifru.ifru_addr = make_sockaddr_in(ip);
        if unsafe { libc::ioctl(fd, libc::SIOCSIFADDR as _, &ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut ifr_mask = make_ifreq(iface);
        ifr_mask.ifr_ifru.ifru_netmask = make_sockaddr_in(prefix_to_mask(prefix));
        if unsafe { libc::ioctl(fd, libc::SIOCSIFNETMASK as _, &ifr_mask) } < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut ifr_flags = make_ifreq(iface);
        if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut ifr_flags) } < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            ifr_flags.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        }
        if unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &ifr_flags) } < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    })();

    unsafe {
        libc::close(fd);
    }
    result
}

pub fn add_default_gateway(iface: &str, gw: Ipv4Addr) -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut dev_name: Vec<libc::c_char> = iface
        .as_bytes()
        .iter()
        .map(|&b| b as libc::c_char)
        .collect();
    dev_name.push(0);

    let mut rt: libc::rtentry = unsafe { mem::zeroed() };
    rt.rt_dst = make_sockaddr_in(Ipv4Addr::UNSPECIFIED);
    rt.rt_genmask = make_sockaddr_in(Ipv4Addr::UNSPECIFIED);
    rt.rt_gateway = make_sockaddr_in(gw);
    rt.rt_flags = (libc::RTF_UP | libc::RTF_GATEWAY) as u16;
    rt.rt_dev = dev_name.as_mut_ptr();

    let rc = unsafe { libc::ioctl(fd, libc::SIOCADDRT as _, &rt) };
    let err = if rc < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EEXIST) {
            Ok(())
        } else {
            Err(e)
        }
    } else {
        Ok(())
    };

    unsafe {
        libc::close(fd);
    }
    err
}
