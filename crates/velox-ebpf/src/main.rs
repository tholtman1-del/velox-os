#![no_std]
#![no_main]

use core::mem;

use aya_ebpf::{
    bindings::xdp_action,
    helpers::{
        bpf_ktime_get_ns,
        generated::{bpf_get_smp_processor_id, bpf_xdp_load_bytes, bpf_xdp_store_bytes},
    },
    macros::{map, xdp},
    maps::{Array, DevMap, HashMap, LruHashMap, PerCpuArray},
    programs::XdpContext,
};
use velox_common::{
    DataplaneConfig, DomainKey, NatKey, NatVal, XdpStats, HASH1_BASIS,
    HASH2_BASIS, MAX_DOMAIN_LEN, NAT_FLAG_BLOCKED, NAT_MODE_DUAL_NIC, NAT_MODE_HAIRPIN,
    NAT_MODE_OFF, RULE_ALLOW, RULE_DROP,
};

const ETH_P_IP: u16 = 0x0800;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const TX_PORT_WAN: u32 = 0;
const TX_PORT_LAN: u32 = 1;

const MAX_PKT_SCAN_OFF: usize = 1500;
const EPHEMERAL_BASE: u16 = 32768;
const EPHEMERAL_SPAN: u32 = 28000;

#[repr(C, packed)]
struct EthHdr {
    h_dest: [u8; 6],
    h_source: [u8; 6],
    h_proto: u16,
}

#[repr(C, packed)]
struct Ipv4Hdr {
    ver_ihl: u8,
    tos: u8,
    tot_len: u16,
    id: u16,
    frag_off: u16,
    ttl: u8,
    proto: u8,
    check: u16,
    saddr: u32,
    daddr: u32,
}

#[repr(C, packed)]
struct TcpHdr {
    source: u16,
    dest: u16,
    seq: u32,
    ack_seq: u32,
    doff_res: u8,
    flags: u8,
    window: u16,
    check: u16,
    urg_ptr: u16,
}

#[repr(C, packed)]
struct UdpHdr {
    source: u16,
    dest: u16,
    len: u16,
    check: u16,
}

#[repr(C, packed)]
struct IcmpHdr {
    icmp_type: u8,
    code: u8,
    checksum: u16,
    id: u16,
    sequence: u16,
}

#[map]
static STATS: PerCpuArray<XdpStats> = PerCpuArray::with_max_entries(1, 0);

#[map]
static CONFIG: Array<DataplaneConfig> = Array::with_max_entries(1, 0);

/// Index 0 = WAN ifindex, Index 1 = LAN ifindex (used for zero-copy XDP_REDIRECT).
#[map]
static TX_PORTS: DevMap = DevMap::with_max_entries(4, 0);

/// Network-byte-order IPv4 -> RULE_DROP fast-path blocklist.
#[map]
static BLOCKLIST_IPV4: HashMap<u32, u32> = HashMap::with_max_entries(4096, 0);

/// Allowed egress domains (exact + wildcard suffix keys -> RULE_ALLOW).
#[map]
static ALLOW_DOMAINS: HashMap<DomainKey, u32> = HashMap::with_max_entries(4096, 0);

/// Explicitly denied egress domains (exact + wildcard suffix keys -> RULE_DROP).
#[map]
static DENY_DOMAINS: HashMap<DomainKey, u32> = HashMap::with_max_entries(4096, 0);

/// Stateful outbound NAT conntrack table: (client_ip, dst_ip, client_port, dst_port, proto) -> mapped WAN port.
#[map]
static NAT_OUTBOUND: LruHashMap<NatKey, NatVal> = LruHashMap::with_max_entries(131072, 0);

/// Stateful inbound return NAT table: (dst_ip, wan_ip, dst_port, mapped_port, proto) -> original client ip/port/mac.
#[map]
static NAT_INBOUND: LruHashMap<NatKey, NatVal> = LruHashMap::with_max_entries(131072, 0);

/// Per-CPU ephemeral NAT port sequence counter.
#[map]
static PORT_SEQ: PerCpuArray<u32> = PerCpuArray::with_max_entries(1, 0);

/// Zero-stack per-CPU 64-byte domain extraction scratchpad.
#[map]
static DOMAIN_SCRATCH: PerCpuArray<[u8; MAX_DOMAIN_LEN]> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    if offset > MAX_PKT_SCAN_OFF {
        return Err(());
    }
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

#[inline(always)]
fn ptr_at_mut<T>(ctx: &XdpContext, offset: usize) -> Result<*mut T, ()> {
    if offset > MAX_PKT_SCAN_OFF {
        return Err(());
    }
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *mut T)
}

#[inline(always)]
fn read_u8(ctx: &XdpContext, offset: usize) -> Result<u8, ()> {
    if offset > MAX_PKT_SCAN_OFF {
        return Err(());
    }
    let mut val: u8 = 0;
    let rc = unsafe {
        bpf_xdp_load_bytes(
            ctx.ctx,
            offset as u32,
            (&mut val as *mut u8).cast(),
            1,
        )
    };
    if rc < 0 {
        return Err(());
    }
    Ok(val)
}

#[inline(always)]
fn read_be16(ctx: &XdpContext, offset: usize) -> Result<u16, ()> {
    if offset > MAX_PKT_SCAN_OFF {
        return Err(());
    }
    let mut val = [0u8; 2];
    let rc = unsafe {
        bpf_xdp_load_bytes(
            ctx.ctx,
            offset as u32,
            val.as_mut_ptr().cast(),
            2,
        )
    };
    if rc < 0 {
        return Err(());
    }
    Ok(u16::from_be_bytes(val))
}

/// RFC 1624 incremental one's-complement checksum update for a 16-bit big-endian word.
#[inline(always)]
fn csum_update_u16(check_be: u16, old_be: u16, new_be: u16) -> u16 {
    let check = u16::from_be(check_be);
    let old = u16::from_be(old_be);
    let new = u16::from_be(new_be);
    let mut sum = (!check as u32) + (!old as u32) + (new as u32);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    (!(sum as u16)).to_be()
}

/// RFC 1624 incremental checksum update for a 32-bit IPv4 address (network byte order).
#[inline(always)]
fn csum_update_u32(check_be: u16, old_be: u32, new_be: u32) -> u16 {
    let old_h = (old_be & 0xffff) as u16;
    let old_l = (old_be >> 16) as u16;
    let new_h = (new_be & 0xffff) as u16;
    let new_l = (new_be >> 16) as u16;
    let c = csum_update_u16(check_be, old_h, new_h);
    csum_update_u16(c, old_l, new_l)
}

#[inline(always)]
fn is_mac_zero(mac: &[u8; 6]) -> bool {
    (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0
}

/// Branchless ASCII uppercase -> lowercase conversion (exact for all 256 byte values).
#[inline(always)]
fn ascii_lower_branchless(b: u8) -> u8 {
    let bi = b as i32;
    let ge_a = !((bi - (b'A' as i32)) >> 31);
    let le_z = !(((b'Z' as i32) - bi) >> 31);
    b | (((ge_a & le_z) & 0x20) as u8)
}

/// Evaluate exact + wildcard (`*.example.com`) domain policy over `buf[start..end]` in one
/// single right-to-left pass with a branchless inner loop.
#[inline(never)]
fn evaluate_domain(
    buf: &[u8; MAX_DOMAIN_LEN],
    start: usize,
    end: usize,
    default_deny: bool,
) -> bool {
    let start = start.min(MAX_DOMAIN_LEN);
    let mut end = end.min(MAX_DOMAIN_LEN);
    if end > start && buf[(end - 1) & (MAX_DOMAIN_LEN - 1)] == b'.' {
        end -= 1;
    }
    if end <= start {
        return !default_deny;
    }
    let len = end - start;

    let mut h1 = HASH1_BASIS;
    let mut h2 = HASH2_BASIS;
    let mut cur_len: u32 = 0;

    // Slots 0..=2 store up to 3 wildcard suffix keys; slot 3 is an overwritten dummy sink.
    let mut cands = [DomainKey::default(); 4];
    let mut w_count: usize = 0;

    for step in 0..MAX_DOMAIN_LEN {
        if step >= len {
            break;
        }
        let idx = (end - 1 - step) & (MAX_DOMAIN_LEN - 1);
        let b = ascii_lower_branchless(buf[idx]);

        // Branchless: save wildcard suffix if b == '.' && cur_len > 0 && w_count < 3
        let is_dot = (((b ^ b'.') as i32 - 1) >> 31) & 1;
        let has_len = ((0i32 - (cur_len as i32)) >> 31) & 1;
        let has_slot = (((w_count as i32) - 3) >> 31) & 1;
        let save = (is_dot & has_len & has_slot) as usize;

        let slot = (save * (w_count & 3) + (1 - save) * 3) & 3;
        cands[slot] = DomainKey {
            hash1: h1,
            hash2: h2,
            len: cur_len,
            is_wildcard: 1,
        };
        w_count += save;

        let lb = b as u64;
        h1 = (h1 ^ lb).wrapping_mul(velox_common::HASH1_PRIME);
        h2 = (h2 ^ lb.wrapping_add(0x9e)).wrapping_mul(velox_common::HASH2_PRIME);
        cur_len += 1;
    }

    let exact = DomainKey {
        hash1: h1,
        hash2: h2,
        len: cur_len,
        is_wildcard: 0,
    };

    // Deny takes precedence over allow across exact + up to 3 wildcard suffixes
    if unsafe { DENY_DOMAINS.get(&exact) }
        .map(|&v| v == RULE_DROP)
        .unwrap_or(false)
    {
        return false;
    }
    if w_count >= 1
        && unsafe { DENY_DOMAINS.get(&cands[0]) }
            .map(|&v| v == RULE_DROP)
            .unwrap_or(false)
    {
        return false;
    }
    if w_count >= 2
        && unsafe { DENY_DOMAINS.get(&cands[1]) }
            .map(|&v| v == RULE_DROP)
            .unwrap_or(false)
    {
        return false;
    }
    if w_count >= 3
        && unsafe { DENY_DOMAINS.get(&cands[2]) }
            .map(|&v| v == RULE_DROP)
            .unwrap_or(false)
    {
        return false;
    }

    // Allow check across exact + wildcard suffixes
    if unsafe { ALLOW_DOMAINS.get(&exact) }
        .map(|&v| v == RULE_ALLOW)
        .unwrap_or(false)
    {
        return true;
    }
    if w_count >= 1
        && unsafe { ALLOW_DOMAINS.get(&cands[0]) }
            .map(|&v| v == RULE_ALLOW)
            .unwrap_or(false)
    {
        return true;
    }
    if w_count >= 2
        && unsafe { ALLOW_DOMAINS.get(&cands[1]) }
            .map(|&v| v == RULE_ALLOW)
            .unwrap_or(false)
    {
        return true;
    }
    if w_count >= 3
        && unsafe { ALLOW_DOMAINS.get(&cands[2]) }
            .map(|&v| v == RULE_ALLOW)
            .unwrap_or(false)
    {
        return true;
    }

    !default_deny
}

/// Extract DNS QNAME (UDP port 53) in-place inside `buf` using ONE bulk read + 6 label hops.
/// Converts `[3]api[6]github[3]com[0]` in-place so `buf[1..end]` equals `"api.github.com"`.
/// Returns `end` (> 1) if valid DNS query found, or `0` otherwise.
#[inline(never)]
fn extract_dns_qname(ctx: &XdpContext, payload_off: usize, buf: &mut [u8; MAX_DOMAIN_LEN]) -> usize {
    let Ok(flags) = read_be16(ctx, payload_off + 2) else {
        return 0;
    };
    if (flags & 0x8000) != 0 {
        return 0;
    }
    let Ok(qdcount) = read_be16(ctx, payload_off + 4) else {
        return 0;
    };
    if qdcount == 0 {
        return 0;
    }

    let qname_off = payload_off + 12;
    if qname_off > MAX_PKT_SCAN_OFF {
        return 0;
    }
    let pkt_len = ctx.data_end().saturating_sub(ctx.data());
    let avail = pkt_len.saturating_sub(qname_off).min(MAX_DOMAIN_LEN);
    let read_len = core::hint::black_box(avail as u32);
    if read_len < 2 || read_len > MAX_DOMAIN_LEN as u32 {
        return 0;
    }

    let rc = unsafe {
        bpf_xdp_load_bytes(
            ctx.ctx,
            qname_off as u32,
            buf.as_mut_ptr().cast(),
            read_len,
        )
    };
    if rc < 0 {
        return 0;
    }

    let limit = read_len as usize;
    let first_len = buf[0] as usize;
    if first_len == 0 || (first_len & 0xc0) != 0 {
        return 0;
    }
    let mut pos = 1 + first_len;

    for _ in 0..6 {
        if pos >= limit || pos >= MAX_DOMAIN_LEN {
            return 0;
        }
        let next_len = buf[pos & (MAX_DOMAIN_LEN - 1)] as usize;
        if next_len == 0 {
            return pos;
        }
        if (next_len & 0xc0) != 0 {
            return 0;
        }
        buf[pos & (MAX_DOMAIN_LEN - 1)] = b'.';
        pos += 1 + next_len;
    }
    0
}

/// Extract TLS ClientHello SNI hostname into `buf`. Returns domain length > 0 if ClientHello SNI found.
#[inline(never)]
fn extract_tls_sni(ctx: &XdpContext, payload_off: usize, buf: &mut [u8; MAX_DOMAIN_LEN]) -> usize {
    let Ok(rec_type) = read_u8(ctx, payload_off) else {
        return 0;
    };
    let Ok(ver_maj) = read_u8(ctx, payload_off + 1) else {
        return 0;
    };
    let Ok(hs_type) = read_u8(ctx, payload_off + 5) else {
        return 0;
    };
    if rec_type != 0x16 || ver_maj != 0x03 || hs_type != 0x01 {
        return 0;
    }

    let mut pos = payload_off + 43;

    let Ok(sid_len) = read_u8(ctx, pos) else {
        return 0;
    };
    pos += 1 + (sid_len as usize);

    let Ok(cs_len) = read_be16(ctx, pos) else {
        return 0;
    };
    pos += 2 + (cs_len as usize);

    let Ok(comp_len) = read_u8(ctx, pos) else {
        return 0;
    };
    pos += 1 + (comp_len as usize);

    let Ok(ext_total_len) = read_be16(ctx, pos) else {
        return 0;
    };
    pos += 2;
    let ext_end = pos + (ext_total_len as usize);

    for _ in 0..16 {
        if pos + 4 > ext_end || pos > MAX_PKT_SCAN_OFF {
            return 0;
        }
        let Ok(ext_type) = read_be16(ctx, pos) else {
            return 0;
        };
        let Ok(ext_len) = read_be16(ctx, pos + 2) else {
            return 0;
        };
        pos += 4;

        if ext_type == 0x0000 {
            let Ok(name_type) = read_u8(ctx, pos + 2) else {
                return 0;
            };
            if name_type != 0x00 {
                return 0;
            }
            let Ok(name_len) = read_be16(ctx, pos + 3) else {
                return 0;
            };
            let copy_len = (name_len as u32).min(MAX_DOMAIN_LEN as u32);
            // Optimization barrier keeps the [1, 64] bounds check after `be16` for the eBPF verifier.
            let read_len = core::hint::black_box(copy_len);
            if read_len < 1 || read_len > MAX_DOMAIN_LEN as u32 {
                return 0;
            }
            let name_start = pos + 5;
            if name_start > MAX_PKT_SCAN_OFF {
                return 0;
            }
            let rc = unsafe {
                bpf_xdp_load_bytes(
                    ctx.ctx,
                    name_start as u32,
                    buf.as_mut_ptr().cast(),
                    read_len,
                )
            };
            if rc < 0 {
                return 0;
            }
            return read_len as usize;
        }

        pos += ext_len as usize;
    }

    0
}

/// Lock-free per-CPU ephemeral port allocator partitioned cleanly across up to 64 CPUs
/// so concurrent multi-queue XDP cores never collide on NAT source ports.
#[inline(always)]
fn alloc_ephemeral_port() -> u16 {
    let seq = match PORT_SEQ.get_ptr_mut(0) {
        Some(ptr) => unsafe {
            let v = (*ptr).wrapping_add(1);
            *ptr = v;
            v
        },
        None => 1,
    };
    let cpu = (unsafe { bpf_get_smp_processor_id() }) & 0x3f;
    let slot = (seq % (EPHEMERAL_SPAN / 64)) * 64 + cpu;
    let port = EPHEMERAL_BASE + (slot as u16);
    port.to_be()
}

/// Clamp TCP SYN/SYN-ACK MSS option to `max_mss` in-place with exact RFC 1624 incremental
/// checksum update. Prevents jumbo-frame (MTU 9001) VPC peers from blackholing across
/// MTU 3400/1500 XDP gateways.
#[inline(never)]
fn clamp_tcp_mss(ctx: &XdpContext, l4_off: usize, opt_end: usize, max_mss: u16) {
    if max_mss < 536 || opt_end <= l4_off + 20 || opt_end > l4_off + 60 {
        return;
    }
    let flags = match ptr_at::<TcpHdr>(ctx, l4_off) {
        Ok(ptr) => unsafe { (*ptr).flags },
        Err(()) => return,
    };
    // Only inspect SYN packets (0x02) — zero overhead on data path
    if (flags & 0x02) == 0 {
        return;
    }

    let mut pos = l4_off + 20;
    for _ in 0..8 {
        if pos >= opt_end || pos > MAX_PKT_SCAN_OFF {
            break;
        }
        let Ok(kind) = read_u8(ctx, pos) else {
            break;
        };
        if kind == 0 {
            break;
        }
        if kind == 1 {
            pos += 1;
            continue;
        }
        if pos + 1 >= opt_end {
            break;
        }
        let Ok(opt_len) = read_u8(ctx, pos + 1) else {
            break;
        };
        if opt_len < 2 || pos + (opt_len as usize) > opt_end {
            break;
        }
        if kind == 2 && opt_len == 4 {
            let mss_off = pos + 2;
            let Ok(old_mss) = read_be16(ctx, mss_off) else {
                break;
            };
            if old_mss > max_mss {
                let old_bytes = old_mss.to_be_bytes();
                let mut new_bytes = max_mss.to_be_bytes();
                let rc = unsafe {
                    bpf_xdp_store_bytes(
                        ctx.ctx,
                        mss_off as u32,
                        new_bytes.as_mut_ptr().cast(),
                        2,
                    )
                };
                if rc == 0 {
                    if let Ok(tcp_ptr) = ptr_at_mut::<TcpHdr>(ctx, l4_off) {
                        let odd = ((mss_off - l4_off) & 1) != 0;
                        let old_word = if odd {
                            u16::from_ne_bytes([old_bytes[1], old_bytes[0]])
                        } else {
                            u16::from_ne_bytes(old_bytes)
                        };
                        let new_word = if odd {
                            u16::from_ne_bytes([new_bytes[1], new_bytes[0]])
                        } else {
                            u16::from_ne_bytes(new_bytes)
                        };
                        unsafe {
                            let tcp_mut = &mut *tcp_ptr;
                            tcp_mut.check = csum_update_u16(tcp_mut.check, old_word, new_word);
                        }
                    }
                }
            }
            break;
        }
        pos += opt_len as usize;
    }
}

#[xdp]
pub fn velox_xdp(ctx: XdpContext) -> u32 {
    match try_velox_xdp(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn try_velox_xdp(ctx: XdpContext) -> Result<u32, ()> {
    let pkt_len = (ctx.data_end().saturating_sub(ctx.data())) as u64;

    let stats = match STATS.get_ptr_mut(0) {
        Some(ptr) => unsafe { &mut *ptr },
        None => return Ok(xdp_action::XDP_PASS),
    };

    stats.rx_packets = stats.rx_packets.wrapping_add(1);
    stats.rx_bytes = stats.rx_bytes.wrapping_add(pkt_len);

    let eth = unsafe { &*ptr_at::<EthHdr>(&ctx, 0)? };
    let eth_proto = u16::from_be(eth.h_proto);
    if eth_proto != ETH_P_IP {
        stats.passed_packets = stats.passed_packets.wrapping_add(1);
        return Ok(xdp_action::XDP_PASS);
    }
    let orig_src_mac = eth.h_source;

    let ip_off = mem::size_of::<EthHdr>();
    let ip = unsafe { &*ptr_at::<Ipv4Hdr>(&ctx, ip_off)? };
    let ihl = ((ip.ver_ihl & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > 60 {
        stats.passed_packets = stats.passed_packets.wrapping_add(1);
        return Ok(xdp_action::XDP_PASS);
    }

    let saddr = ip.saddr;
    let daddr = ip.daddr;
    let proto = ip.proto;
    let ttl = ip.ttl;

    stats.ipv4_packets = stats.ipv4_packets.wrapping_add(1);
    match proto {
        IPPROTO_TCP => stats.tcp_packets = stats.tcp_packets.wrapping_add(1),
        IPPROTO_UDP => stats.udp_packets = stats.udp_packets.wrapping_add(1),
        IPPROTO_ICMP => stats.icmp_packets = stats.icmp_packets.wrapping_add(1),
        _ => {}
    }

    let cfg = match CONFIG.get(0) {
        Some(c) => *c,
        None => DataplaneConfig {
            enforce: 1,
            ..Default::default()
        },
    };

    // 1. Always enforce L3 IPv4 blocklist when active
    if cfg.enforce != 0 {
        let blocked_src = unsafe { BLOCKLIST_IPV4.get(&saddr) }
            .map(|&v| v == RULE_DROP)
            .unwrap_or(false);
        let blocked_dst = unsafe { BLOCKLIST_IPV4.get(&daddr) }
            .map(|&v| v == RULE_DROP)
            .unwrap_or(false);
        if blocked_src || blocked_dst {
            stats.dropped_packets = stats.dropped_packets.wrapping_add(1);
            return Ok(xdp_action::XDP_DROP);
        }
    }

    // 2. If NAT mode is disabled, pass straight to host stack
    if cfg.nat_mode == NAT_MODE_OFF {
        stats.passed_packets = stats.passed_packets.wrapping_add(1);
        return Ok(xdp_action::XDP_PASS);
    }

    // Local packets addressed to LAN gateway IP go to host stack
    if cfg.lan_ipv4_be != 0 && daddr == cfg.lan_ipv4_be {
        stats.passed_packets = stats.passed_packets.wrapping_add(1);
        return Ok(xdp_action::XDP_PASS);
    }

    let l4_off = ip_off + ihl;

    // Extract L4 ports (or ICMP Echo ID)
    let (src_port_be, dst_port_be, payload_off) = match proto {
        IPPROTO_TCP => {
            let tcp = unsafe { &*ptr_at::<TcpHdr>(&ctx, l4_off)? };
            let tcp_hlen = ((tcp.doff_res >> 4) as usize) * 4;
            if tcp_hlen < 20 || tcp_hlen > 60 {
                stats.passed_packets = stats.passed_packets.wrapping_add(1);
                return Ok(xdp_action::XDP_PASS);
            }
            (tcp.source, tcp.dest, l4_off + tcp_hlen)
        }
        IPPROTO_UDP => {
            let udp = unsafe { &*ptr_at::<UdpHdr>(&ctx, l4_off)? };
            (udp.source, udp.dest, l4_off + mem::size_of::<UdpHdr>())
        }
        IPPROTO_ICMP => {
            let icmp = unsafe { &*ptr_at::<IcmpHdr>(&ctx, l4_off)? };
            (icmp.id, icmp.id, l4_off + mem::size_of::<IcmpHdr>())
        }
        _ => {
            stats.passed_packets = stats.passed_packets.wrapping_add(1);
            return Ok(xdp_action::XDP_PASS);
        }
    };

    // 3. Outbound Private LAN -> External Internet (SNAT + Domain Egress Firewall)
    let is_from_lan = (saddr & cfg.lan_mask_be) == cfg.lan_subnet_be;
    let is_to_lan = (daddr & cfg.lan_mask_be) == cfg.lan_subnet_be;

    if is_from_lan && !is_to_lan && daddr != cfg.wan_ipv4_be {
        if ttl <= 1 {
            stats.dropped_packets = stats.dropped_packets.wrapping_add(1);
            return Ok(xdp_action::XDP_DROP);
        }

        let orig_key = NatKey {
            src_ip_be: saddr,
            dst_ip_be: daddr,
            src_port_be,
            dst_port_be,
            proto,
            _pad: [0; 3],
        };

        // 3a. Domain Firewall (DNS UDP:53 + TLS ClientHello SNI)
        if cfg.enforce != 0 {
            let default_deny = cfg.default_deny_domains != 0;
            if proto == IPPROTO_UDP && u16::from_be(dst_port_be) == 53 {
                if let Some(scratch_ptr) = DOMAIN_SCRATCH.get_ptr_mut(0) {
                    let scratch = unsafe { &mut *scratch_ptr };
                    let dend = extract_dns_qname(&ctx, payload_off, scratch);
                    if dend > 1 {
                        if !evaluate_domain(scratch, 1, dend, default_deny) {
                            stats.dns_blocked = stats.dns_blocked.wrapping_add(1);
                            stats.dropped_packets = stats.dropped_packets.wrapping_add(1);
                            return Ok(xdp_action::XDP_DROP);
                        }
                        stats.dns_allowed = stats.dns_allowed.wrapping_add(1);
                    }
                }
            } else if proto == IPPROTO_TCP {
                if let Some(scratch_ptr) = DOMAIN_SCRATCH.get_ptr_mut(0) {
                    let scratch = unsafe { &mut *scratch_ptr };
                    let dlen = extract_tls_sni(&ctx, payload_off, scratch);
                    if dlen > 0 {
                        if !evaluate_domain(scratch, 0, dlen, default_deny) {
                            stats.sni_blocked = stats.sni_blocked.wrapping_add(1);
                            stats.dropped_packets = stats.dropped_packets.wrapping_add(1);
                            // Poison conntrack entry if flow exists so retransmits also drop immediately
                            if let Some(existing) = unsafe { NAT_OUTBOUND.get(&orig_key) } {
                                let mut blocked = *existing;
                                blocked.flags |= NAT_FLAG_BLOCKED;
                                let _ = NAT_OUTBOUND.insert(&orig_key, &blocked, 0);
                            }
                            return Ok(xdp_action::XDP_DROP);
                        }
                        stats.sni_allowed = stats.sni_allowed.wrapping_add(1);
                    }
                }
            }
        }

        // 3b. Conntrack lookup / allocation
        let mapped_port_be = match unsafe { NAT_OUTBOUND.get(&orig_key) } {
            Some(entry) => {
                if (entry.flags & NAT_FLAG_BLOCKED) != 0 {
                    stats.dropped_packets = stats.dropped_packets.wrapping_add(1);
                    return Ok(xdp_action::XDP_DROP);
                }
                entry.mapped_port_be
            }
            None => {
                let new_port_be = alloc_ephemeral_port();
                let now_ns = unsafe { bpf_ktime_get_ns() };
                let out_val = NatVal {
                    mapped_ip_be: cfg.wan_ipv4_be,
                    mapped_port_be: new_port_be,
                    flags: 0,
                    peer_mac: orig_src_mac,
                    _pad: [0; 2],
                    last_seen_ns: now_ns,
                };
                let rev_key = NatKey {
                    src_ip_be: daddr,
                    dst_ip_be: cfg.wan_ipv4_be,
                    src_port_be: if proto == IPPROTO_ICMP {
                        new_port_be
                    } else {
                        dst_port_be
                    },
                    dst_port_be: new_port_be,
                    proto,
                    _pad: [0; 3],
                };
                let in_val = NatVal {
                    mapped_ip_be: saddr,
                    mapped_port_be: src_port_be,
                    flags: 0,
                    peer_mac: orig_src_mac,
                    _pad: [0; 2],
                    last_seen_ns: now_ns,
                };
                if NAT_OUTBOUND.insert(&orig_key, &out_val, 0).is_err()
                    || NAT_INBOUND.insert(&rev_key, &in_val, 0).is_err()
                {
                    stats.nat_errors = stats.nat_errors.wrapping_add(1);
                    return Ok(xdp_action::XDP_DROP);
                }
                new_port_be
            }
        };

        // 3c. Rewrite L3 IPv4 (saddr + TTL) & update IPv4 checksum
        let new_ttl = ttl - 1;
        let old_ttl_proto_be = u16::from_be_bytes([ttl, proto]).to_be();
        let new_ttl_proto_be = u16::from_be_bytes([new_ttl, proto]).to_be();
        {
            let ip_mut = unsafe { &mut *ptr_at_mut::<Ipv4Hdr>(&ctx, ip_off)? };
            let mut csum = ip_mut.check;
            csum = csum_update_u32(csum, saddr, cfg.wan_ipv4_be);
            csum = csum_update_u16(csum, old_ttl_proto_be, new_ttl_proto_be);
            ip_mut.saddr = cfg.wan_ipv4_be;
            ip_mut.ttl = new_ttl;
            ip_mut.check = csum;
        }

        // 3d. Rewrite L4 port & update L4 checksum incrementally
        match proto {
            IPPROTO_TCP => {
                {
                    let tcp_mut = unsafe { &mut *ptr_at_mut::<TcpHdr>(&ctx, l4_off)? };
                    let mut csum = tcp_mut.check;
                    csum = csum_update_u32(csum, saddr, cfg.wan_ipv4_be);
                    csum = csum_update_u16(csum, src_port_be, mapped_port_be);
                    tcp_mut.source = mapped_port_be;
                    tcp_mut.check = csum;
                }
                if cfg.max_tcp_mss >= 536 {
                    clamp_tcp_mss(&ctx, l4_off, payload_off, cfg.max_tcp_mss);
                }
            }
            IPPROTO_UDP => {
                let udp_mut = unsafe { &mut *ptr_at_mut::<UdpHdr>(&ctx, l4_off)? };
                udp_mut.source = mapped_port_be;
                if udp_mut.check != 0 {
                    let mut csum = udp_mut.check;
                    csum = csum_update_u32(csum, saddr, cfg.wan_ipv4_be);
                    csum = csum_update_u16(csum, src_port_be, mapped_port_be);
                    udp_mut.check = if csum == 0 { 0xffff } else { csum };
                }
            }
            IPPROTO_ICMP => {
                let icmp_mut = unsafe { &mut *ptr_at_mut::<IcmpHdr>(&ctx, l4_off)? };
                let csum = csum_update_u16(icmp_mut.checksum, src_port_be, mapped_port_be);
                icmp_mut.id = mapped_port_be;
                icmp_mut.checksum = csum;
            }
            _ => {}
        }

        // 3e. Rewrite L2 Ethernet header for WAN egress
        {
            let eth_mut = unsafe { &mut *ptr_at_mut::<EthHdr>(&ctx, 0)? };
            eth_mut.h_source = cfg.wan_mac;
            eth_mut.h_dest = if is_mac_zero(&cfg.wan_gw_mac) {
                orig_src_mac
            } else {
                cfg.wan_gw_mac
            };
        }

        stats.nat_outbound = stats.nat_outbound.wrapping_add(1);
        return if cfg.nat_mode == NAT_MODE_HAIRPIN {
            Ok(xdp_action::XDP_TX)
        } else if cfg.nat_mode == NAT_MODE_DUAL_NIC {
            Ok(TX_PORTS.redirect(TX_PORT_WAN, 0).unwrap_or_else(|_| {
                stats.nat_errors = stats.nat_errors.wrapping_add(1);
                xdp_action::XDP_DROP
            }))
        } else {
            Ok(xdp_action::XDP_PASS)
        };
    }

    // 4. Inbound Return Internet -> Private LAN (DNAT)
    if daddr == cfg.wan_ipv4_be {
        let in_key = NatKey {
            src_ip_be: saddr,
            dst_ip_be: daddr,
            src_port_be,
            dst_port_be,
            proto,
            _pad: [0; 3],
        };

        if let Some(entry) = unsafe { NAT_INBOUND.get(&in_key) } {
            if ttl <= 1 {
                stats.dropped_packets = stats.dropped_packets.wrapping_add(1);
                return Ok(xdp_action::XDP_DROP);
            }

            let client_ip_be = entry.mapped_ip_be;
            let client_port_be = entry.mapped_port_be;
            let client_mac = entry.peer_mac;

            // Rewrite L3 IPv4 (daddr + TTL)
            let new_ttl = ttl - 1;
            let old_ttl_proto_be = u16::from_be_bytes([ttl, proto]).to_be();
            let new_ttl_proto_be = u16::from_be_bytes([new_ttl, proto]).to_be();
            {
                let ip_mut = unsafe { &mut *ptr_at_mut::<Ipv4Hdr>(&ctx, ip_off)? };
                let mut csum = ip_mut.check;
                csum = csum_update_u32(csum, daddr, client_ip_be);
                csum = csum_update_u16(csum, old_ttl_proto_be, new_ttl_proto_be);
                ip_mut.daddr = client_ip_be;
                ip_mut.ttl = new_ttl;
                ip_mut.check = csum;
            }

            // Rewrite L4 port & checksum
            match proto {
                IPPROTO_TCP => {
                    {
                        let tcp_mut = unsafe { &mut *ptr_at_mut::<TcpHdr>(&ctx, l4_off)? };
                        let mut csum = tcp_mut.check;
                        csum = csum_update_u32(csum, daddr, client_ip_be);
                        csum = csum_update_u16(csum, dst_port_be, client_port_be);
                        tcp_mut.dest = client_port_be;
                        tcp_mut.check = csum;
                    }
                    if cfg.max_tcp_mss >= 536 {
                        clamp_tcp_mss(&ctx, l4_off, payload_off, cfg.max_tcp_mss);
                    }
                }
                IPPROTO_UDP => {
                    let udp_mut = unsafe { &mut *ptr_at_mut::<UdpHdr>(&ctx, l4_off)? };
                    udp_mut.dest = client_port_be;
                    if udp_mut.check != 0 {
                        let mut csum = udp_mut.check;
                        csum = csum_update_u32(csum, daddr, client_ip_be);
                        csum = csum_update_u16(csum, dst_port_be, client_port_be);
                        udp_mut.check = if csum == 0 { 0xffff } else { csum };
                    }
                }
                IPPROTO_ICMP => {
                    let icmp_mut = unsafe { &mut *ptr_at_mut::<IcmpHdr>(&ctx, l4_off)? };
                    let csum = csum_update_u16(icmp_mut.checksum, dst_port_be, client_port_be);
                    icmp_mut.id = client_port_be;
                    icmp_mut.checksum = csum;
                }
                _ => {}
            }

            // Rewrite L2 Ethernet header for LAN client delivery
            {
                let eth_mut = unsafe { &mut *ptr_at_mut::<EthHdr>(&ctx, 0)? };
                eth_mut.h_source = if cfg.nat_mode == NAT_MODE_HAIRPIN {
                    cfg.wan_mac
                } else {
                    cfg.lan_mac
                };
                eth_mut.h_dest = client_mac;
            }

            stats.nat_inbound = stats.nat_inbound.wrapping_add(1);
            return if cfg.nat_mode == NAT_MODE_HAIRPIN {
                Ok(xdp_action::XDP_TX)
            } else if cfg.nat_mode == NAT_MODE_DUAL_NIC {
                Ok(TX_PORTS.redirect(TX_PORT_LAN, 0).unwrap_or_else(|_| {
                    stats.nat_errors = stats.nat_errors.wrapping_add(1);
                    xdp_action::XDP_DROP
                }))
            } else {
                Ok(xdp_action::XDP_PASS)
            };
        }
    }

    stats.passed_packets = stats.passed_packets.wrapping_add(1);
    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
