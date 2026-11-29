#![no_std]

pub const MAX_DOMAIN_LEN: usize = 64;

pub const RULE_PASS: u32 = 0;
pub const RULE_DROP: u32 = 1;
pub const RULE_ALLOW: u32 = 2;

pub const NAT_FLAG_NONE: u16 = 0;
pub const NAT_FLAG_VERIFIED: u16 = 1 << 0;
pub const NAT_FLAG_BLOCKED: u16 = 1 << 1;

pub const NAT_MODE_OFF: u32 = 0;
/// Single-NIC AWS Nitro ENI hairpin NAT (XDP_TX out the same interface).
pub const NAT_MODE_HAIRPIN: u32 = 1;
/// Dual-NIC gateway NAT (LAN eth1 <-> WAN eth0 via XDP_REDIRECT / DevMap).
pub const NAT_MODE_DUAL_NIC: u32 = 2;

/// Per-CPU XDP telemetry counters shared between kernel eBPF and Rust PID 1.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct XdpStats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub ipv4_packets: u64,
    pub tcp_packets: u64,
    pub udp_packets: u64,
    pub icmp_packets: u64,
    pub passed_packets: u64,
    pub dropped_packets: u64,
    pub nat_outbound: u64,
    pub nat_inbound: u64,
    pub nat_errors: u64,
    pub sni_allowed: u64,
    pub sni_blocked: u64,
    pub dns_allowed: u64,
    pub dns_blocked: u64,
}

impl XdpStats {
    pub fn add_assign(&mut self, other: &Self) {
        self.rx_packets = self.rx_packets.wrapping_add(other.rx_packets);
        self.rx_bytes = self.rx_bytes.wrapping_add(other.rx_bytes);
        self.ipv4_packets = self.ipv4_packets.wrapping_add(other.ipv4_packets);
        self.tcp_packets = self.tcp_packets.wrapping_add(other.tcp_packets);
        self.udp_packets = self.udp_packets.wrapping_add(other.udp_packets);
        self.icmp_packets = self.icmp_packets.wrapping_add(other.icmp_packets);
        self.passed_packets = self.passed_packets.wrapping_add(other.passed_packets);
        self.dropped_packets = self.dropped_packets.wrapping_add(other.dropped_packets);
        self.nat_outbound = self.nat_outbound.wrapping_add(other.nat_outbound);
        self.nat_inbound = self.nat_inbound.wrapping_add(other.nat_inbound);
        self.nat_errors = self.nat_errors.wrapping_add(other.nat_errors);
        self.sni_allowed = self.sni_allowed.wrapping_add(other.sni_allowed);
        self.sni_blocked = self.sni_blocked.wrapping_add(other.sni_blocked);
        self.dns_allowed = self.dns_allowed.wrapping_add(other.dns_allowed);
        self.dns_blocked = self.dns_blocked.wrapping_add(other.dns_blocked);
    }
}

/// Global runtime configuration pushed from PID 1 into the XDP data plane.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct DataplaneConfig {
    /// 1 = active firewall enforcement, 0 = observe-only
    pub enforce: u32,
    /// 1 = default-deny egress TLS SNI & DNS unless domain is in ALLOW_DOMAINS
    pub default_deny_domains: u32,
    /// NAT_MODE_OFF (0), NAT_MODE_HAIRPIN (1), NAT_MODE_DUAL_NIC (2)
    pub nat_mode: u32,
    /// WAN interface index (used as key in TX_PORTS DevMap)
    pub wan_ifindex: u32,
    /// LAN interface index (used as key in TX_PORTS DevMap; equals wan_ifindex in HAIRPIN mode)
    pub lan_ifindex: u32,
    /// WAN IPv4 address in network byte order (SNAT external IP)
    pub wan_ipv4_be: u32,
    /// LAN IPv4 address in network byte order (gateway IP on LAN interface)
    pub lan_ipv4_be: u32,
    /// Private LAN subnet base in network byte order (e.g., 10.10.0.0)
    pub lan_subnet_be: u32,
    /// Private LAN subnet mask in network byte order (e.g., 255.255.255.0)
    pub lan_mask_be: u32,
    /// WAN interface MAC address (source MAC for egress packets)
    pub wan_mac: [u8; 6],
    /// Next-hop upstream router MAC on WAN (dest MAC for egress packets)
    pub wan_gw_mac: [u8; 6],
    /// LAN interface MAC address (source MAC for returning packets to LAN clients)
    pub lan_mac: [u8; 6],
    /// Maximum TCP SYN MSS permitted (0 = disabled; e.g. 3360 on AWS ENA MTU 3400 or 1460 on MTU 1500)
    pub max_tcp_mss: u16,
}

/// Conntrack 5-tuple key (network byte order) for XDP NAT fast-path.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct NatKey {
    pub src_ip_be: u32,
    pub dst_ip_be: u32,
    pub src_port_be: u16,
    pub dst_port_be: u16,
    pub proto: u8,
    pub _pad: [u8; 3],
}

/// Conntrack translation entry for XDP NAT fast-path.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct NatVal {
    pub mapped_ip_be: u32,
    pub mapped_port_be: u16,
    pub flags: u16,
    /// Remembered client L2 MAC (used to build Ethernet header on return DNAT traffic)
    pub peer_mac: [u8; 6],
    pub _pad: [u8; 2],
    pub last_seen_ns: u64,
}

/// 128-bit collision-free key computed right-to-left over lowercase domain bytes.
/// Right-to-left hashing allows O(1) exact + arbitrary wildcard (`*.example.com`)
/// suffix lookups in a single bounded pass inside the eBPF verifier.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DomainKey {
    pub hash1: u64,
    pub hash2: u64,
    pub len: u32,
    /// 0 = exact domain ("api.openai.com"), 1 = wildcard suffix ("github.com" matches "*.github.com")
    pub is_wildcard: u32,
}

pub const HASH1_BASIS: u64 = 0xcbf29ce484222325;
pub const HASH1_PRIME: u64 = 0x00000100000001b3;
pub const HASH2_BASIS: u64 = 0x84222325cbf29ce4;
pub const HASH2_PRIME: u64 = 0x00000100000001b5;

#[inline(always)]
pub const fn ascii_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

#[inline(always)]
pub const fn hash_step(h1: u64, h2: u64, b: u8) -> (u64, u64) {
    let lb = ascii_lower(b) as u64;
    let nh1 = (h1 ^ lb).wrapping_mul(HASH1_PRIME);
    let nh2 = (h2 ^ lb.wrapping_add(0x9e)).wrapping_mul(HASH2_PRIME);
    (nh1, nh2)
}

impl DomainKey {
    /// Compute right-to-left domain hash key from a normalized byte slice (without leading `*.`).
    pub fn from_domain_bytes(mut bytes: &[u8], is_wildcard: bool) -> Self {
        while let Some(&b'.') = bytes.last() {
            bytes = &bytes[..bytes.len() - 1];
        }
        let mut h1 = HASH1_BASIS;
        let mut h2 = HASH2_BASIS;
        let mut i = bytes.len();
        while i > 0 {
            i -= 1;
            let (nh1, nh2) = hash_step(h1, h2, bytes[i]);
            h1 = nh1;
            h2 = nh2;
        }
        Self {
            hash1: h1,
            hash2: h2,
            len: bytes.len() as u32,
            is_wildcard: if is_wildcard { 1 } else { 0 },
        }
    }

    /// Parse a user rule such as `"api.openai.com"` or `"*.github.com"`.
    pub fn from_rule(rule: &str) -> Self {
        let trimmed = rule.trim().as_bytes();
        if trimmed.len() > 2 && trimmed[0] == b'*' && trimmed[1] == b'.' {
            Self::from_domain_bytes(&trimmed[2..], true)
        } else {
            Self::from_domain_bytes(trimmed, false)
        }
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for XdpStats {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for DataplaneConfig {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for NatKey {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for NatVal {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for DomainKey {}
