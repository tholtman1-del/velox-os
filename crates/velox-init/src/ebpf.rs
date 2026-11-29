use std::collections::BTreeSet;
use std::ffi::CString;
use std::net::Ipv4Addr;

use aya::{
    include_bytes_aligned,
    maps::{Array, DevMap, HashMap, PerCpuArray},
    programs::{Xdp, XdpMode},
    Ebpf,
};
use velox_common::{
    DataplaneConfig, DomainKey, XdpStats, NAT_MODE_DUAL_NIC, NAT_MODE_HAIRPIN, RULE_ALLOW,
    RULE_DROP,
};

static VELOX_EBPF_BYTES: &[u8] = include_bytes_aligned!(env!("VELOX_EBPF_EMBED_PATH"));

pub struct Dataplane {
    ebpf: Ebpf,
    pub wan_iface: String,
    pub lan_iface: Option<String>,
    pub xdp_mode: &'static str,
    pub config: DataplaneConfig,
    pub allow_domains: BTreeSet<String>,
    pub deny_domains: BTreeSet<String>,
    pub blocklist_ipv4: BTreeSet<Ipv4Addr>,
}

fn attach_xdp_to(program: &mut Xdp, iface: &str) -> Result<&'static str, String> {
    let c_iface = CString::new(iface).map_err(|e| format!("invalid iface name {iface}: {e}"))?;
    if program.attach(c_iface.as_c_str(), XdpMode::Driver).is_ok() {
        return Ok("DRV_MODE");
    }

    // AWS ENA native XDP constraints (Linux 6.12 ena_xdp.h):
    // 1. `2 * num_io_queues <= max_num_io_queues` (dedicated XDP TX rings)
    // 2. `netdev->mtu <= ENA_XDP_MAX_MTU` (3434 on ARM64 / 3498 on x86_64 vs VPC DHCP 9001)
    let mut tuned = false;
    if let Some((old_q, new_q, max_q)) = crate::net::tune_xdp_channels(iface) {
        println!(
            "[velox-ebpf] tuned {} combined queues {} -> {} (max={}) for native XDP",
            iface, old_q, new_q, max_q
        );
        tuned = true;
    }

    let cur_mtu = crate::net::read_mtu(iface);
    if cur_mtu > 3400 && crate::net::set_mtu(iface, 3400).is_ok() {
        println!(
            "[velox-ebpf] clamped {} MTU {} -> 3400 for native ENA XDP",
            iface, cur_mtu
        );
        tuned = true;
    }

    if tuned && program.attach(c_iface.as_c_str(), XdpMode::Driver).is_ok() {
        return Ok("DRV_MODE");
    }

    if crate::net::read_mtu(iface) > 1500 && crate::net::set_mtu(iface, 1500).is_ok() {
        println!(
            "[velox-ebpf] clamped {} MTU -> 1500 for native XDP retry",
            iface
        );
        if program.attach(c_iface.as_c_str(), XdpMode::Driver).is_ok() {
            return Ok("DRV_MODE");
        }
    }

    match program.attach(c_iface.as_c_str(), XdpMode::Driver) {
        Ok(_) => Ok("DRV_MODE"),
        Err(drv_err) => {
            println!(
                "[velox-ebpf] DRV_MODE attach on {} failed ({}), falling back to SKB_MODE",
                iface, drv_err
            );
            program
                .attach(c_iface.as_c_str(), XdpMode::Skb)
                .map_err(|e| format!("XDP SKB_MODE attach on {iface} failed: {e}"))?;
            Ok("SKB_MODE")
        }
    }
}

impl Dataplane {
    pub fn load_and_attach(
        wan_iface: &str,
        lan_iface: Option<&str>,
        config: DataplaneConfig,
        initial_blocklist: &[Ipv4Addr],
        initial_allow_domains: &[String],
        initial_deny_domains: &[String],
    ) -> Result<Self, String> {
        let mut ebpf =
            Ebpf::load(VELOX_EBPF_BYTES).map_err(|e| format!("Ebpf::load failed: {e}"))?;

        let program: &mut Xdp = ebpf
            .program_mut("velox_xdp")
            .ok_or_else(|| "missing XDP program `velox_xdp`".to_string())?
            .try_into()
            .map_err(|e| format!("program try_into Xdp failed: {e}"))?;

        program
            .load()
            .map_err(|e| format!("XDP program load failed: {e}"))?;

        let xdp_mode = attach_xdp_to(program, wan_iface)?;
        if let Some(lan) = lan_iface {
            if lan != wan_iface {
                let lan_mode = attach_xdp_to(program, lan)?;
                println!(
                    "[velox-ebpf] attached XDP to LAN {} ({})",
                    lan, lan_mode
                );
            }
        }

        // Populate TX_PORTS DevMap for zero-copy XDP_REDIRECT in dual-NIC mode
        if config.nat_mode == NAT_MODE_DUAL_NIC {
            let map = ebpf
                .map_mut("TX_PORTS")
                .ok_or_else(|| "missing TX_PORTS map".to_string())?;
            let mut devmap: DevMap<_> =
                DevMap::try_from(map).map_err(|e| format!("TX_PORTS try_from: {e}"))?;
            devmap
                .set(0, config.wan_ifindex, None, 0)
                .map_err(|e| format!("TX_PORTS set WAN: {e}"))?;
            devmap
                .set(1, config.lan_ifindex, None, 0)
                .map_err(|e| format!("TX_PORTS set LAN: {e}"))?;
        }

        let mut config = config;
        if config.max_tcp_mss == 0 {
            let mtu = crate::net::read_mtu(wan_iface);
            config.max_tcp_mss = mtu.saturating_sub(40).max(536);
        }

        let mut dp = Self {
            ebpf,
            wan_iface: wan_iface.to_string(),
            lan_iface: lan_iface.map(|s| s.to_string()),
            xdp_mode,
            config,
            allow_domains: BTreeSet::new(),
            deny_domains: BTreeSet::new(),
            blocklist_ipv4: BTreeSet::new(),
        };

        dp.set_config(config)?;

        for &ip in initial_blocklist {
            dp.block_ipv4(ip)?;
        }
        for rule in initial_allow_domains {
            dp.allow_domain(rule)?;
        }
        for rule in initial_deny_domains {
            dp.deny_domain(rule)?;
        }

        Ok(dp)
    }

    pub fn nat_mode_name(&self) -> &'static str {
        match self.config.nat_mode {
            NAT_MODE_HAIRPIN => "hairpin",
            NAT_MODE_DUAL_NIC => "dual_nic",
            _ => "off",
        }
    }

    pub fn set_config(&mut self, cfg: DataplaneConfig) -> Result<(), String> {
        self.config = cfg;
        let map = self
            .ebpf
            .map_mut("CONFIG")
            .ok_or_else(|| "missing CONFIG map".to_string())?;
        let mut arr: Array<_, DataplaneConfig> =
            Array::try_from(map).map_err(|e| format!("CONFIG try_from: {e}"))?;
        arr.set(0, &cfg, 0)
            .map_err(|e| format!("CONFIG set: {e}"))?;
        Ok(())
    }

    pub fn set_default_deny_domains(&mut self, enabled: bool) -> Result<(), String> {
        let mut cfg = self.config;
        cfg.default_deny_domains = if enabled { 1 } else { 0 };
        self.set_config(cfg)
    }

    pub fn block_ipv4(&mut self, ip: Ipv4Addr) -> Result<(), String> {
        let map = self
            .ebpf
            .map_mut("BLOCKLIST_IPV4")
            .ok_or_else(|| "missing BLOCKLIST_IPV4 map".to_string())?;
        let mut hm: HashMap<_, u32, u32> =
            HashMap::try_from(map).map_err(|e| format!("BLOCKLIST try_from: {e}"))?;
        let key = u32::from_ne_bytes(ip.octets());
        hm.insert(&key, &RULE_DROP, 0)
            .map_err(|e| format!("BLOCKLIST insert: {e}"))?;
        self.blocklist_ipv4.insert(ip);
        Ok(())
    }

    pub fn unblock_ipv4(&mut self, ip: Ipv4Addr) -> Result<(), String> {
        let map = self
            .ebpf
            .map_mut("BLOCKLIST_IPV4")
            .ok_or_else(|| "missing BLOCKLIST_IPV4 map".to_string())?;
        let mut hm: HashMap<_, u32, u32> =
            HashMap::try_from(map).map_err(|e| format!("BLOCKLIST try_from: {e}"))?;
        let key = u32::from_ne_bytes(ip.octets());
        let _ = hm.remove(&key);
        self.blocklist_ipv4.remove(&ip);
        Ok(())
    }

    pub fn allow_domain(&mut self, rule: &str) -> Result<(), String> {
        let map = self
            .ebpf
            .map_mut("ALLOW_DOMAINS")
            .ok_or_else(|| "missing ALLOW_DOMAINS map".to_string())?;
        let mut hm: HashMap<_, DomainKey, u32> =
            HashMap::try_from(map).map_err(|e| format!("ALLOW_DOMAINS try_from: {e}"))?;
        let key = DomainKey::from_rule(rule);
        hm.insert(&key, &RULE_ALLOW, 0)
            .map_err(|e| format!("ALLOW_DOMAINS insert: {e}"))?;
        self.allow_domains.insert(rule.trim().to_ascii_lowercase());
        Ok(())
    }

    pub fn remove_allow_domain(&mut self, rule: &str) -> Result<(), String> {
        let map = self
            .ebpf
            .map_mut("ALLOW_DOMAINS")
            .ok_or_else(|| "missing ALLOW_DOMAINS map".to_string())?;
        let mut hm: HashMap<_, DomainKey, u32> =
            HashMap::try_from(map).map_err(|e| format!("ALLOW_DOMAINS try_from: {e}"))?;
        let key = DomainKey::from_rule(rule);
        let _ = hm.remove(&key);
        self.allow_domains.remove(&rule.trim().to_ascii_lowercase());
        Ok(())
    }

    pub fn deny_domain(&mut self, rule: &str) -> Result<(), String> {
        let map = self
            .ebpf
            .map_mut("DENY_DOMAINS")
            .ok_or_else(|| "missing DENY_DOMAINS map".to_string())?;
        let mut hm: HashMap<_, DomainKey, u32> =
            HashMap::try_from(map).map_err(|e| format!("DENY_DOMAINS try_from: {e}"))?;
        let key = DomainKey::from_rule(rule);
        hm.insert(&key, &RULE_DROP, 0)
            .map_err(|e| format!("DENY_DOMAINS insert: {e}"))?;
        self.deny_domains.insert(rule.trim().to_ascii_lowercase());
        Ok(())
    }

    pub fn remove_deny_domain(&mut self, rule: &str) -> Result<(), String> {
        let map = self
            .ebpf
            .map_mut("DENY_DOMAINS")
            .ok_or_else(|| "missing DENY_DOMAINS map".to_string())?;
        let mut hm: HashMap<_, DomainKey, u32> =
            HashMap::try_from(map).map_err(|e| format!("DENY_DOMAINS try_from: {e}"))?;
        let key = DomainKey::from_rule(rule);
        let _ = hm.remove(&key);
        self.deny_domains.remove(&rule.trim().to_ascii_lowercase());
        Ok(())
    }

    pub fn read_stats(&self) -> Result<XdpStats, String> {
        let map = self
            .ebpf
            .map("STATS")
            .ok_or_else(|| "missing STATS map".to_string())?;
        let arr: PerCpuArray<_, XdpStats> =
            PerCpuArray::try_from(map).map_err(|e| format!("STATS try_from: {e}"))?;
        let per_cpu = arr
            .get(&0, 0)
            .map_err(|e| format!("STATS get: {e}"))?;

        let mut total = XdpStats::default();
        for cpu_val in per_cpu.iter() {
            total.add_assign(cpu_val);
        }
        Ok(total)
    }
}
