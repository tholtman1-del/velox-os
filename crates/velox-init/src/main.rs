mod api;
mod config;
mod dhcp;
mod ebpf;
mod ha;
mod net;
mod sys;
mod wg;

use std::net::Ipv4Addr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use velox_common::{DataplaneConfig, NAT_MODE_OFF};

use crate::api::ApiState;
use crate::config::VeloxConfig;
use crate::ebpf::Dataplane;
use crate::ha::HaState;

fn main() {
    println!("==========================================================");
    println!("  VELOX OS v0.5.0 (AWS XDP NAT + SNI + WG + Multi-AZ HA) ");
    println!("==========================================================");

    if let Err(e) = sys::mount_core_filesystems() {
        eprintln!("[velox-init] FATAL: mount_core_filesystems: {}", e);
        sys::poweroff();
    }
    sys::bump_memlock_rlimit();
    sys::set_hostname("velox-os");
    sys::tune_network_sysctls();

    if let Err(e) = net::configure_ipv4("lo", Ipv4Addr::LOCALHOST, 8) {
        eprintln!("[velox-init] WARN: failed configuring lo: {}", e);
    }

    let mut cfg = VeloxConfig::load_cmdline();
    let wan_iface = cfg
        .iface
        .clone()
        .or_else(net::detect_primary_interface)
        .unwrap_or_else(|| "eth0".to_string());

    let mut dhcp_active = false;
    let mut active_lease: Option<dhcp::DhcpLease> = None;
    let dhcp_renewals = Arc::new(AtomicU64::new(0));
    if cfg.use_dhcp {
        match dhcp::acquire_lease(&wan_iface) {
            Ok(lease) => {
                println!(
                    "[velox-dhcp] {} lease: {}/{} gw={:?} mtu={:?} ttl={}s server={:?}",
                    wan_iface, lease.ip, lease.prefix, lease.gateway, lease.mtu, lease.lease_secs, lease.server_id
                );
                cfg.ipv4 = lease.ip;
                cfg.prefix = lease.prefix;
                if lease.gateway.is_some() {
                    cfg.gateway = lease.gateway;
                }
                if let Some(mtu) = lease.mtu {
                    // Clamp AWS VPC jumbo MTU (9001) to 3400 upfront so ENA doesn't reject XDP
                    // or bounce carrier twice before IMDSv2.
                    let target_mtu = mtu.min(3400);
                    if target_mtu >= 1280 && target_mtu != net::read_mtu(&wan_iface) {
                        let _ = net::set_mtu(&wan_iface, target_mtu);
                    }
                }
                active_lease = Some(lease);
                dhcp_active = true;
            }
            Err(e) => {
                eprintln!(
                    "[velox-dhcp] WARN: DHCP on {} failed ({}), using fallback {}/{}",
                    wan_iface, e, cfg.ipv4, cfg.prefix
                );
            }
        }
    }

    println!(
        "[velox-init] WAN {} -> {}/{} (gw: {:?})",
        wan_iface, cfg.ipv4, cfg.prefix, cfg.gateway
    );
    if let Err(e) = net::configure_ipv4(&wan_iface, cfg.ipv4, cfg.prefix) {
        eprintln!("[velox-init] FATAL: failed configuring {}: {}", wan_iface, e);
        sys::poweroff();
    }
    if let Some(gw) = cfg.gateway {
        if let Err(e) = net::add_default_gateway(&wan_iface, gw) {
            eprintln!("[velox-init] WARN: failed setting default gw {}: {}", gw, e);
        }
    }

    let wan_ifindex = net::read_ifindex(&wan_iface).unwrap_or(0);
    let wan_mac = net::read_mac(&wan_iface).unwrap_or([0; 6]);

    // Resolve next-hop gateway MAC FIRST so ENA carrier & VPC router ARP are 100% live before IMDSv2
    if (cfg.nat_mode != NAT_MODE_OFF || cfg.use_imds) && cfg.wan_gw_mac == [0; 6] {
        if let Some(gw) = cfg.gateway {
            if let Some(gw_mac) = net::resolve_arp_mac(gw) {
                println!(
                    "[velox-init] resolved next-hop {} MAC -> {}",
                    gw,
                    net::format_mac(&gw_mac)
                );
                cfg.wan_gw_mac = gw_mac;
            }
        }
    }

    // Fetch AWS IMDSv2 VPC CIDR, region, ENI ID, and declarative user-data
    cfg.apply_aws_imds(&net::format_mac(&wan_mac));

    let mut lan_ifindex = wan_ifindex;
    let mut lan_mac = wan_mac;
    let mut lan_ipv4_be: u32 = 0;

    if let Some(ref lan_iface) = cfg.lan_iface {
        if let Some((lan_ip, lan_pfx)) = cfg.lan_ip {
            println!("[velox-init] LAN {} -> {}/{}", lan_iface, lan_ip, lan_pfx);
            if let Err(e) = net::configure_ipv4(lan_iface, lan_ip, lan_pfx) {
                eprintln!("[velox-init] FATAL: failed configuring LAN {}: {}", lan_iface, e);
                sys::poweroff();
            }
            lan_ipv4_be = u32::from_ne_bytes(lan_ip.octets());
        }
        lan_ifindex = net::read_ifindex(lan_iface).unwrap_or(0);
        lan_mac = net::read_mac(lan_iface).unwrap_or([0; 6]);
    }

    if let Some(ref mgmt_iface) = cfg.mgmt_iface {
        if let Some((mgmt_ip, mgmt_pfx)) = cfg.mgmt_ip {
            println!("[velox-init] MGMT {} -> {}/{}", mgmt_iface, mgmt_ip, mgmt_pfx);
            if let Err(e) = net::configure_ipv4(mgmt_iface, mgmt_ip, mgmt_pfx) {
                eprintln!("[velox-init] WARN: failed configuring MGMT {}: {}", mgmt_iface, e);
            }
        }
        if let Some(mgmt_gw) = cfg.mgmt_gw {
            let _ = net::add_default_gateway(mgmt_iface, mgmt_gw);
        }
    }

    let wg_status = match cfg.wireguard_config() {
        Some(wg_cfg) => match wg::setup_wireguard(&wg_cfg) {
            Ok(st) => {
                println!(
                    "[velox-wg] {} UP ({}/{} listen_port={} peers={})",
                    st.iface, st.ip, wg_cfg.prefix, st.listen_port, st.peers
                );
                Some(st)
            }
            Err(e) => {
                eprintln!("[velox-wg] WARN: WireGuard setup failed: {}", e);
                None
            }
        },
        None => None,
    };

    let (lan_subnet_be, lan_mask_be) = match cfg.lan_cidr.or(cfg.lan_ip) {
        Some((ip, pfx)) => {
            let mask = net::prefix_to_mask(pfx);
            let mask_be = u32::from_ne_bytes(mask.octets());
            let sub_be = u32::from_ne_bytes(ip.octets()) & mask_be;
            (sub_be, mask_be)
        }
        None => (0, 0),
    };

    let dp_cfg = DataplaneConfig {
        enforce: 1,
        default_deny_domains: if cfg.default_deny_domains { 1 } else { 0 },
        nat_mode: cfg.nat_mode,
        wan_ifindex,
        lan_ifindex,
        wan_ipv4_be: u32::from_ne_bytes(cfg.ipv4.octets()),
        lan_ipv4_be,
        lan_subnet_be,
        lan_mask_be,
        wan_mac,
        wan_gw_mac: cfg.wan_gw_mac,
        lan_mac,
        max_tcp_mss: 0,
    };

    let dataplane = match Dataplane::load_and_attach(
        &wan_iface,
        cfg.lan_iface.as_deref(),
        dp_cfg,
        &cfg.blocklist,
        &cfg.allow_domains,
        &cfg.deny_domains,
    ) {
        Ok(dp) => dp,
        Err(e) => {
            eprintln!("[velox-init] FATAL: failed loading XDP data plane: {}", e);
            sys::poweroff();
        }
    };

    if let Some(lease) = active_lease {
        dhcp::spawn_renewal(wan_iface.clone(), lease, Arc::clone(&dhcp_renewals));
    }

    let ha_state = match cfg.ha_config() {
        Some(ha_cfg) => {
            let st = Arc::new(HaState::new_enabled());
            ha::spawn(ha_cfg, Arc::clone(&st));
            st
        }
        None => Arc::new(HaState::disabled()),
    };

    let boot_ms = sys::uptime_ms();
    println!(
        "[velox-init] READY in {}ms | arch={} | wan={}({}) | dhcp={} | nat={} | xdp={} | mss={} | wg={} | ha={} | api=0.0.0.0:{}",
        boot_ms,
        std::env::consts::ARCH,
        dataplane.wan_iface,
        cfg.ipv4,
        dhcp_active,
        dataplane.nat_mode_name(),
        dataplane.xdp_mode,
        dataplane.config.max_tcp_mss,
        wg_status.as_ref().map(|w| w.iface.as_str()).unwrap_or("off"),
        if ha_state.enabled { "active" } else { "off" },
        cfg.api_port
    );

    let state = Arc::new(ApiState {
        dataplane: Mutex::new(dataplane),
        boot_ms,
        dhcp_active,
        dhcp_renewals,
        wan_ip: cfg.ipv4,
        imds_diag: cfg.imds_diag,
        wg: wg_status,
        ha: ha_state,
        api_token: cfg.api_token,
        test_mode: cfg.test_mode,
    });

    let api_state = Arc::clone(&state);
    let api_port = cfg.api_port;
    thread::spawn(move || api::serve(api_port, api_state));

    loop {
        unsafe {
            let mut status: libc::c_int = 0;
            while libc::waitpid(-1, &mut status, libc::WNOHANG) > 0 {}
        }
        thread::sleep(Duration::from_millis(250));
    }
}
