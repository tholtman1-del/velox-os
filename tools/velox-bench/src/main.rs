use std::env;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct Args {
    wan_port: u16,
    lan_port: u16,
    mode: String, // "all"
    latency_samples: usize,
    throughput_pkts: usize,
    drop_pkts: usize,
    client_mac: [u8; 6],
    lan_gw_mac: [u8; 6],
    wan_mac: [u8; 6],
    wan_gw_mac: [u8; 6],
    client_ip: Ipv4Addr,
    wan_ip: Ipv4Addr,
    ext_ip: Ipv4Addr,
    blocked_ip: Ipv4Addr,
}

fn parse_mac(s: &str) -> [u8; 6] {
    let parts: Vec<&str> = s.split(':').collect();
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = u8::from_str_radix(parts[i], 16).expect("valid mac hex");
    }
    out
}

fn parse_args() -> Args {
    let mut a = Args {
        wan_port: 0,
        lan_port: 0,
        mode: "all".to_string(),
        latency_samples: 500,
        throughput_pkts: 20_000,
        drop_pkts: 50_000,
        client_mac: parse_mac("02:00:00:00:01:10"),
        lan_gw_mac: parse_mac("52:54:00:10:00:02"),
        wan_mac: parse_mac("52:54:00:10:00:01"),
        wan_gw_mac: parse_mac("02:00:00:00:02:01"),
        client_ip: Ipv4Addr::new(10, 10, 0, 10),
        wan_ip: Ipv4Addr::new(172, 16, 0, 2),
        ext_ip: Ipv4Addr::new(198, 51, 100, 42),
        blocked_ip: Ipv4Addr::new(203, 0, 113, 99),
    };

    let mut it = env::args().skip(1);
    while let Some(flag) = it.next() {
        let val = it.next().unwrap_or_default();
        match flag.as_str() {
            "--wan-port" => a.wan_port = val.parse().unwrap(),
            "--lan-port" => a.lan_port = val.parse().unwrap(),
            "--mode" => a.mode = val,
            "--latency-samples" => a.latency_samples = val.parse().unwrap(),
            "--throughput-pkts" => a.throughput_pkts = val.parse().unwrap(),
            "--drop-pkts" => a.drop_pkts = val.parse().unwrap(),
            "--client-mac" => a.client_mac = parse_mac(&val),
            "--lan-gw-mac" => a.lan_gw_mac = parse_mac(&val),
            "--wan-mac" => a.wan_mac = parse_mac(&val),
            "--wan-gw-mac" => a.wan_gw_mac = parse_mac(&val),
            "--client-ip" => a.client_ip = val.parse().unwrap(),
            "--wan-ip" => a.wan_ip = val.parse().unwrap(),
            "--ext-ip" => a.ext_ip = val.parse().unwrap(),
            "--blocked-ip" => a.blocked_ip = val.parse().unwrap(),
            _ => {}
        }
    }
    a
}

fn csum16(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_csum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let sb = src.octets();
    let db = dst.octets();
    sum += u16::from_be_bytes([sb[0], sb[1]]) as u32;
    sum += u16::from_be_bytes([sb[2], sb[3]]) as u32;
    sum += u16::from_be_bytes([db[0], db[1]]) as u32;
    sum += u16::from_be_bytes([db[2], db[3]]) as u32;
    sum += 17u32;
    sum += udp.len() as u32;
    let mut i = 0;
    while i + 1 < udp.len() {
        sum += u16::from_be_bytes([udp[i], udp[i + 1]]) as u32;
        i += 2;
    }
    if i < udp.len() {
        sum += (udp[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let c = !(sum as u16);
    if c == 0 { 0xffff } else { c }
}

fn build_arp_reply(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    sender_ip: Ipv4Addr,
    target_mac: [u8; 6],
    target_ip: Ipv4Addr,
) -> Vec<u8> {
    let mut f = Vec::with_capacity(60);
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&0x0806u16.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
    f.extend_from_slice(&0x0800u16.to_be_bytes()); // PTYPE IPv4
    f.push(6);
    f.push(4);
    f.extend_from_slice(&2u16.to_be_bytes()); // OPER reply
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&sender_ip.octets());
    f.extend_from_slice(&target_mac);
    f.extend_from_slice(&target_ip.octets());
    while f.len() < 60 {
        f.push(0);
    }
    f
}

fn build_udp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let ip_tot = 20 + udp_len;
    let mut udp = Vec::with_capacity(udp_len as usize);
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(payload);
    let ucsum = udp_csum(src_ip, dst_ip, &udp);
    udp[6..8].copy_from_slice(&ucsum.to_be_bytes());

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_tot.to_be_bytes());
    ip[4..6].copy_from_slice(&0x4242u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let icsum = csum16(&ip);
    ip[10..12].copy_from_slice(&icsum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + ip.len() + udp.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&udp);
    while frame.len() < 60 {
        frame.push(0);
    }
    frame
}

fn wire_send(stream: &mut TcpStream, frame: &[u8]) -> io::Result<()> {
    let len = (frame.len() as u32).to_be_bytes();
    stream.write_all(&len)?;
    stream.write_all(frame)
}

fn wire_recv(stream: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<usize> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    let flen = u32::from_be_bytes(hdr) as usize;
    if flen > 65536 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "oversize frame"));
    }
    buf.resize(flen, 0);
    stream.read_exact(buf)?;
    Ok(flen)
}

fn is_udp_for_dst(frame: &[u8], expected_dst: Ipv4Addr, expected_dport: u16) -> Option<(u16, bool)> {
    if frame.len() < 42 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
        return None;
    }
    let ihl = ((frame[14] & 0x0f) as usize) * 4;
    if frame.len() < 14 + ihl + 8 || frame[23] != 17 {
        return None;
    }
    let dst = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
    if dst != expected_dst {
        return None;
    }
    let sport = u16::from_be_bytes([frame[14 + ihl], frame[14 + ihl + 1]]);
    let dport = u16::from_be_bytes([frame[14 + ihl + 2], frame[14 + ihl + 3]]);
    if dport != expected_dport {
        return None;
    }
    let ip_ok = csum16(&frame[14..14 + ihl]) == 0;
    Some((sport, ip_ok))
}

fn accept_wire(port: u16) -> TcpStream {
    let l = TcpListener::bind(("127.0.0.1", port)).expect("bind wire");
    let (s, _) = l.accept().expect("accept wire");
    s.set_nodelay(true).unwrap();
    s
}

/// Handle ARP requests transparently if the guest OS (e.g., standard Linux nftables)
/// asks "who-has <wan_gw> or <client_ip>?".
fn maybe_answer_arp(
    frame: &[u8],
    my_mac: [u8; 6],
    my_ip: Ipv4Addr,
    stream: &mut TcpStream,
) -> bool {
    if frame.len() < 42 || u16::from_be_bytes([frame[12], frame[13]]) != 0x0806 {
        return false;
    }
    let oper = u16::from_be_bytes([frame[20], frame[21]]);
    if oper != 1 {
        return false;
    }
    let target_ip = Ipv4Addr::new(frame[38], frame[39], frame[40], frame[41]);
    if target_ip == my_ip {
        let mut sender_mac = [0u8; 6];
        sender_mac.copy_from_slice(&frame[22..28]);
        let sender_ip = Ipv4Addr::new(frame[28], frame[29], frame[30], frame[31]);
        let reply = build_arp_reply(sender_mac, my_mac, my_ip, sender_mac, sender_ip);
        let _ = wire_send(stream, &reply);
        return true;
    }
    false
}

fn main() {
    let args = parse_args();

    // Listen on both wires simultaneously (QEMU connects to both at boot)
    let wan_port = args.wan_port;
    let lan_port = args.lan_port;
    let h_wan = thread::spawn(move || accept_wire(wan_port));
    let h_lan = thread::spawn(move || accept_wire(lan_port));
    let mut wan = h_wan.join().unwrap();
    let mut lan = h_lan.join().unwrap();

    // Give the VM a brief moment to finish configuring NICs & XDP/nftables
    thread::sleep(Duration::from_millis(300));

    // Seed gratuitous ARP replies on WAN/LAN so standard Linux nftables also knows peer MACs immediately
    let wan_gw_ip = Ipv4Addr::new(172, 16, 0, 1);
    let _ = wire_send(
        &mut wan,
        &build_arp_reply(args.wan_mac, args.wan_gw_mac, wan_gw_ip, args.wan_mac, args.wan_ip),
    );
    let _ = wire_send(
        &mut lan,
        &build_arp_reply(
            args.lan_gw_mac,
            args.client_mac,
            args.client_ip,
            args.lan_gw_mac,
            Ipv4Addr::new(10, 10, 0, 1),
        ),
    );

    wan.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    lan.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    // Warmup & verify NAT path + get mapped port
    let warmup = build_udp_frame(
        args.client_mac,
        args.lan_gw_mac,
        args.client_ip,
        args.ext_ip,
        45000,
        8080,
        b"velox-bench-warmup",
    );
    let mut buf = Vec::with_capacity(2048);
    let mut mapped_port = None;
    for _ in 0..5 {
        wire_send(&mut lan, &warmup).unwrap();
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if wire_recv(&mut wan, &mut buf).is_ok() {
                if maybe_answer_arp(&buf, args.wan_gw_mac, wan_gw_ip, &mut wan) {
                    continue;
                }
                if let Some((sport, ok)) = is_udp_for_dst(&buf, args.ext_ip, 8080) {
                    assert!(ok, "Warmup IPv4 checksum invalid!");
                    mapped_port = Some(sport);
                    break;
                }
            }
        }
        if mapped_port.is_some() {
            break;
        }
    }
    let mapped_port = mapped_port.expect("NAT warmup failed: no packet reached WAN");

    // -------------------------------------------------------------------------
    // Benchmark 1: Round-Trip NAT Latency (LAN -> SNAT -> WAN -> DNAT -> LAN)
    // -------------------------------------------------------------------------
    let lat_out = build_udp_frame(
        args.client_mac,
        args.lan_gw_mac,
        args.client_ip,
        args.ext_ip,
        45000,
        8080,
        &[0x55u8; 64],
    );
    let lat_in = build_udp_frame(
        args.wan_gw_mac,
        args.wan_mac,
        args.ext_ip,
        args.wan_ip,
        8080,
        mapped_port,
        &[0xAAu8; 64],
    );

    let mut rtt_us: Vec<f64> = Vec::with_capacity(args.latency_samples);
    for _ in 0..args.latency_samples {
        let t0 = Instant::now();
        wire_send(&mut lan, &lat_out).unwrap();
        loop {
            wire_recv(&mut wan, &mut buf).unwrap();
            if maybe_answer_arp(&buf, args.wan_gw_mac, wan_gw_ip, &mut wan) {
                continue;
            }
            if is_udp_for_dst(&buf, args.ext_ip, 8080).is_some() {
                break;
            }
        }
        wire_send(&mut wan, &lat_in).unwrap();
        loop {
            wire_recv(&mut lan, &mut buf).unwrap();
            if maybe_answer_arp(&buf, args.client_mac, args.client_ip, &mut lan) {
                continue;
            }
            if is_udp_for_dst(&buf, args.client_ip, 45000).is_some() {
                break;
            }
        }
        rtt_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }
    rtt_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50_us = rtt_us[rtt_us.len() / 2];
    let p95_us = rtt_us[(rtt_us.len() * 95) / 100];
    let p99_us = rtt_us[(rtt_us.len() * 99) / 100];

    // -------------------------------------------------------------------------
    // Benchmark 2: Pipelined Small-Packet (64B) NAT Forwarding Throughput (PPS)
    // -------------------------------------------------------------------------
    let (pps_small, mbps_small, rx_small) = run_pipelined_nat_burst(
        &mut lan,
        &mut wan,
        args.client_mac,
        args.lan_gw_mac,
        args.client_ip,
        args.ext_ip,
        45001,
        9001,
        22, // 14 + 20 + 8 + 22 = 64B Ethernet frame
        args.throughput_pkts,
    );

    // -------------------------------------------------------------------------
    // Benchmark 3: Pipelined Large-Packet (1400B) NAT Throughput (Mbps & PPS)
    // -------------------------------------------------------------------------
    let (pps_large, mbps_large, rx_large) = run_pipelined_nat_burst(
        &mut lan,
        &mut wan,
        args.client_mac,
        args.lan_gw_mac,
        args.client_ip,
        args.ext_ip,
        45002,
        9002,
        1358, // 14 + 20 + 8 + 1358 = 1400B Ethernet frame
        args.throughput_pkts / 2,
    );

    // -------------------------------------------------------------------------
    // Benchmark 4: Blocked-Packet Firewall Drop Rate (DDoS / Egress Drop PPS)
    // -------------------------------------------------------------------------
    let drop_pps = run_drop_burst(
        &mut lan,
        &mut wan,
        args.client_mac,
        args.lan_gw_mac,
        args.client_ip,
        args.blocked_ip,
        args.ext_ip,
        args.drop_pkts,
    );

    println!(
        "{{\"p50_us\":{:.1},\"p95_us\":{:.1},\"p99_us\":{:.1},\"pps_64b\":{:.0},\"mbps_64b\":{:.1},\"rx_64b\":{},\"sent_64b\":{},\"pps_1400b\":{:.0},\"mbps_1400b\":{:.1},\"rx_1400b\":{},\"sent_1400b\":{},\"drop_pps\":{:.0},\"drop_sent\":{}}}",
        p50_us,
        p95_us,
        p99_us,
        pps_small,
        mbps_small,
        rx_small,
        args.throughput_pkts,
        pps_large,
        mbps_large,
        rx_large,
        args.throughput_pkts / 2,
        drop_pps,
        args.drop_pkts
    );
}

fn run_pipelined_nat_burst(
    lan: &mut TcpStream,
    wan: &mut TcpStream,
    client_mac: [u8; 6],
    lan_gw_mac: [u8; 6],
    client_ip: Ipv4Addr,
    ext_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload_len: usize,
    count: usize,
) -> (f64, f64, u64) {
    let payload = vec![0x33u8; payload_len];
    let frame = build_udp_frame(client_mac, lan_gw_mac, client_ip, ext_ip, sport, dport, &payload);
    let sentinel = build_udp_frame(
        client_mac,
        lan_gw_mac,
        client_ip,
        ext_ip,
        sport,
        dport + 100,
        b"SENTINEL",
    );
    let frame_bytes = frame.len();

    // Build a single wire-encoded packet buffer and write in batches for max host efficiency
    let mut wire_pkt = Vec::with_capacity(4 + frame.len());
    wire_pkt.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    wire_pkt.extend_from_slice(&frame);

    let batch_size = 64usize;
    let mut batch_buf = Vec::with_capacity(wire_pkt.len() * batch_size);
    for _ in 0..batch_size {
        batch_buf.extend_from_slice(&wire_pkt);
    }

    let mut wan_rx = wan.try_clone().unwrap();
    wan_rx
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();

    let rx_count = Arc::new(AtomicU64::new(0));
    let last_rx_ns = Arc::new(AtomicU64::new(0));
    let sentinel_seen = Arc::new(AtomicBool::new(false));
    let rx_count_c = Arc::clone(&rx_count);
    let last_rx_ns_c = Arc::clone(&last_rx_ns);
    let sentinel_seen_c = Arc::clone(&sentinel_seen);
    let sentinel_dport = dport + 100;

    let t0 = Instant::now();
    let rx_thread = thread::spawn(move || {
        let mut rbuf = Vec::with_capacity(2048);
        let mut seen = 0u64;
        let mut last_ns = 0u64;
        let hard_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < hard_deadline {
            match wire_recv(&mut wan_rx, &mut rbuf) {
                Ok(_) => {
                    if is_udp_for_dst(&rbuf, ext_ip, dport).is_some() {
                        seen += 1;
                        last_ns = t0.elapsed().as_nanos() as u64;
                    } else if is_udp_for_dst(&rbuf, ext_ip, sentinel_dport).is_some() {
                        sentinel_seen_c.store(true, Ordering::Release);
                        break;
                    }
                }
                Err(_) => {
                    if sentinel_seen_c.load(Ordering::Acquire) {
                        break;
                    }
                }
            }
        }
        rx_count_c.store(seen, Ordering::Relaxed);
        last_rx_ns_c.store(last_ns, Ordering::Relaxed);
    });

    let full_batches = count / batch_size;
    let rem = count % batch_size;
    for _ in 0..full_batches {
        lan.write_all(&batch_buf).unwrap();
    }
    for _ in 0..rem {
        lan.write_all(&wire_pkt).unwrap();
    }
    let _ = lan.flush();

    // Retry sentinel cleanly until RX confirms drain (prevents dropped-sentinel timeout bias)
    for _ in 0..20 {
        if sentinel_seen.load(Ordering::Acquire) {
            break;
        }
        let _ = wire_send(lan, &sentinel);
        let _ = lan.flush();
        thread::sleep(Duration::from_millis(5));
    }

    rx_thread.join().unwrap();
    let rx = rx_count.load(Ordering::Relaxed);
    let ns = last_rx_ns.load(Ordering::Relaxed).max(1);
    let dt = (ns as f64) / 1_000_000_000.0;
    let pps = (rx as f64) / dt;
    let mbps = ((rx as f64) * (frame_bytes as f64) * 8.0) / (dt * 1_000_000.0);
    (pps, mbps, rx)
}

fn run_drop_burst(
    lan: &mut TcpStream,
    wan: &mut TcpStream,
    client_mac: [u8; 6],
    lan_gw_mac: [u8; 6],
    client_ip: Ipv4Addr,
    blocked_ip: Ipv4Addr,
    ext_ip: Ipv4Addr,
    count: usize,
) -> f64 {
    let blocked = build_udp_frame(
        client_mac,
        lan_gw_mac,
        client_ip,
        blocked_ip,
        46000,
        443,
        &[0x99u8; 22],
    );
    let sentinel = build_udp_frame(
        client_mac,
        lan_gw_mac,
        client_ip,
        ext_ip,
        46001,
        9999,
        b"DROP-DONE",
    );

    let mut wire_pkt = Vec::with_capacity(4 + blocked.len());
    wire_pkt.extend_from_slice(&(blocked.len() as u32).to_be_bytes());
    wire_pkt.extend_from_slice(&blocked);

    let batch_size = 128usize;
    let mut batch_buf = Vec::with_capacity(wire_pkt.len() * batch_size);
    for _ in 0..batch_size {
        batch_buf.extend_from_slice(&wire_pkt);
    }

    let mut wan_rx = wan.try_clone().unwrap();
    wan_rx
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let leaked = Arc::new(AtomicU64::new(0));
    let leaked_c = Arc::clone(&leaked);
    let rx_thread = thread::spawn(move || {
        let mut rbuf = Vec::with_capacity(2048);
        loop {
            match wire_recv(&mut wan_rx, &mut rbuf) {
                Ok(_) => {
                    if is_udp_for_dst(&rbuf, blocked_ip, 443).is_some() {
                        leaked_c.fetch_add(1, Ordering::Relaxed);
                    } else if is_udp_for_dst(&rbuf, ext_ip, 9999).is_some() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let t0 = Instant::now();
    let full_batches = count / batch_size;
    let rem = count % batch_size;
    for _ in 0..full_batches {
        lan.write_all(&batch_buf).unwrap();
    }
    for _ in 0..rem {
        lan.write_all(&wire_pkt).unwrap();
    }
    wire_send(lan, &sentinel).unwrap();
    let _ = lan.flush();

    rx_thread.join().unwrap();
    let dt = t0.elapsed().as_secs_f64();
    assert_eq!(
        leaked.load(Ordering::Relaxed),
        0,
        "Blocked packets leaked through firewall!"
    );
    (count as f64) / dt
}
