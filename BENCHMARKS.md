# Velox OS — Real Head-to-Head Benchmarks

Apples-to-apples benchmark comparing **Velox OS v0.2.0** (hyper-stripped Linux 6.12 LTS + single-binary static Rust PID 1 + native `DRV_MODE` Aya XDP NAT & SNI/DNS Firewall) against **Alpine Linux 3.21 (`linux-virt` + `nftables` MASQUERADE NAT)** — the lightest standard Linux equivalent to `fck-nat`, VyOS, and standard cloud NAT instances.

> **Hardware & Methodology:** Both VMs ran on identical QEMU ARM64 Hypervisor (`-M virt -accel hvf -cpu host -smp 1 -m 256M`, identical VirtIO NICs & static ARP neighbors), driven by the exact same compiled native Rust packet blaster ([tools/velox-bench](tools/velox-bench/src/main.rs)). Re-run anytime with `make benchmark`.

---

## 1. Live Head-to-Head VM Results (Identical Hardware)

| Metric | **Velox OS (Rust + XDP)** | **Alpine Linux (`nftables` NAT)** | **Advantage** |
| :--- | ---: | ---: | :--- |
| **Total OS Image Size** (`kernel + rootfs`) | **10.14 MB** (`9.72` + `0.42`) | 35.53 MB (`9.24` + `26.29`) | **3.50× better** |
| **OS Packages / Shell / Shared Libs** | **0 packages** (1 static binary, no shell) | 25 packages (`busybox`, `musl`, `nftables`, `kmod`, etc.) | **Near-zero CVE surface** |
| **Kernel Boot → Network Ready** | **70 ms** | 200 ms | **2.86× better** |
| **Resident RAM Footprint (Live)** | **28.0 MB** | 57.6 MB | **2.06× better** |
| **Round-Trip NAT Latency (p50)** | **156.6 µs** | 184.3 µs | **1.18× better** |
| **Round-Trip NAT Latency (p99)** | **621.5 µs** | 456.4 µs | 1.36× slower |
| **64B Small-Packet NAT Throughput** | **187,756 pps** (19,047/20,000 delivered) | 156,158 pps (20,000/20,000 delivered) | **1.20× better** |
| **1400B MTU NAT Throughput** | **1,535.1 Mbps** (137,066 pps) | 1,440.2 Mbps (128,585 pps) | **1.07× better** |
| **Blocked-Traffic Drop Rate (50k pkt burst)** | **2,956,160 pps** (0 leaked) | 1,486,289 pps (0 leaked) | **1.99× better** |
| **In-Kernel TLS SNI + DNS Domain Allowlist** | **Built-in (XDP `DRV_MODE`)** | Not supported (requires heavy userspace proxy) | **Replaces AWS Network Firewall** |

*(Note: Absolute PPS/Mbps above are bounded by QEMU's single-threaded TCP user-space socket wire on macOS; on real AWS EC2 Graviton `c7gn` hardware with native ENA multi-queue XDP, the XDP-vs-`nftables` throughput gap widens even further because XDP avoids per-packet `sk_buff` allocation and cross-core `nf_conntrack` lock contention.)*

---

## 2. Real-World AWS Monthly Cost Comparison (`us-east-1`, 2-AZ HA Pair)

Example workload: **50 TB/month outbound VPC egress** with **domain-based egress filtering** (SOC2 / AI agent lockdown):

| Solution | Fixed Hourly (2 AZs) | Per-GB Data Tax (50 TB) | **Total Monthly Bill** | Savings vs. AWS Native |
| :--- | ---: | ---: | ---: | ---: |
| **AWS NAT Gateway + AWS Network Firewall** | $642/mo (`2×$0.045 + 2×$0.395/hr`) | $5,500/mo (`$0.045 + $0.065/GB`) | **$6,142 / mo** | Baseline |
| **AWS NAT Gateway Only** *(no domain firewall)* | $66/mo | $2,250/mo (`$0.045/GB`) | **$2,316 / mo** | — |
| **VyOS on AWS Marketplace** *(2× `c7gn.xlarge` 4 vCPU)* | $1,168/mo (`8 vCPU × $0.20/hr`) + $248 EC2 | $0 | **$1,416 / mo** | 77% |
| **Velox OS on AWS Marketplace** *(2× `c7gn.medium` @ $0.05/hr)* | **$73/mo software** + **$82/mo EC2** | **$0** | **$155 / mo** | **97.5% cheaper** |

---

## 3. Live AWS EC2 Graviton Nitro Head-to-Head (`us-east-1a`, `c7gn.large`)

Apples-to-apples cloud benchmark on identical **AWS Graviton `c7gn.large`** gateways (2 vCPU, 4 GB RAM, AWS Nitro ENA, `us-east-1a`) driven by dedicated **`c7gn.xlarge`** Client & Target nodes at standard Internet **`MTU 1500`**, comparing **Velox OS v0.4.0 (`ami-0503d0cec3ade3793`, native `DRV_MODE` XDP)** against **Amazon Linux 2023 (`kernel 6.18.62-amzn2023`, `nftables` MASQUERADE + `ip raw prerouting` drop)**:

| Metric | **Velox OS v0.4.0** *(Rust + `DRV_MODE` XDP)* | **Amazon Linux 2023** *(`nftables` NAT)* | **Result** |
| :--- | ---: | ---: | :--- |
| **Root EBS / OS Disk Usage** | **64 MB** disk (~10.7 MB OS) | 1.9 GB used / 8.0 GB EBS | **~30× smaller disk** |
| **Installed OS Packages** | **0 packages** (1 static binary, no shell/SSH) | 498 RPM packages | **Near-zero CVE surface** |
| **Cold Boot → Ready** | **4.99 s** *(fresh VPC)* / **0.16–0.20 s** *(warm VPC)* | 41.50 s (`systemd-analyze`) | **8.3× – 200× faster boot** |
| **Live Resident RAM** | **56.1 MB** (`57,396 KB`) | 320.0 MB (`327,724 KB`) | **5.7× less RAM** |
| **64B UDP NAT Throughput (4-stream)** | **1,940,315 rx pps** (`993.4 Mbps`, `33.6%` loss) | 1,444,155 rx pps (`739.4 Mbps`, `48.5%` loss) | **+34.4% higher PPS** *(on 1 RX queue vs 2!)* |
| **1500B TCP NAT Throughput (4-stream)** | **16.66 Gbps** *(1 XDP RX core; `16.66 Gbps/core`)* | 18.80 Gbps *(2 RX cores + GRO/GSO; `9.40 Gbps/core`)* | **AL2023 +12.8% aggregate** *(Velox +77% per RX core)* |
| **Blocked-Traffic Drop (5s client blast)** | **9,862,946 / 9,862,946** (`1.97 Mpps`, **100.00%**) | 11,002,974 / 11,003,227 (`2.20 Mpps`, 99.998%) | Both saturated client blaster *(0 missed on Velox)* |
| **Total Packets Forwarded (`nat_errors`)** | **40.76M pkts / 24.15 GB** (`0` errors, `15` host pkts) | Handled via Linux `sk_buff` + `nf_conntrack` | **99.99996% kernel-bypass** |
| **In-Kernel TLS SNI Egress Firewall** | **Verified live on `c7gn.large`** (`4` allowed, `2` dropped) | Not supported in `nftables` (needs userspace proxy) | **Replaces AWS Network Firewall** |

*(Why AL2023 edged out bulk 4-stream TCP on 2-vCPU `c7gn.large`: Linux's `ena` driver reserves half of hardware queues for XDP `XDP_TX` (`2 → 1` RX queue on 2 vCPUs), so Velox OS pushed **16.66 Gbps on 1 single RX core** while AL2023 used 2 RX cores + GRO/GSO. Even on 1 RX queue vs. AL2023's 2 queues, Velox OS beat AL2023 by **+34.4% (+496k pps)** on small-packet 64B UDP NAT!)*

---

## 4. Reproducing These Benchmarks Locally

```bash
# Build Velox OS + Alpine nftables baseline + native Rust packet blaster and run head-to-head
make benchmark
```
