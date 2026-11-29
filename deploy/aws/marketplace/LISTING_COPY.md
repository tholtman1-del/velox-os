# Velox OS v0.4.0 — AWS Marketplace Seller Portal Listing Copy

Copy-paste ready fields formatted for the **AWS Marketplace Management Portal (AMMP)** AMI product submission form.

---

## Product Title *(58 / 72 chars)*

```text
Velox OS — XDP NAT Gateway, TLS SNI Firewall & Multi-AZ HA
```

---

## Short Description *(412 / 1,000 chars)*

```text
Replace AWS NAT Gateway ($0.045/GB) and AWS Network Firewall ($0.065/GB) with a 10 MB immutable Rust + eBPF/XDP network appliance. Velox OS delivers line-rate stateful NAT, zero-trust TLS SNI & DNS domain egress filtering, kernel WireGuard VPN, and built-in sub-second Multi-AZ route-table failover — with $0/GB data processing fees, zero shell/SSH attack surface, and native ARM64 Graviton + x86_64 support.
```

---

## Highlights *(3 Bullets — AWS Marketplace Required Format)*

1. **Eliminate Per-GB NAT & Firewall Data Fees ($0/GB):** Save up to 97% vs. AWS NAT Gateway + AWS Network Firewall using native AWS ENA driver-mode (`DRV_MODE`) Aya eBPF/XDP fast-path NAT and in-kernel TLS SNI + DNS allowlisting.
2. **Zero-Shell Immutable Security Surface (0 OS Packages):** Monolithic Linux 6.12 LTS (`CONFIG_MODULES=n`) + single static `musl` Rust PID 1 binary — zero `sshd`, zero `bash`, zero package manager, zero OpenSSL, IMDSv2 enforced, and read-only-by-default `:9090` API with constant-time Bearer auth.
3. **Built-In Sub-Second Multi-AZ HA & WireGuard VPN:** Pure-Rust AWS SigV4 (`rustls` TLS 1.3) automatically monitors your peer AZ node and executes least-privilege `ec2:ReplaceRoute` failover without Lambda, Python, or AWS CLI, alongside 1-line kernel WireGuard (`wg0`).

---

## Long Description

```markdown
Velox OS is a purpose-built, immutable cloud network appliance OS engineered in 100% Rust and eBPF/XDP specifically for AWS Nitro (Graviton ARM64 and Intel/AMD x86_64).

### Why Teams Replace AWS NAT Gateway & AWS Network Firewall with Velox OS
At 50 TB/month of outbound VPC egress with domain-level filtering (SOC2 / HIPAA / AI agent egress lockdown), AWS NAT Gateway + AWS Network Firewall costs over $6,100/month in combined hourly and per-GB data processing charges. A 2-AZ High-Availability pair of Velox OS appliances on Graviton (`c7gn.medium`) delivers stateful NAT, TLS SNI + DNS egress filtering, WireGuard VPN, and automatic sub-second Multi-AZ failover for ~$155/month total (EC2 + Velox OS software) — a 97.5% cost reduction with $0/GB data tax.

### Key Capabilities
- **Line-Rate Native XDP Fast-Path (`DRV_MODE`):** Stateful TCP, UDP, and ICMP SNAT/DNAT with 65,536-flow `LruHashMap` conntrack and RFC 1624 incremental checksums. Supports both AWS Single-ENI Hairpin (`XDP_TX`) and Dual-NIC (`XDP_REDIRECT`).
- **In-Kernel Zero-Trust TLS SNI & DNS Egress Firewall:** Inspects TLS ClientHello SNI and UDP:53 DNS QNAME directly inside XDP with O(1) exact and `*.wildcard.com` allowlists, explicit deny overrides, default-deny mode, and zero-restart HTTP hot-reload.
- **Built-In Multi-AZ AWS Route-Table HA Failover:** Active/Active peer `/healthz` monitoring with pure-Rust AWS SigV4 over TLS 1.3 (`rustls`) invoking `ec2:ReplaceRoute` via IMDSv2 IAM credentials in <3 seconds on peer failure.
- **Kernel WireGuard VPN (`wg0`):** Declaratively configured via EC2 `user-data` over pure-Rust Generic Netlink for site-to-site and admin VPC access.
- **Hardened Immutable Footprint:** 9.7 MB ARM64 / 3.9 MB x86_64 monolithic Linux 6.12 LTS kernel (`CONFIG_MODULES=n`), ~1.0 MB `initramfs`, ~28–38 MB live RAM, 70 ms kernel boot, and 0 installed OS packages.
- **Prometheus Observability Out of the Box:** Native `/metrics` and `/healthz` endpoints exposing per-packet XDP NAT, SNI/DNS allow/drop, and Multi-AZ HA failover telemetry.

### Benchmarks vs. Alpine Linux 3.21 (`nftables` NAT)
On identical hypervisor hardware, Velox OS is **3.5× smaller**, boots **2.86× faster**, uses **2.06× less RAM**, achieves **1.18× lower p50 NAT latency**, and drops unauthorized/blocked traffic **2× faster (~2.96 Mpps)**.
```

---

## Recommended Pricing & Free Trial

- **Pricing Model:** Hourly Usage (flat software fee across supported instance sizes, **$0/GB data fee**)
- **Free Trial:** **7-Day Free Trial** (encourages low-friction evaluation alongside the 1-Click CloudFormation HA stack)
- **Recommended Software Hourly Rate:** **`$0.05 / hour`** (~`$36.50 / month` per AZ, `$73 / month` for a 2-AZ HA pair)

| Architecture | Supported EC2 Instance Types | Recommended Use Case | Software Rate |
| :--- | :--- | :--- | ---: |
| **ARM64 (Graviton)** | `t4g.micro`, `t4g.small`, `t4g.medium` | Dev / staging / low-cost VPC egress | `$0.05 / hr` |
| **ARM64 (Graviton)** | `c7g.medium`, `c7g.large` | Production VPC NAT + SNI firewall | `$0.05 / hr` |
| **ARM64 (Graviton)** | `c7gn.medium`, `c7gn.large`, `c7gn.xlarge` | High-throughput 25–50 Gbps ENA XDP egress | `$0.05 / hr` |
| **x86_64 (Intel/AMD)** | `t3.small`, `t3.medium`, `c6i.large`, `c7i.large`, `m7i.large` | Standard x86_64 VPC deployments | `$0.05 / hr` |

---

## Categories & Search Keywords

- **Primary Category:** `Networking` → `Network Infrastructure`
- **Secondary Category:** `Security` → `Network & Infrastructure Security`
- **Search Keywords *(196 / 250 chars)*:**
  ```text
  nat gateway, egress firewall, tls sni, dns firewall, xdp, ebpf, rust, wireguard, graviton, arm64, high availability, multi-az, zero trust, network firewall, aws nat alternative, immutable os
  ```

---

## Usage Instructions *(Mandatory AWS Marketplace Portal Field)*

```markdown
### Quick Start (Recommended: 1-Click CloudFormation 2-AZ HA Stack)
Launch Velox OS using the attached CloudFormation template (`velox-os-ha-vpc.yaml`), which automatically creates:
- Two dedicated NAT ENIs with `SourceDestCheck: false` and Elastic IPs across two Availability Zones
- Private route tables routing `0.0.0.0/0` through each AZ's local Velox OS ENI
- A least-privilege IAM Instance Profile scoped strictly to `ec2:ReplaceRoute` on those two private route tables
- IMDSv2 enforcement (`HttpTokens: required`, `HopLimit: 1`)

### Manual EC2 Launch (`user-data` Configuration)
Velox OS has **no SSH daemon and no interactive shell**. Configure it declaratively via EC2 `user-data` (key: value format):

    nat_mode: hairpin
    default_deny_domains: 1
    allow_domains: api.openai.com,*.github.com,*.amazonaws.com
    deny_domains: blocked.github.com
    api_token: <strong-random-bearer-token>
    ha_peer: <peer-private-ip>:9090
    ha_peer_rtb: rtb-xxxxxxxx
    ha_my_rtb: rtb-yyyyyyyy
    ha_region: us-east-1

*Note:* Disable **Source/Destination Check** on the EC2 instance's ENI and ensure your Security Group allows VPC CIDR traffic and TCP port `9090` from your monitoring/admin CIDR.

### Verification & Monitoring (`:9090`)
- Health & Status: `curl http://<velox-private-ip>:9090/healthz`
- Prometheus Metrics: `curl http://<velox-private-ip>:9090/metrics`
- Live Policy Update (requires `api_token`; locked read-only `HTTP 403` when omitted):
  - Allow domain: `curl -X POST http://<velox-private-ip>:9090/domains/allow/api.stripe.com -H "Authorization: Bearer <token>"`
  - Deny domain: `curl -X POST http://<velox-private-ip>:9090/domains/deny/blocked.github.com -H "Authorization: Bearer <token>"`
  - Block IPv4: `curl -X POST http://<velox-private-ip>:9090/block/198.51.100.10 -H "Authorization: Bearer <token>"`
- Boot diagnostics are streamed cleanly to the **EC2 Serial Console / System Log**.
```

---

## Support & Refund Policy

- **Support Contact:** `support@yourdomain.com` (replace with your verified domain before publishing)
- **Support SLA:** Email support with 1-business-day response for configuration, Terraform/CloudFormation HA templates, and security updates.
- **Refund Policy:** Hourly AWS Marketplace subscriptions are billed per hour via AWS with zero upfront commitment and can be canceled at any time by terminating the EC2 instances.
