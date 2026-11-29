![Velox OS — Replace AWS NAT Gateway & Network Firewall with 95% Lower Egress Cost](assets/velox-os-banner.jpg)

# Velox OS (v0.5.0)

An immutable, hyper-stripped cloud network appliance OS (**Linux 6.12 LTS + 100% Rust PID 1 + Rust `Aya` eBPF/XDP**) built for **AWS Graviton ARM64** (`t4g`, `c7g`, `c7gn`) and **x86_64** (`c6i`, `c7i`, `m7i`, `t3`) — replacing **AWS NAT Gateway** and **AWS Network Firewall** at up to **95%+ lower monthly cost** with **$0/GB** NAT & firewall data fees.

## Highlights

- **Multi-Arch Monolithic Hyper-Stripped Kernels (`9.7 MB` arm64 / `3.9 MB` x86_64)**: Built from `tinyconfig` (`CONFIG_MODULES=n`, `-O2`, full SLUB) with *only* AWS Nitro essentials (`ENA` with native `DRV_MODE` XDP auto-tuning, `NVMe`, `WireGuard`, `BPF/XDP`, `EROFS`, `TCP BBR`, `VirtIO`).
- **Zero-Bloat Immutable Userspace (`~1.0 MB` `initramfs.cpio.zst`)**: Single static `musl` Rust PID 1 (`/init`) embedding the `19 KB` XDP ELF and pure-Rust TLS 1.3 (`rustls` + `ring`). **0 OS packages**, zero `bash`, zero `sshd`, zero `systemd`, zero OpenSSL, zero shared libraries → near-zero CVE surface.
- **Line-Rate XDP NAT + Domain Egress Firewall (`crates/velox-ebpf`)**:
  - Stateful TCP / UDP / ICMP SNAT & DNAT (**131,072-flow** `LruHashMap` conntrack, **lock-free 64-CPU disjoint ephemeral port allocator**, RFC 1624 incremental checksums, and **in-kernel TCP SYN MSS clamping** preventing AWS jumbo-frame MTU blackholes).
  - Supports both **AWS Single-ENI Hairpin (`XDP_TX`)** and **Dual-NIC Gateway (`XDP_REDIRECT` via `DevMap`)** — 99.9999%+ of forwarded traffic never enters the Linux host stack.
  - **In-Kernel Zero-Trust Egress Firewall**: TLS ClientHello SNI and UDP:53 DNS QNAME inspection (`bpf_xdp_load_bytes`) with O(1) exact and `*.wildcard.com` matching + live zero-restart HTTP hot-reload.
- **Built-In Multi-AZ AWS Route-Table HA Failover (`crates/velox-init/src/ha.rs`)**:
  - Active/Active Multi-AZ peer `/healthz` monitor with automatic sub-second route-table takeover and failback.
  - Pure-Rust **AWS SigV4** (`ring` SHA-256/HMAC-SHA256) + **TLS 1.3** (`rustls` + Mozilla WebPKI roots) invoking `ec2:ReplaceRoute` with auto-refreshed IMDSv2 IAM STS credentials — zero AWS CLI / Python / Lambda required.
- **Hardened Control Plane (`crates/velox-init`)**:
  - **Constant-Time Bearer-Token Auth + Read-Only-by-Default Security**: Mutating `:9090` endpoints (`POST`/`DELETE`) require `Authorization: Bearer <token>` (`401` on missing/invalid token) and default to **read-only locked (`403`)** when no token is configured. Read-only observability (`/healthz`, `/stats`, `/policy`, `/metrics`) never leaks tokens.
  - Pure-Rust **RFC 2131 DHCPv4** client + **background lease renewal daemon** (`velox_dhcp_renewals_total`), automatic **AWS IMDSv2** VPC CIDR & `user-data` discovery (with Nitro cold-start `ECONNREFUSED` resilience), automatic next-hop **ARP MAC** resolution, and pure-Rust **Netlink WireGuard** (`wg0`).
- **Real AWS Nitro Benchmarks**: See [BENCHMARKS.md](BENCHMARKS.md) — on identical **`c7gn.large`** instances vs. Amazon Linux 2023 (`nftables`), Velox OS uses **5.7× less RAM** (`56 MB` vs `320 MB`), **0 vs 498 packages**, boots **8×–200× faster**, and pushes **+34.4% higher 64B UDP NAT PPS (`1.94 Mpps` vs `1.44 Mpps`)** and **16.66 Gbps** stateful TCP NAT on 1 XDP RX core (`0` NAT errors across 40.7M packets).

## Local Build & Test Suite (macOS / Linux)

```bash
# 1. Build both ARM64 (Graviton) & x86_64 (Intel/AMD) kernels, OS images & 64 MB UEFI EBS disks
make all-multiarch          # or `make all` (arm64) / `make all ARCH=x86_64`

# 2. Fast ARM64 boot + live XDP + Prometheus smoke test (~1.3s)
make smoke-test

# 3. Full Virtual VPC Lab (Dual-NIC XDP_REDIRECT + AWS Hairpin XDP_TX,
#    TCP/UDP/ICMP NAT, RFC checksums, TLS SNI & DNS allow/block, 2,000-pkt burst)
make vpc-lab

# 4. Real ARM64 UEFI + NVMe boot test (verifies GPT EBS disk + DHCPv4 + WireGuard + XDP)
make test-uefi

# 5. Live Bearer-token API auth + simulated Multi-AZ AWS SigV4 EC2 ReplaceRoute failover test
make test-auth-ha

# 6. Live x86_64 QEMU boot + production x86_64 UEFI NVMe EBS disk & read-only security test
make test-x86_64

# 7. Generate CycloneDX 1.5 SBOM + Security Dossier for AWS Marketplace review
make sbom

# 8. Head-to-head benchmark vs Alpine Linux 3.21 nftables NAT -> writes BENCHMARKS.md
make benchmark
```

## Quick Deploy on AWS (Pre-Built Images on GitHub Releases)

Pre-built **ARM64 (AWS Graviton)** (`5.4 MB`) and **x86_64** (`5.0 MB`) UEFI disk images are attached to [**GitHub Releases (`v0.5.0`)**](https://github.com/tholtman1-del/velox-os/releases/tag/v0.5.0) — import a private AMI into **any AWS region** in ~1 minute without building locally (full guide & checksums in [deploy/aws/COMMUNITY_AMIS.md](deploy/aws/COMMUNITY_AMIS.md)):

```bash
# 1. Download & decompress the pre-built ARM64 Graviton UEFI disk (or replace arm64 with x86_64)
curl -fSL https://github.com/tholtman1-del/velox-os/releases/download/v0.5.0/velox-os-v0.5.0-arm64.raw.gz \
  | gunzip > velox-arm64.raw

# 2. One-time AWS pre-flight setup (private encrypted S3 staging bucket + vmimport IAM role)
S3_BUCKET=your-s3-bucket AWS_REGION=us-east-1 ./deploy/aws/setup-vmimport.sh

# 3. Import into your AWS account as a private UEFI ENA IMDSv2 AMI (auto-cleans staging object)
DISK_IMG=./velox-arm64.raw S3_BUCKET=your-s3-bucket AWS_REGION=us-east-1 ./deploy/aws/publish-ami.sh
# Or build from source instead (`make all-multiarch`) and run `./deploy/aws/publish-ami.sh` directly.

# 4. Deploy a 2-AZ High-Availability VPC (auto-discovers your imported AMI in the target region)
cd deploy/aws/terraform
terraform init
terraform apply \
  -var="aws_region=us-east-1" \
  -var="api_token=$(openssl rand -hex 24)"
```

### AWS Marketplace Submission Package (`deploy/aws/`)
- [MARKETPLACE_CHECKLIST.md](deploy/aws/MARKETPLACE_CHECKLIST.md) — Step-by-step seller onboarding, AMI scan & launch checklist
- [marketplace/LISTING_COPY.md](deploy/aws/marketplace/LISTING_COPY.md) — Copy-paste AWS Marketplace Portal title, highlights, pricing table & usage instructions
- [marketplace/AWS_REVIEW_SUPPORT_TICKET.md](deploy/aws/marketplace/AWS_REVIEW_SUPPORT_TICKET.md) — Pre-submission AWS Security Review note for zero-SSH immutable AMIs
- [marketplace/SECURITY_AND_SBOM.md](deploy/aws/marketplace/SECURITY_AND_SBOM.md) & [sbom-velox-os-v0.5.0.cdx.json](deploy/aws/marketplace/sbom-velox-os-v0.5.0.cdx.json) — CycloneDX 1.5 SBOM (77 components, SHA-256 artifact checksums)
- [cloudformation/velox-os-ha-vpc.yaml](deploy/aws/cloudformation/velox-os-ha-vpc.yaml) — 1-Click AWS Marketplace CloudFormation 2-AZ HA Delivery Option
- [marketplace/verify-aws-live.sh](deploy/aws/marketplace/verify-aws-live.sh) — Automated post-deploy AWS Nitro ENA XDP, auth & SNI verifier
- [marketplace/logo.svg](deploy/aws/marketplace/logo.svg) — Vector square product logo
