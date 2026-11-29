# AWS Marketplace Seller Support — Pre-Submission Security Review Ticket

Open a case in the **AWS Marketplace Management Portal → Support** *before* (or immediately upon) submitting the Velox OS AMI for AWS's automated security scan. Because Velox OS intentionally removes `sshd`, shells, and OS package managers, pre-notifying the review team avoids automated false-positive rejections for unreachable SSH.

---

## Suggested Case Subject

```text
Pre-Submission Note for Immutable Zero-SSH Appliance AMI: Velox OS v0.4.0 (ARM64 & x86_64)
```

## Case Body (Copy & Fill In Bracketed Fields)

```text
Hello AWS Marketplace Security & Operations Team,

We are submitting our hardened cloud network appliance AMI, Velox OS v0.4.0 (ARM64 Graviton and x86_64 variants), for AWS Marketplace listing approval:

- Product / Seller Account ID: [YOUR_SELLER_ACCOUNT_ID]
- ARM64 AMI ID (us-east-1):    [ami-xxxxxxxxxxxxxxxxx]
- x86_64 AMI ID (us-east-1):   [ami-yyyyyyyyyyyyyyyyy]
- CloudFormation Template:     deploy/aws/cloudformation/velox-os-ha-vpc.yaml

### Important Architectural Note Regarding SSH & OS Scanning
Velox OS is a purpose-built, immutable, single-binary network appliance (NAT Gateway + TLS SNI/DNS Egress Firewall + WireGuard VPN + Multi-AZ HA Failover) designed with a minimal attack surface:
1. **No SSH daemon (`sshd`), no interactive shell (`bash`/`sh`), and no login users:** There are zero hardcoded credentials, zero baked SSH keys, and zero shell history.
2. **Zero OS packages & zero shared libraries:** Userspace consists solely of a single statically linked `musl` Rust PID 1 binary (`/init`) embedding an Aya eBPF/XDP ELF on a read-only EROFS root filesystem. There is no `apt`, `yum`, `dnf`, `apk`, `glibc`, or `OpenSSL`.
3. **Monolithic hardened Linux 6.12.119 LTS kernel:** Compiled from `tinyconfig` with `CONFIG_MODULES=n` (runtime module loading disabled), supporting UEFI boot (`--boot-mode uefi`), ENA (`--ena-support`), and IMDSv2 (`--imds-support v2.0`).
4. **Secure Declarative Management:** All configuration is supplied via EC2 IMDSv2 `user-data`. The local `:9090` control-plane API is read-only locked (`HTTP 403`) by default unless the customer explicitly supplies an `api_token` in `user-data` (validated via constant-time Bearer token comparison).

### How Reviewers Can Inspect & Verify the Running AMI
1. Launch the AMI (UEFI, ENA, IMDSv2 enabled) and inspect the **EC2 Console Output / Serial Console** — Velox OS logs boot time, XDP driver attachment (`DRV_MODE`), DHCP lease, and API auth state within ~1 second.
2. Query `GET http://<instance-ip>:9090/healthz` and `GET http://<instance-ip>:9090/metrics` for structured JSON health status and Prometheus counters.
3. Confirm unauthenticated mutating requests (`POST /domains/allow/example.com`) are rejected with `HTTP 403` (default read-only) or `HTTP 401` (when `api_token` is configured).

### Attached SBOM & Security Dossier
We have attached our CycloneDX 1.5 SBOM (`sbom-velox-os-v0.4.0.cdx.json`) and Security Dossier (`SECURITY_AND_SBOM.md`) enumerating:
- Exact mainline Linux kernel release (`6.12.119` LTS)
- Exact `systemd-boot-efi` bootloader version (`255.4-1ubuntu8.19`)
- All 65 locked Rust crate dependencies with SHA-256 digests (`Cargo.lock`)
- SHA-256 checksums of the exact ARM64 and x86_64 UEFI raw EBS disk images

Please let us know if the security review team needs any additional artifact or test walkthrough.

Best regards,
[YOUR_NAME / COMPANY]
[YOUR_SUPPORT_EMAIL]
```
