# Security Policy — Velox OS

## Immutable Security Architecture

Velox OS is engineered as a **zero-shell, zero-package-manager, read-only cloud network appliance**:

- **Zero SSH / Remote Shell**: No `sshd`, no `bash`/`sh`/`busybox`, no login users, no baked credentials or keys.
- **Zero OS Packages / Zero Shared Libraries**: Single statically linked `musl` Rust PID 1 binary (`/init`) with embedded Aya eBPF/XDP ELF on read-only EROFS. Zero `glibc`, zero `OpenSSL`, zero `systemd`.
- **Hardened Monolithic Linux 6.12 LTS Kernel**: Built from `tinyconfig` with `CONFIG_MODULES=n` (runtime kernel module loading disabled).
- **Strict AWS IMDSv2**: `--imds-support v2.0`, `HttpTokens = required`, `HopLimit = 1`.
- **Read-Only Control Plane by Default (`:9090`)**: All mutating endpoints (`POST`/`DELETE`) return `HTTP 403` unless `api_token` is supplied via IMDSv2 `user-data` (validated via constant-time Bearer-token comparison; `HTTP 401` on invalid/missing token). Read-only observability (`/healthz`, `/stats`, `/policy`, `/metrics`) never exposes credentials or tokens.
- **Pure-Rust Cryptography**: TLS 1.3 (`rustls` + Mozilla WebPKI roots) and AWS SigV4 (`ring` SHA-256 / HMAC-SHA256) with zero OpenSSL/C TLS libraries.

## Software Bill of Materials (SBOM)

Every release ships a reproducible CycloneDX 1.5 SBOM generated from exact lockfiles and SHA-256 artifact checksums via `make sbom`:
- `deploy/aws/marketplace/sbom-velox-os-v0.5.0.cdx.json`
- `deploy/aws/marketplace/SECURITY_AND_SBOM.md`

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected security vulnerabilities. Report them privately to the maintainer with:
1. Velox OS version & AMI ID / architecture (`arm64` or `x86_64`)
2. Reproduction steps or minimal packet / configuration payload
3. Potential impact assessment

Confirmed security issues are patched by releasing a fresh immutable AMI image with updated Linux 6.12 LTS kernel / Rust crate versions and a regenerated CycloneDX SBOM.
