# Velox OS v0.5.0 — Security Architecture & SBOM Dossier

Generated: `2026-11-29T20:17:47Z` | CycloneDX 1.5 SBOM: [`sbom-velox-os-v0.5.0.cdx.json`](sbom-velox-os-v0.5.0.cdx.json)

## 1. Attack-Surface Elimination (AWS Marketplace Security Review Summary)

Velox OS is a **single-purpose, immutable, read-only cloud network appliance** designed from scratch to eliminate traditional Linux distribution CVEs:

| Security Control | Velox OS Implementation |
| :--- | :--- |
| **SSH Daemon / Remote Shell** | **None.** Zero `sshd`, zero `bash`/`sh`/`busybox`, zero interactive login accounts, zero hardcoded credentials or SSH keys. |
| **OS Package Manager & Shared Libs** | **0 OS packages.** Single static `musl` Rust PID 1 binary (`/init`). Zero `glibc`, zero `OpenSSL`, zero `apt`/`apk`/`rpm`, zero `systemd`. |
| **Kernel Hardening** | Mainline Linux **`6.12.119` LTS** built from `tinyconfig` with **`CONFIG_MODULES=n`** (no runtime kernel module loading possible). |
| **Root Filesystem** | Read-only immutable **EROFS** (`rootfs.erofs`) + compressed `initramfs`; GPT FAT32 UEFI ESP boots directly via `systemd-boot`. |
| **AWS Metadata Protection** | **IMDSv2 strictly required** (`--imds-support v2.0`, `http_tokens = required`, `hop_limit = 1`). |
| **Control-Plane API Security (`:9090`)** | Mutating endpoints (`POST`/`DELETE`) are **locked read-only (`HTTP 403`) by default**. Enabling writes requires `api_token` via IMDSv2 `user-data` verified with **constant-time** Bearer-token comparison (`HTTP 401` on invalid/missing token). |
| **Cryptography & TLS** | 100% pure-Rust memory-safe **TLS 1.3** (`rustls` + `webpki-roots`) and **AWS SigV4** (`ring` SHA-256 / HMAC-SHA256) — zero OpenSSL/C TLS libraries. |
| **IAM Least Privilege (Multi-AZ HA)** | Optional IAM Instance Profile grants **only** `ec2:ReplaceRoute` scoped strictly to the private VPC route table ARNs. |

## 2. Core System Components

| Component | Version | Role / Scope |
| :--- | :--- | :--- |
| **Linux Kernel (Monolithic LTS)** | `6.12.119` | `CONFIG_MODULES=n`; AWS ENA (XDP + 9001 MTU), NVMe, WireGuard, BPF/XDP, EROFS, TCP BBR, VirtIO |
| **UEFI Bootloader (`systemd-boot-efi`)** | `255.4-1ubuntu8.19` | `BOOTAA64.EFI` (ARM64 Graviton) and `BOOTX64.EFI` (x86_64 Intel/AMD) |
| **Velox PID 1 (`velox-init`)** | `0.5.0` | Static `musl` Rust binary compiled with `rustc 1.100.1 (20ddd0171 2026-11-25)` |
| **Velox XDP Fast-Path (`velox-ebpf`)** | `0.5.0` | 17 KB verified Aya eBPF/XDP ELF embedded inside `/init` |
| **Pinned Rust Crates (`Cargo.lock`)** | **65 crates** | Full locked dependency inventory in [`sbom-velox-os-v0.5.0.cdx.json`](sbom-velox-os-v0.5.0.cdx.json) |

## 3. Release Artifact SHA-256 Checksums

| Architecture | Artifact | Size | SHA-256 |
| :--- | :--- | ---: | :--- |
| `arm64` | `build/arm64/vmlinuz` | 9.72 MiB | `a10747ad75a77e3eddeb8cb9de88f65ea32eb8aad9f1be3f2f68e20e343edfce` |
| `arm64` | `build/arm64/initramfs.cpio.zst` | 1002.2 KiB | `daa4d72ef4e094c2627ed68a89ea6b16622f4245e98a76d562682a79790dde66` |
| `arm64` | `build/arm64/rootfs.erofs` | 1.47 MiB | `c2eaef76dfdb0af9f2d8cb71604904e721e3f2b60f0c3c5b3d0ad8088accd8e0` |
| `arm64` | `build/arm64/velox-arm64.raw` | 64.00 MiB | `f8f4cb49b7518d6d5b9bed09dacfad14335693d24a647c5cafdfe95eb6173978` |
| `x86_64` | `build/x86_64/vmlinuz` | 3.90 MiB | `353f1a019af43a675c00ee616a9a2cb0c31713b7f98107a0df0c0c2b22caa954` |
| `x86_64` | `build/x86_64/initramfs.cpio.zst` | 1.04 MiB | `57246618eb0377f8cfb47504d9f33d5b0bac59e65eb19abd436bb347058f8020` |
| `x86_64` | `build/x86_64/rootfs.erofs` | 1.58 MiB | `4575522637c36b1ede2f517962018930d9088b9c2ef92198cb9be4c44ec347d9` |
| `x86_64` | `build/x86_64/velox-x86_64.raw` | 64.00 MiB | `a1088bdd71a5518a897d0bcd110d02627570ec0d18dc55e38337d578042a899b` |

## 4. Pinned Rust Dependency Summary

| Crate | Version | Scope |
| :--- | :--- | :--- |
| `anyhow` | `1.0.105` | `kernel-xdp-ebpf` |
| `assert_matches` | `1.5.0` | `userspace-init` |
| `aya` | `0.16.0` | `userspace-init` |
| `aya-build` | `0.2.1` | `kernel-xdp-ebpf` |
| `aya-ebpf` | `0.3.0` | `kernel-xdp-ebpf` |
| `aya-ebpf-bindings` | `0.3.0` | `kernel-xdp-ebpf` |
| `aya-ebpf-cty` | `0.4.0` | `kernel-xdp-ebpf` |
| `aya-ebpf-macros` | `0.4.0` | `kernel-xdp-ebpf` |
| `aya-obj` | `0.6.0` | `userspace-init` |
| `bitflags` | `2.13.2` | `userspace-init` |
| `bytes` | `1.12.2` | `userspace-init` |
| `camino` | `1.2.6` | `kernel-xdp-ebpf` |
| `cargo-platform` | `0.3.3` | `kernel-xdp-ebpf` |
| `cargo_metadata` | `0.23.1` | `kernel-xdp-ebpf` |
| `cc` | `1.12.0` | `userspace-init` |
| `cfg-if` | `1.0.5` | `userspace-init` |
| `crc32fast` | `1.5.6` | `userspace-init` |
| `equivalent` | `1.0.3` | `userspace-init` |
| `find-msvc-tools` | `0.1.16` | `userspace-init` |
| `foldhash` | `0.2.0` | `userspace-init` |
| `getrandom` | `0.2.17` | `userspace-init` |
| `hashbrown` | `0.17.2` | `userspace-init` |
| `indexmap` | `2.14.2` | `userspace-init` |
| `itoa` | `1.0.19` | `kernel-xdp-ebpf` |
| `libc` | `0.2.191` | `userspace-init, kernel-xdp-ebpf` |
| `log` | `0.4.35` | `userspace-init` |
| `memchr` | `2.8.3` | `userspace-init, kernel-xdp-ebpf` |
| `object` | `0.40.0` | `userspace-init` |
| `once_cell` | `1.21.4` | `userspace-init` |
| `proc-macro2` | `1.0.107` | `userspace-init, kernel-xdp-ebpf` |
| `quote` | `1.0.47` | `userspace-init, kernel-xdp-ebpf` |
| `ring` | `0.17.14` | `userspace-init` |
| `rustc_version` | `0.4.1` | `kernel-xdp-ebpf` |
| `rustls` | `0.23.46` | `userspace-init` |
| `rustls-pki-types` | `1.16.0` | `userspace-init` |
| `rustls-webpki` | `0.103.17` | `userspace-init` |
| `rustversion` | `1.0.23` | `kernel-xdp-ebpf` |
| `scopeguard` | `1.2.0` | `userspace-init` |
| `semver` | `1.0.28` | `kernel-xdp-ebpf` |
| `serde` | `1.0.229` | `kernel-xdp-ebpf` |
| `serde_core` | `1.0.229` | `kernel-xdp-ebpf` |
| `serde_derive` | `1.0.229` | `kernel-xdp-ebpf` |
| `serde_json` | `1.0.154` | `kernel-xdp-ebpf` |
| `shlex` | `2.0.1` | `userspace-init` |
| `subtle` | `2.6.1` | `userspace-init` |
| `syn` | `3.0.10` | `userspace-init, kernel-xdp-ebpf` |
| `thiserror` | `2.0.21` | `userspace-init, kernel-xdp-ebpf` |
| `thiserror-impl` | `2.0.21` | `userspace-init, kernel-xdp-ebpf` |
| `unicode-ident` | `1.0.27` | `userspace-init, kernel-xdp-ebpf` |
| `untrusted` | `0.9.0` | `userspace-init` |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `userspace-init` |
| `webpki-roots` | `1.0.12` | `userspace-init` |
| `which` | `8.0.6` | `kernel-xdp-ebpf` |
| `windows-sys` | `0.52.0` | `userspace-init` |
| `windows-targets` | `0.52.6` | `userspace-init` |
| `windows_aarch64_gnullvm` | `0.52.6` | `userspace-init` |
| `windows_aarch64_msvc` | `0.52.6` | `userspace-init` |
| `windows_i686_gnu` | `0.52.6` | `userspace-init` |
| `windows_i686_gnullvm` | `0.52.6` | `userspace-init` |
| `windows_i686_msvc` | `0.52.6` | `userspace-init` |
| `windows_x86_64_gnu` | `0.52.6` | `userspace-init` |
| `windows_x86_64_gnullvm` | `0.52.6` | `userspace-init` |
| `windows_x86_64_msvc` | `0.52.6` | `userspace-init` |
| `zeroize` | `1.9.2` | `userspace-init` |
| `zmij` | `1.0.23` | `kernel-xdp-ebpf` |

---
Regenerate anytime after building new release images with: `make sbom`
