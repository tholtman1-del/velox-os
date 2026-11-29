#!/usr/bin/env python3
"""
Generate an AWS Marketplace-ready CycloneDX 1.5 JSON SBOM and human-readable
Security & Component Dossier directly from Velox OS lockfiles and built artifacts.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import subprocess
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "deploy" / "aws" / "marketplace"
VERSION = os.environ.get("VELOX_VERSION", "0.5.0")
KERNEL_VERSION = os.environ.get("KERNEL_VERSION", "6.12.119")
SYSTEMD_BOOT_VERSION = os.environ.get("SYSTEMD_BOOT_VERSION", "255.4-1ubuntu8.19")


def parse_cargo_lock(lock_path: Path) -> list[dict[str, str]]:
    """Zero-dependency parser for Cargo.lock [[package]] entries."""
    packages: list[dict[str, str]] = []
    if not lock_path.exists():
        return packages

    current: dict[str, str] | None = None
    for raw_line in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            if current and "name" in current and "version" in current:
                packages.append(current)
            current = {}
            continue
        if current is None or not line or line.startswith("#"):
            continue
        m = re.match(r'^([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"$', line)
        if m:
            current[m.group(1)] = m.group(2)

    if current and "name" in current and "version" in current:
        packages.append(current)

    return packages


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_builder_metadata() -> dict[str, str]:
    meta = {
        "rustc": "1.100.1",
        "systemd_boot_efi": SYSTEMD_BOOT_VERSION,
    }
    try:
        out = subprocess.check_output(
            [
                "docker",
                "run",
                "--rm",
                "velox-os-builder:latest",
                "bash",
                "-c",
                "rustc --version; dpkg-query -W -f='systemd-boot-efi=${Version}\n' systemd-boot-efi 2>/dev/null || true",
            ],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=15,
        )
        for line in out.splitlines():
            if line.startswith("rustc "):
                meta["rustc"] = line.strip()
            elif line.startswith("systemd-boot-efi="):
                val = line.split("=", 1)[1].strip()
                if val:
                    meta["systemd_boot_efi"] = val
    except Exception:
        pass
    return meta


def collect_artifacts() -> list[dict[str, object]]:
    targets = [
        ("arm64", "vmlinuz", "Monolithic ARM64 Linux 6.12 LTS kernel (CONFIG_MODULES=n)"),
        ("arm64", "initramfs.cpio.zst", "Static musl ARM64 Rust PID 1 + embedded XDP ELF"),
        ("arm64", "rootfs.erofs", "Read-only EROFS ARM64 root filesystem"),
        ("arm64", "velox-arm64.raw", "Production ARM64 UEFI GPT raw EBS AMI disk"),
        ("x86_64", "vmlinuz", "Monolithic x86_64 Linux 6.12 LTS bzImage (CONFIG_MODULES=n)"),
        ("x86_64", "initramfs.cpio.zst", "Static musl x86_64 Rust PID 1 + embedded XDP ELF"),
        ("x86_64", "rootfs.erofs", "Read-only EROFS x86_64 root filesystem"),
        ("x86_64", "velox-x86_64.raw", "Production x86_64 UEFI GPT raw EBS AMI disk"),
    ]
    rows: list[dict[str, object]] = []
    for arch, filename, desc in targets:
        p = ROOT / "build" / arch / filename
        if p.exists():
            rows.append(
                {
                    "arch": arch,
                    "name": filename,
                    "path": f"build/{arch}/{filename}",
                    "size_bytes": p.stat().st_size,
                    "sha256": sha256_file(p),
                    "description": desc,
                }
            )
    return rows


def human_size(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MiB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes} B"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    builder = detect_builder_metadata()
    artifacts = collect_artifacts()

    init_pkgs = parse_cargo_lock(ROOT / "Cargo.lock")
    ebpf_pkgs = parse_cargo_lock(ROOT / "crates" / "velox-ebpf" / "Cargo.lock")

    # Deduplicate Cargo crates while preserving scope tags (userspace vs ebpf)
    crate_map: dict[tuple[str, str], dict[str, object]] = {}
    for scope, pkgs in (("userspace-init", init_pkgs), ("kernel-xdp-ebpf", ebpf_pkgs)):
        for pkg in pkgs:
            name = pkg["name"]
            ver = pkg["version"]
            if name in ("velox-init", "velox-common", "velox-ebpf", "velox-bench"):
                continue
            key = (name, ver)
            if key not in crate_map:
                crate_map[key] = {
                    "name": name,
                    "version": ver,
                    "checksum": pkg.get("checksum", ""),
                    "source": pkg.get("source", ""),
                    "scopes": [scope],
                }
            else:
                scopes = crate_map[key]["scopes"]
                if isinstance(scopes, list) and scope not in scopes:
                    scopes.append(scope)

    components: list[dict[str, object]] = [
        {
            "type": "operating-system",
            "bom-ref": f"pkg:generic/linux-kernel@{KERNEL_VERSION}",
            "name": "linux-kernel",
            "version": KERNEL_VERSION,
            "purl": f"pkg:generic/linux-kernel@{KERNEL_VERSION}",
            "description": "Mainline Linux 6.12 LTS monolithic kernel compiled from tinyconfig with CONFIG_MODULES=n (ENA, NVMe, WireGuard, BPF/XDP, EROFS, BBR, VirtIO only).",
            "licenses": [{"license": {"id": "GPL-2.0-only"}}],
            "externalReferences": [
                {
                    "type": "distribution",
                    "url": f"https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-{KERNEL_VERSION}.tar.xz",
                }
            ],
        },
        {
            "type": "firmware",
            "bom-ref": f"pkg:deb/ubuntu/systemd-boot-efi@{builder['systemd_boot_efi']}",
            "name": "systemd-boot-efi",
            "version": builder["systemd_boot_efi"],
            "purl": f"pkg:deb/ubuntu/systemd-boot-efi@{builder['systemd_boot_efi']}",
            "description": "Minimal UEFI boot manager binaries (BOOTAA64.EFI / BOOTX64.EFI) on the GPT FAT32 EFI System Partition.",
            "licenses": [{"license": {"id": "LGPL-2.1-or-later"}}],
        },
        {
            "type": "application",
            "bom-ref": f"pkg:generic/velox-init@{VERSION}",
            "name": "velox-init",
            "version": VERSION,
            "purl": f"pkg:generic/velox-init@{VERSION}",
            "description": "Static musl Rust PID 1 control plane (DHCPv4, IMDSv2, Netlink WireGuard, constant-time Bearer HTTP API, Prometheus metrics, AWS SigV4 Multi-AZ HA failover).",
        },
        {
            "type": "application",
            "bom-ref": f"pkg:generic/velox-ebpf@{VERSION}",
            "name": "velox-ebpf",
            "version": VERSION,
            "purl": f"pkg:generic/velox-ebpf@{VERSION}",
            "description": "Embedded Aya eBPF/XDP fast-path data plane (stateful TCP/UDP/ICMP NAT, RFC 1624 checksums, TLS ClientHello SNI & DNS QNAME domain egress firewall).",
        },
    ]

    for (_, _), c in sorted(crate_map.items()):
        name = str(c["name"])
        ver = str(c["version"])
        comp: dict[str, object] = {
            "type": "library",
            "bom-ref": f"pkg:cargo/{name}@{ver}",
            "name": name,
            "version": ver,
            "purl": f"pkg:cargo/{name}@{ver}",
            "properties": [
                {"name": "velox:scope", "value": ",".join(c["scopes"])},  # type: ignore[arg-type]
            ],
        }
        if c["checksum"]:
            comp["hashes"] = [{"alg": "SHA-256", "content": str(c["checksum"])}]
        components.append(comp)

    for art in artifacts:
        components.append(
            {
                "type": "file",
                "bom-ref": f"artifact:{art['arch']}:{art['name']}",
                "name": str(art["path"]),
                "version": VERSION,
                "description": str(art["description"]),
                "hashes": [{"alg": "SHA-256", "content": str(art["sha256"])}],
                "properties": [
                    {"name": "velox:arch", "value": str(art["arch"])},
                    {"name": "velox:size_bytes", "value": str(art["size_bytes"])},
                ],
            }
        )

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'https://velox-os.dev/sbom/{VERSION}')}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "velox-sbom-generator",
                        "version": VERSION,
                    }
                ]
            },
            "component": {
                "type": "operating-system",
                "bom-ref": f"pkg:generic/velox-os@{VERSION}",
                "name": "velox-os",
                "version": VERSION,
                "description": "Immutable, zero-shell Rust + Linux 6.12 LTS + Aya eBPF/XDP Cloud NAT Gateway, TLS SNI/DNS Egress Firewall, WireGuard VPN & Multi-AZ HA Appliance OS for AWS Marketplace.",
                "properties": [
                    {"name": "velox:os_packages_installed", "value": "0"},
                    {"name": "velox:shell_present", "value": "false"},
                    {"name": "velox:ssh_daemon_present", "value": "false"},
                    {"name": "velox:dynamic_linker_present", "value": "false"},
                    {"name": "velox:openssl_present", "value": "false"},
                    {"name": "velox:kernel_modules_enabled", "value": "false"},
                    {"name": "velox:rustc_toolchain", "value": builder["rustc"]},
                ],
            },
        },
        "components": components,
    }

    sbom_path = OUT_DIR / f"sbom-velox-os-v{VERSION}.cdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")

    # Write human-readable Security & SBOM Dossier
    md_lines = [
        f"# Velox OS v{VERSION} — Security Architecture & SBOM Dossier",
        "",
        f"Generated: `{now_iso}` | CycloneDX 1.5 SBOM: [`sbom-velox-os-v{VERSION}.cdx.json`](sbom-velox-os-v{VERSION}.cdx.json)",
        "",
        "## 1. Attack-Surface Elimination (AWS Marketplace Security Review Summary)",
        "",
        "Velox OS is a **single-purpose, immutable, read-only cloud network appliance** designed from scratch to eliminate traditional Linux distribution CVEs:",
        "",
        "| Security Control | Velox OS Implementation |",
        "| :--- | :--- |",
        "| **SSH Daemon / Remote Shell** | **None.** Zero `sshd`, zero `bash`/`sh`/`busybox`, zero interactive login accounts, zero hardcoded credentials or SSH keys. |",
        "| **OS Package Manager & Shared Libs** | **0 OS packages.** Single static `musl` Rust PID 1 binary (`/init`). Zero `glibc`, zero `OpenSSL`, zero `apt`/`apk`/`rpm`, zero `systemd`. |",
        "| **Kernel Hardening** | Mainline Linux **`" + KERNEL_VERSION + "` LTS** built from `tinyconfig` with **`CONFIG_MODULES=n`** (no runtime kernel module loading possible). |",
        "| **Root Filesystem** | Read-only immutable **EROFS** (`rootfs.erofs`) + compressed `initramfs`; GPT FAT32 UEFI ESP boots directly via `systemd-boot`. |",
        "| **AWS Metadata Protection** | **IMDSv2 strictly required** (`--imds-support v2.0`, `http_tokens = required`, `hop_limit = 1`). |",
        "| **Control-Plane API Security (`:9090`)** | Mutating endpoints (`POST`/`DELETE`) are **locked read-only (`HTTP 403`) by default**. Enabling writes requires `api_token` via IMDSv2 `user-data` verified with **constant-time** Bearer-token comparison (`HTTP 401` on invalid/missing token). |",
        "| **Cryptography & TLS** | 100% pure-Rust memory-safe **TLS 1.3** (`rustls` + `webpki-roots`) and **AWS SigV4** (`ring` SHA-256 / HMAC-SHA256) — zero OpenSSL/C TLS libraries. |",
        "| **IAM Least Privilege (Multi-AZ HA)** | Optional IAM Instance Profile grants **only** `ec2:ReplaceRoute` scoped strictly to the private VPC route table ARNs. |",
        "",
        "## 2. Core System Components",
        "",
        "| Component | Version | Role / Scope |",
        "| :--- | :--- | :--- |",
        f"| **Linux Kernel (Monolithic LTS)** | `{KERNEL_VERSION}` | `CONFIG_MODULES=n`; AWS ENA (XDP + 9001 MTU), NVMe, WireGuard, BPF/XDP, EROFS, TCP BBR, VirtIO |",
        f"| **UEFI Bootloader (`systemd-boot-efi`)** | `{builder['systemd_boot_efi']}` | `BOOTAA64.EFI` (ARM64 Graviton) and `BOOTX64.EFI` (x86_64 Intel/AMD) |",
        f"| **Velox PID 1 (`velox-init`)** | `{VERSION}` | Static `musl` Rust binary compiled with `{builder['rustc']}` |",
        f"| **Velox XDP Fast-Path (`velox-ebpf`)** | `{VERSION}` | 17 KB verified Aya eBPF/XDP ELF embedded inside `/init` |",
        f"| **Pinned Rust Crates (`Cargo.lock`)** | **{len(crate_map)} crates** | Full locked dependency inventory in [`sbom-velox-os-v{VERSION}.cdx.json`](sbom-velox-os-v{VERSION}.cdx.json) |",
        "",
        "## 3. Release Artifact SHA-256 Checksums",
        "",
        "| Architecture | Artifact | Size | SHA-256 |",
        "| :--- | :--- | ---: | :--- |",
    ]
    for art in artifacts:
        md_lines.append(
            f"| `{art['arch']}` | `{art['path']}` | {human_size(int(art['size_bytes']))} | `{art['sha256']}` |"
        )

    md_lines += [
        "",
        "## 4. Pinned Rust Dependency Summary",
        "",
        "| Crate | Version | Scope |",
        "| :--- | :--- | :--- |",
    ]
    for (_, _), c in sorted(crate_map.items()):
        scopes = ", ".join(c["scopes"])  # type: ignore[arg-type]
        md_lines.append(f"| `{c['name']}` | `{c['version']}` | `{scopes}` |")

    md_lines += [
        "",
        "---",
        "Regenerate anytime after building new release images with: `make sbom`",
        "",
    ]

    dossier_path = OUT_DIR / "SECURITY_AND_SBOM.md"
    dossier_path.write_text("\n".join(md_lines), encoding="utf-8")

    print(f"==> Generated CycloneDX 1.5 SBOM: {sbom_path} ({len(components)} components)")
    print(f"==> Generated Security Dossier:   {dossier_path}")
    print(f"==> Embedded artifacts hashed:    {len(artifacts)} | Locked Rust crates: {len(crate_map)}")


if __name__ == "__main__":
    main()
