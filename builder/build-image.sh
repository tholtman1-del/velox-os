#!/usr/bin/env bash
set -euo pipefail

ARCH_TARGET="${ARCH_TARGET:-arm64}"
OUT_DIR="/workspace/build/${ARCH_TARGET}"
ROOTFS_DIR="${OUT_DIR}/rootfs"

if [[ "${ARCH_TARGET}" == "arm64" ]]; then
  RUST_TARGET="aarch64-unknown-linux-musl"
else
  RUST_TARGET="x86_64-unknown-linux-musl"
fi

mkdir -p "${OUT_DIR}"

echo "==> [1/3] Compiling Rust eBPF/XDP data plane (velox-ebpf -> bpfel-unknown-none)..."
(
  cd /workspace/crates/velox-ebpf
  cargo +nightly build \
    --target=bpfel-unknown-none \
    -Z build-std=core \
    --release
)
EBPF_OBJ="/workspace/crates/velox-ebpf/target/bpfel-unknown-none/release/velox-ebpf"
ls -lh "${EBPF_OBJ}"

echo "==> [2/3] Compiling static musl Rust PID 1 (velox-init -> ${RUST_TARGET})..."
export VELOX_EBPF_PATH="${EBPF_OBJ}"

# Configure C cross-compiler cleanly when cross-building musl targets (e.g., x86_64 on arm64 host for `ring`)
HOST_ARCH="$(uname -m)"
if [[ "${ARCH_TARGET}" == "x86_64" && "${HOST_ARCH}" != "x86_64" ]]; then
  export CC_x86_64_unknown_linux_musl="x86_64-linux-gnu-gcc"
  export AR_x86_64_unknown_linux_musl="x86_64-linux-gnu-ar"
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="rust-lld"
fi

cargo build \
  --manifest-path /workspace/Cargo.toml \
  -p velox-init \
  --target "${RUST_TARGET}" \
  --release

INIT_BIN="/workspace/target/${RUST_TARGET}/release/velox-init"
ls -lh "${INIT_BIN}"
command -v file >/dev/null 2>&1 && file "${INIT_BIN}" || true

echo "==> [3/3] Assembling zero-bloat immutable initramfs + EROFS rootfs..."
rm -rf "${ROOTFS_DIR}"
mkdir -p "${ROOTFS_DIR}"/{proc,sys,dev,etc,run,tmp,sys/fs/bpf}
cp "${INIT_BIN}" "${ROOTFS_DIR}/init"
chmod 0755 "${ROOTFS_DIR}/init"

(
  cd "${ROOTFS_DIR}"
  find . -print0 | sort -z | cpio --null --create --format=newc --owner=0:0 2>/dev/null | zstd -19 -T0 > "${OUT_DIR}/initramfs.cpio.zst"
)

mkfs.erofs -zlz4hc "${OUT_DIR}/rootfs.erofs" "${ROOTFS_DIR}" >/dev/null

ls -lh "${OUT_DIR}/initramfs.cpio.zst" "${OUT_DIR}/rootfs.erofs"
echo "==> OS image ready in ${OUT_DIR}"
