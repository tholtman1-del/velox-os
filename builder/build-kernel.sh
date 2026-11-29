#!/usr/bin/env bash
set -euo pipefail

KERNEL_VERSION="${KERNEL_VERSION:-6.12.119}"
ARCH_TARGET="${ARCH_TARGET:-arm64}"
# Build inside a native Linux filesystem (Docker volume) to avoid macOS case-insensitive FS issues and maximize speed.
CACHE_DIR="${KERNEL_CACHE_DIR:-/var/cache/velox-kernel}"
OUT_DIR="/workspace/build/${ARCH_TARGET}"
SRC_DIR="${CACHE_DIR}/linux-${KERNEL_VERSION}"
BUILD_DIR="${CACHE_DIR}/obj-${ARCH_TARGET}"
TARBALL="${CACHE_DIR}/linux-${KERNEL_VERSION}.tar.xz"
CFG_FRAGMENT="/workspace/builder/configs/velox-${ARCH_TARGET}.config"

mkdir -p "${CACHE_DIR}" "${OUT_DIR}" "${BUILD_DIR}"

if [[ ! -f "${TARBALL}" && -f "/workspace/.cache/kernel/linux-${KERNEL_VERSION}.tar.xz" ]]; then
  cp "/workspace/.cache/kernel/linux-${KERNEL_VERSION}.tar.xz" "${TARBALL}"
fi

if [[ ! -f "${TARBALL}" ]]; then
  echo "==> Downloading Linux ${KERNEL_VERSION} LTS..."
  curl -fL "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz" -o "${TARBALL}.part"
  mv "${TARBALL}.part" "${TARBALL}"
fi

if [[ ! -d "${SRC_DIR}" ]]; then
  echo "==> Extracting Linux ${KERNEL_VERSION}..."
  tar -xf "${TARBALL}" -C "${CACHE_DIR}"
fi

# Clean in-tree artifacts if an earlier build ran directly in SRC_DIR before O= separation
if [[ -f "${SRC_DIR}/.config" ]]; then
  echo "==> Cleaning legacy in-tree config so out-of-tree multi-arch builds stay isolated..."
  make -C "${SRC_DIR}" mrproper >/dev/null
fi

HOST_ARCH="$(uname -m)"
CROSS_ARGS=()
if [[ "${ARCH_TARGET}" == "x86_64" && "${HOST_ARCH}" != "x86_64" ]]; then
  CROSS_ARGS=(CROSS_COMPILE=x86_64-linux-gnu-)
elif [[ "${ARCH_TARGET}" == "arm64" && "${HOST_ARCH}" != "aarch64" ]]; then
  CROSS_ARGS=(CROSS_COMPILE=aarch64-linux-gnu-)
fi

echo "==> Configuring hyper-stripped Velox kernel (${ARCH_TARGET}, host=${HOST_ARCH})..."
cd "${SRC_DIR}"
make O="${BUILD_DIR}" ARCH="${ARCH_TARGET}" "${CROSS_ARGS[@]}" tinyconfig
KCONFIG_CONFIG="${BUILD_DIR}/.config" ./scripts/kconfig/merge_config.sh -O "${BUILD_DIR}" -m "${BUILD_DIR}/.config" "${CFG_FRAGMENT}"
make O="${BUILD_DIR}" ARCH="${ARCH_TARGET}" "${CROSS_ARGS[@]}" olddefconfig

# Verify critical AWS Nitro + XDP + VirtIO + Console symbols actually stuck
CONSOLE_SYM="CONFIG_SERIAL_AMBA_PL011_CONSOLE=y"
if [[ "${ARCH_TARGET}" == "x86_64" ]]; then
  CONSOLE_SYM="CONFIG_SERIAL_8250_CONSOLE=y"
fi

for sym in \
  CONFIG_ENA_ETHERNET=y \
  CONFIG_BLK_DEV_NVME=y \
  CONFIG_WIREGUARD=y \
  CONFIG_BPF_SYSCALL=y \
  CONFIG_BPF_JIT=y \
  CONFIG_XDP_SOCKETS=y \
  CONFIG_VIRTIO_NET=y \
  CONFIG_VIRTIO_PCI=y \
  "${CONSOLE_SYM}" \
  CONFIG_EROFS_FS=y \
  CONFIG_RD_ZSTD=y \
  CONFIG_CC_OPTIMIZE_FOR_PERFORMANCE=y \
  CONFIG_TCP_CONG_BBR=y; do
  if ! grep -q "^${sym}$" "${BUILD_DIR}/.config"; then
    echo "ERROR: Required kernel config symbol missing: ${sym}" >&2
    grep "${sym%%=*}" "${BUILD_DIR}/.config" || true
    exit 1
  fi
done

NPROC="$(nproc)"
echo "==> Compiling Linux ${KERNEL_VERSION} (${ARCH_TARGET}) with ${NPROC} cores..."
if [[ "${ARCH_TARGET}" == "arm64" ]]; then
  make -j"${NPROC}" O="${BUILD_DIR}" ARCH=arm64 "${CROSS_ARGS[@]}" Image
  cp "${BUILD_DIR}/arch/arm64/boot/Image" "${OUT_DIR}/vmlinuz"
else
  make -j"${NPROC}" O="${BUILD_DIR}" ARCH=x86_64 "${CROSS_ARGS[@]}" bzImage
  cp "${BUILD_DIR}/arch/x86/boot/bzImage" "${OUT_DIR}/vmlinuz"
fi

cp "${BUILD_DIR}/.config" "${OUT_DIR}/kernel.config"
ls -lh "${OUT_DIR}/vmlinuz"
echo "==> Kernel built cleanly at ${OUT_DIR}/vmlinuz"
