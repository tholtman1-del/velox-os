#!/usr/bin/env bash
set -euo pipefail

ARCH_TARGET="${ARCH_TARGET:-arm64}"
OUT_DIR="/workspace/build/${ARCH_TARGET}"
KERNEL="${OUT_DIR}/vmlinuz"
INITRD="${OUT_DIR}/initramfs.cpio.zst"
DISK_IMG="${DISK_IMG:-${OUT_DIR}/velox-${ARCH_TARGET}.raw}"
# Production AWS default cmdline (last console= becomes /dev/console for EC2 Serial Console)
if [[ "${ARCH_TARGET}" == "arm64" ]]; then
  DEFAULT_CMDLINE="console=ttyS0 console=ttyAMA0,115200 panic=-1 quiet velox.dhcp=1 velox.imds=1 velox.nat_mode=hairpin velox.api_port=9090"
else
  DEFAULT_CMDLINE="console=ttyS0,115200 panic=-1 quiet velox.dhcp=1 velox.imds=1 velox.nat_mode=hairpin velox.api_port=9090"
fi
CMDLINE="${DISK_CMDLINE:-${DEFAULT_CMDLINE}}"

if [[ ! -f "${KERNEL}" || ! -f "${INITRD}" ]]; then
  echo "ERROR: Missing kernel or initramfs in ${OUT_DIR}. Run 'make all' first." >&2
  exit 1
fi

if [[ "${ARCH_TARGET}" == "arm64" ]]; then
  SD_BOOT="/usr/lib/systemd/boot/efi/systemd-bootaa64.efi"
  BOOT_EFI_NAME="BOOTAA64.EFI"
else
  SD_BOOT="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
  BOOT_EFI_NAME="BOOTX64.EFI"
fi

if [[ ! -f "${SD_BOOT}" ]]; then
  echo "ERROR: Missing ${SD_BOOT}. Rebuild builder container with 'make builder'." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

# Create 64 MiB GPT raw disk image (ESP starts at sector 2048 = 1 MiB, ends at 63 MiB = 62 MiB FAT32)
DISK_MB=64
ESP_START_SECT=2048
ESP_SECTORS=$(((DISK_MB - 2) * 2048))
ESP_IMG="${TMP_DIR}/esp.fat32"

echo "==> Creating 62 MiB FAT32 EFI System Partition (loop-free via mtools)..."
truncate -s $((ESP_SECTORS * 512)) "${ESP_IMG}"
mkfs.vfat -F 32 -n "VELOX-ESP" "${ESP_IMG}" >/dev/null

cat > "${TMP_DIR}/loader.conf" <<'EOF'
default velox.conf
timeout 0
console-mode keep
EOF

cat > "${TMP_DIR}/velox.conf" <<EOF
title   Velox OS v0.5.0 (${ARCH_TARGET})
linux   /velox/vmlinuz
initrd  /velox/initramfs.cpio.zst
options ${CMDLINE}
EOF

mmd -i "${ESP_IMG}" ::/EFI ::/EFI/BOOT ::/loader ::/loader/entries ::/velox
mcopy -i "${ESP_IMG}" "${SD_BOOT}" "::/EFI/BOOT/${BOOT_EFI_NAME}"
mcopy -i "${ESP_IMG}" "${TMP_DIR}/loader.conf" ::/loader/loader.conf
mcopy -i "${ESP_IMG}" "${TMP_DIR}/velox.conf" ::/loader/entries/velox.conf
mcopy -i "${ESP_IMG}" "${KERNEL}" ::/velox/vmlinuz
mcopy -i "${ESP_IMG}" "${INITRD}" ::/velox/initramfs.cpio.zst

echo "==> Assembling GPT raw EBS disk image (${DISK_IMG})..."
rm -f "${DISK_IMG}"
truncate -s "${DISK_MB}M" "${DISK_IMG}"
sgdisk --clear \
  --new=1:${ESP_START_SECT}:+$((ESP_SECTORS - 1)) \
  --typecode=1:ef00 \
  --change-name=1:"VELOX-ESP" \
  "${DISK_IMG}" >/dev/null

dd if="${ESP_IMG}" of="${DISK_IMG}" bs=512 seek="${ESP_START_SECT}" conv=notrunc status=none
sgdisk --verify "${DISK_IMG}" >/dev/null

ls -lh "${DISK_IMG}"
echo "==> UEFI GPT raw EBS disk image ready: ${DISK_IMG}"
