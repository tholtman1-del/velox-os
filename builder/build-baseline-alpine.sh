#!/usr/bin/env sh
set -eu

OUT_DIR="/workspace/build/baseline-alpine"
ROOTFS="/tmp/alpine-nat-rootfs"
mkdir -p "${OUT_DIR}"
rm -rf "${ROOTFS}"

echo "==> Installing official Alpine Linux 3.21 aarch64 linux-virt + nftables NAT stack..."
apk add --no-cache linux-virt nftables iproute2 zstd cpio kmod >/dev/null

KVER="$(ls /lib/modules | head -n 1)"
echo "==> Baseline kernel: ${KVER}"
cp "/boot/vmlinuz-virt" "${OUT_DIR}/vmlinuz"

# Build a clean minimal Alpine rootfs containing official packages + kernel modules + nftables
mkdir -p "${ROOTFS}"
apk --root "${ROOTFS}" --initdb --no-cache \
  --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories \
  add alpine-baselayout busybox musl nftables iproute2 kmod >/dev/null

# Copy required kernel modules (virtio, netfilter, nftables, conntrack, nat)
mkdir -p "${ROOTFS}/lib/modules"
cp -a "/lib/modules/${KVER}" "${ROOTFS}/lib/modules/"
depmod -b "${ROOTFS}" "${KVER}"

# Record installed package count for transparent CVE/attack-surface comparison
PKG_COUNT="$(apk --root "${ROOTFS}" info | wc -l | tr -d ' ')"
echo "${PKG_COUNT}" > "${OUT_DIR}/pkg_count.txt"
echo "==> Alpine baseline installed packages: ${PKG_COUNT}"

cat > "${ROOTFS}/init" <<'INITEOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp

# Load standard Linux VirtIO + Netfilter/nftables NAT modules
modprobe virtio_pci 2>/dev/null || true
modprobe virtio_net 2>/dev/null || true
modprobe nf_tables 2>/dev/null || true
modprobe nft_nat 2>/dev/null || true
modprobe nft_masq 2>/dev/null || true
modprobe nft_chain_nat 2>/dev/null || true
modprobe nf_conntrack 2>/dev/null || true
modprobe nft_ct 2>/dev/null || true

ip link set lo up
ip addr add 172.16.0.2/24 dev eth0
ip link set eth0 up
ip route add default via 172.16.0.1 dev eth0
# Static neighbor entries so benchmark matches Velox OS with zero ARP stall
ip neigh replace 172.16.0.1 lladdr 02:00:00:00:02:01 dev eth0 nud permanent 2>/dev/null || true

ip addr add 10.10.0.1/24 dev eth1
ip link set eth1 up
ip neigh replace 10.10.0.10 lladdr 02:00:00:00:01:10 dev eth1 nud permanent 2>/dev/null || true

ip addr add 10.0.2.15/24 dev eth2
ip link set eth2 up

echo 1 > /proc/sys/net/ipv4/ip_forward
echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter
echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter

# Standard Linux nftables MASQUERADE NAT + IPv4 blocklist (same path as fck-nat / standard Linux NAT)
nft -f - <<'NFTEOF'
table ip velox_baseline {
  chain forward {
    type filter hook forward priority 0; policy accept;
    ip daddr 203.0.113.99 drop
    ip saddr 203.0.113.99 drop
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "eth0" masquerade
  }
}
NFTEOF

BOOT_MS="$(awk '{printf "%d", $1*1000}' /proc/uptime)"
MEM_USED_KB="$(awk '/MemTotal:/{t=$2} /MemAvailable:/{a=$2} END{printf "%d", t-a}' /proc/meminfo)"
echo "[alpine-nat] READY in ${BOOT_MS}ms | mem_used_kb=${MEM_USED_KB}"

# Tiny ready marker HTTP endpoint on port 9090 (using busybox nc)
while true; do
  BODY="{\"status\":\"ok\",\"os\":\"alpine-linux-nftables\",\"boot_ms\":${BOOT_MS},\"mem_used_kb\":${MEM_USED_KB}}"
  printf "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" "${#BODY}" "${BODY}" \
    | nc -l -p 9090 >/dev/null 2>&1 || true
done
INITEOF
chmod +x "${ROOTFS}/init"

echo "==> Packing Alpine baseline initramfs.cpio.gz..."
(
  cd "${ROOTFS}"
  find . | cpio -H newc -o 2>/dev/null | gzip -6 > "${OUT_DIR}/initramfs.cpio.gz"
)
ls -lh "${OUT_DIR}/vmlinuz" "${OUT_DIR}/initramfs.cpio.gz"
echo "==> Baseline Alpine NAT VM ready in ${OUT_DIR}"
